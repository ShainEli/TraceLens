package io.tracelens.importer;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Semaphore;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;

@Service
@ConditionalOnExpression("'${TL_COLLAB_PHASE:off}' != 'off'")
class Ioc {
    private record Session(PilotIdentity.Actor actor, Set<Long> grants, CollabScope.Customer customer) {}
    private record Progress(Session session, int done, int total, String current) {}
    private record Item(String ioc, String kind, JsonNode ti, String conclusion) {}
    private final CollabMode mode;
    private final CollabStore store;
    private final CollabScope access;
    private final PilotIdentity identity;
    private final TransactionTemplate tx;
    private final URI ti;
    private final URI model;
    private final Semaphore jobs = new Semaphore(1, true);
    private final ConcurrentHashMap<String, Progress> progress = new ConcurrentHashMap<>();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2))
            .followRedirects(HttpClient.Redirect.NEVER).build();
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private Settings settings;

    Ioc(CollabMode mode, CollabStore store, CollabScope access, PilotIdentity identity,
              TransactionTemplate tx, @Value("${TL_TI_URL:}") String ti,
              @Value("${TL_IOC_MODEL_URL:}") String model) {
        this.mode = mode;
        this.store = store;
        this.access = access;
        this.identity = identity;
        this.tx = tx;
        this.ti = endpoint(ti);
        this.model = endpoint(model);
    }

    Object command(String username, String command, JsonNode args) {
        mode.require("collaboration");
        return switch (command) {
            case "analyze_ioc", "analyze_ioc_batch" -> run(username, command, args);
            case "get_ioc_history", "get_ioc_history_detail" -> history(username, command, args);
            case "delete_ioc_history", "clear_ioc_history" -> delete(username, command, args);
            case "ioc_progress" -> jobProgress(username, args);
            default -> throw Customers.error(HttpStatus.NOT_FOUND);
        };
    }

    private Object run(String username, String command, JsonNode args) {
        mode.write();
        boolean single = "analyze_ioc".equals(command);
        Set<String> ordered = new LinkedHashSet<>();
        if (single) ordered.add(Customers.requiredText(args, "ioc", 253));
        else {
            var values = args.path("iocs");
            if (!values.isArray() || values.isEmpty() || values.size() > 100) throw Customers.error(HttpStatus.BAD_REQUEST);
            for (var value : values) {
                if (!value.isTextual() || value.asText().length() > 253 || value.asText().indexOf(0) >= 0) {
                    throw Customers.error(HttpStatus.BAD_REQUEST);
                }
                if (!value.asText().isBlank()) ordered.add(value.asText().strip());
            }
            if (ordered.isEmpty() || ordered.size() > 50) throw Customers.error(HttpStatus.BAD_REQUEST);
        }
        Long customerId = Customers.optionalId(args, "customerId");
        var actor = identity.active(username, false);
        if (!CollabScope.writeRole(actor)) throw CollabScope.forbidden();
        var session = new Session(actor, access.customers(actor), customerId == null ? null : access.snapshot(username, customerId));
        String job = Customers.uuidOrFresh(args.path("requestId"));
        String fingerprint = Customers.digest(command + args);
        var prior = store.read(c -> store.rows(c, "SELECT actor,body FROM ioc_job WHERE id=?", job));
        if (!prior.isEmpty()) {
            var record = prior.get(0);
            if (!username.equals(record.path("actor").asText())) throw CollabScope.forbidden();
            var receipt = store.object(record.path("body").asText());
            if (!fingerprint.equals(receipt.path("fingerprint").asText())) throw Customers.error(HttpStatus.CONFLICT);
            recheck(session);
            var response = receipt.path("response");
            verifyRetainedHistory(session, response, single);
            recheck(session);
            return response;
        }
        if (!jobs.tryAcquire()) throw Customers.error(HttpStatus.TOO_MANY_REQUESTS);
        progress.put(job, new Progress(session, 0, ordered.size(), ""));
        var results = new ArrayList<Item>();
        var iocs = new ArrayList<>(ordered);
        try {
            // One pilot job at a time, with bounded groups of up to three IOC calls.
            var workers = java.util.concurrent.Executors.newFixedThreadPool(3);
            try {
                for (int start = 0; start < iocs.size(); start += 3) {
                    recheck(session);
                    var pending = new ArrayList<java.util.concurrent.Future<Item>>();
                    for (String ioc : iocs.subList(start, Math.min(iocs.size(), start + 3))) {
                        pending.add(workers.submit(() -> evaluate(session, ioc)));
                    }
                    for (var work : pending) {
                        Item item = work.get();
                        recheck(session);
                        results.add(item);
                        progress.put(job, new Progress(session, results.size(), iocs.size(), item.ioc()));
                    }
                }
            } finally { workers.shutdownNow(); }
            if (single && results.get(0).conclusion() == null) {
                throw Customers.error(results.get(0).kind().isEmpty() ? HttpStatus.BAD_REQUEST : HttpStatus.BAD_GATEWAY);
            }
            return tx.execute(status -> {
                identity.active(username, true);
                recheck(session);
                return store.write(c -> {
                    recheck(session);
                    var response = store.json.createObjectNode().put("jobId", job);
                    ArrayNode rows = store.json.createArrayNode();
                    int success = 0;
                    for (Item item : results) {
                        var entry = rows.addObject().put("ioc", item.ioc()).put("kind", item.kind());
                        if (item.conclusion() == null) {
                            entry.put("ok", false).put("error", item.kind().isEmpty() ? "无效 IOC" : "研判端点不可用");
                            continue;
                        }
                        long id = store.insert(c, "INSERT INTO ioc_history(ioc,model_type,content,owner) VALUES(?,?,?,?)",
                                item.ioc(), "controlled", item.conclusion() + "\n\nTI: " + item.ti(), username);
                        if (customerId != null) CollabStore.change(c,
                                "INSERT INTO ioc_history_scope(id,customer_id) VALUES(?,?)", id, customerId);
                        entry.put("ok", true).put("id", id).put("conclusion", item.conclusion()).set("ti", item.ti());
                        success++;
                    }
                    if (single) response.setAll((ObjectNode) rows.get(0));
                    else response.put("total", rows.size()).put("ok", success).put("failed", rows.size() - success).set("results", rows);
                    var record = store.json.createObjectNode().put("fingerprint", fingerprint);
                    if (customerId != null) record.put("customerId", customerId);
                    record.set("response", response);
                    CollabStore.change(c, "INSERT INTO ioc_job(id,actor,body) VALUES(?,?,?)", job, username,
                            record.toString());
                    store.audit(c, username, command, job, store.json.createObjectNode().put("ok", success).put("total", rows.size()));
                    return response;
                });
            });
        } catch (java.util.concurrent.ExecutionException failure) {
            if (failure.getCause() instanceof ResponseStatusException rejected) throw rejected;
            throw Customers.error(HttpStatus.BAD_GATEWAY);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw Customers.error(HttpStatus.SERVICE_UNAVAILABLE);
        } finally {
            progress.remove(job);
            jobs.release();
        }
    }

    private void verifyRetainedHistory(Session session, JsonNode response, boolean single) {
        var retained = new java.util.ArrayList<Long>();
        if (single) retained.add(response.path("id").longValue());
        else for (var item : response.path("results")) {
            if (item.path("ok").asBoolean()) retained.add(item.path("id").longValue());
        }
        if (retained.isEmpty()) return;
        String markers = String.join(",", java.util.Collections.nCopies(retained.size(), "?"));
        if (store.read(c -> store.rows(c, "SELECT id FROM ioc_history WHERE id IN (" + markers + ") AND "
                + historyVisibility(session.grants()), retained.toArray())).size() != retained.size()) {
            throw Customers.error(HttpStatus.NOT_FOUND);
        }
    }

    private Item evaluate(Session session, String input) {
        String kind = kind(input);
        if (kind.isEmpty()) return new Item(input, kind, store.json.nullNode(), null);
        recheck(session);
        JsonNode intelligence = store.json.nullNode();
        var dynamic = settings == null ? null : settings.tiConfig();
        boolean configured = dynamic == null ? ti != null : !dynamic.baseUrl().isEmpty();
        if (configured) {
            try {
                var request = dynamic == null
                        ? HttpRequest.newBuilder(URI.create(ti.toString() + "?ioc=" + URLEncoder.encode(input, StandardCharsets.UTF_8)))
                        .timeout(Duration.ofSeconds(8)).GET()
                        : tiRequest(dynamic, kind, input);
                var client = dynamic != null && dynamic.insecure() ? insecureClient() : http;
                intelligence = bounded(request.build(), true, client);
            } catch (IOException failure) {
                intelligence = store.json.createObjectNode().put("_error", "TI 暂不可用");
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                throw Customers.error(HttpStatus.SERVICE_UNAVAILABLE);
            }
        }
        recheck(session);
        if (model == null) return new Item(input, kind, intelligence, null);
        try {
            var body = store.json.createObjectNode().put("ioc", input).put("kind", kind);
            body.set("ti", intelligence);
            var response = bounded(HttpRequest.newBuilder(model).timeout(Duration.ofSeconds(12))
                    .header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString(body.toString())).build(), false);
            String conclusion = response.path("conclusion").textValue();
            return new Item(input, kind, intelligence, conclusion == null || conclusion.isBlank() ? null : conclusion);
        } catch (IOException failure) {
            return new Item(input, kind, intelligence, null);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw Customers.error(HttpStatus.SERVICE_UNAVAILABLE);
        }
    }

    private JsonNode bounded(HttpRequest request, boolean allowNoHit) throws IOException, InterruptedException {
        return bounded(request, allowNoHit, http);
    }

    private JsonNode bounded(HttpRequest request, boolean allowNoHit, HttpClient client) throws IOException, InterruptedException {
        var response = client.send(request, HttpResponse.BodyHandlers.ofInputStream());
        try (var raw = response.body()) {
            if (allowNoHit && response.statusCode() == 404) return store.json.createObjectNode().put("found", false);
            if (response.statusCode() != 200) throw new IOException("Controlled endpoint rejected request");
            byte[] body = raw.readNBytes(4 * 1024 * 1024 + 1);
            if (body.length > 4 * 1024 * 1024) throw new IOException("Endpoint response too large");
            JsonNode value = store.json.readTree(body);
            if (value == null || !(value.isObject() || value.isNull())) throw new IOException("Invalid endpoint JSON");
            return value;
        }
    }

    private Object jobProgress(String user, JsonNode args) {
        identity.active(user, false);
        if (!args.path("jobId").isTextual()) throw Customers.error(HttpStatus.BAD_REQUEST);
        String id = Customers.uuidOrFresh(args.path("jobId"));
        var pending = progress.get(id);
        if (pending != null) {
            if (!pending.session().actor().username().equals(user)) throw CollabScope.forbidden();
            recheck(pending.session());
            return store.json.createObjectNode().put("state", "running").put("done", pending.done())
                    .put("total", pending.total()).put("current", pending.current());
        }
        var rows = store.read(c -> store.rows(c, "SELECT actor,body FROM ioc_job WHERE id=?", id));
        if (rows.isEmpty()) throw Customers.error(HttpStatus.NOT_FOUND);
        if (!user.equals(rows.get(0).path("actor").asText())) throw CollabScope.forbidden();
        var record = store.object(rows.get(0).path("body").asText());
        if (record.has("customerId")) access.authorize(identity.active(user, false), record.path("customerId").longValue());
        var response = record.path("response");
        return store.json.createObjectNode().put("state", "completed").put("done", response.path("total").asInt(1))
                .put("total", response.path("total").asInt(1));
    }

    private Object history(String username, String command, JsonNode args) {
        var actor = identity.active(username, false);
        String owner = actor.isAdmin() ? null : username;
        Set<Long> allowed = access.customers(actor);
        String visibility = historyVisibility(allowed);
        var response = store.read(c -> {
            if ("get_ioc_history_detail".equals(command)) {
                var rows = store.rows(c, """
                        SELECT id,ioc,model_type modelType,content,created_at createdAt,owner
                        FROM ioc_history WHERE id=? AND (? IS NULL OR owner=?) AND
                        """ + visibility, Customers.requiredId(args, "id"), owner, owner);
                if (rows.isEmpty()) throw CollabScope.forbidden();
                return rows.get(0);
            }
            long page = args.has("page") ? Customers.requiredId(args, "page") : 1;
            long size = Math.min(100, args.has("perPage") ? Customers.requiredId(args, "perPage") : 30);
            long offset = page > Long.MAX_VALUE / size ? Long.MAX_VALUE : (page - 1) * size;
            var n = store.rows(c, "SELECT COUNT(*) total FROM ioc_history WHERE (? IS NULL OR owner=?) AND " + visibility, owner, owner)
                    .get(0).path("total").longValue();
            var list = store.rows(c, """
                    SELECT id,ioc,model_type modelType,created_at createdAt,owner FROM ioc_history
                    WHERE (? IS NULL OR owner=?) AND
                    """ + visibility + " ORDER BY id DESC LIMIT ? OFFSET ?", owner, owner, size, offset);
            return store.json.createObjectNode().put("total", n).set("data", list);
        });
        access.recheckActor(actor, allowed);
        return response;
    }

    private Object delete(String user, String command, JsonNode args) {
        mode.write();
        return tx.execute(status -> {
            var actor = identity.active(user, true);
            if (!CollabScope.writeRole(actor)) throw CollabScope.forbidden();
            String visibility = historyVisibility(access.customers(actor));
            return store.write(c -> {
                int changed;
                if ("delete_ioc_history".equals(command)) {
                    long id = Customers.requiredId(args, "id");
                    changed = CollabStore.change(c, "DELETE FROM ioc_history WHERE id=? AND (? OR owner=?) AND " + visibility,
                            id, actor.isAdmin() ? 1 : 0, user);
                    if (changed != 1) throw CollabScope.forbidden();
                } else {
                    // Clearing an account's own history does not clear other accounts' history.
                    changed = CollabStore.change(c, "DELETE FROM ioc_history WHERE owner=? AND " + visibility, user);
                }
                CollabStore.change(c, "DELETE FROM ioc_history_scope WHERE NOT EXISTS "
                        + "(SELECT 1 FROM ioc_history h WHERE h.id=ioc_history_scope.id)");
                store.audit(c, user, command, "", store.json.createObjectNode().put("removed", changed));
                return store.json.createObjectNode().put("ok", true).put("removed", changed);
            });
        });
    }

    private static String historyVisibility(Set<Long> allowed) {
        if (allowed == null) return "1=1";
        String unassigned = "NOT EXISTS(SELECT 1 FROM ioc_history_scope s WHERE s.id=ioc_history.id)";
        if (allowed.isEmpty()) return unassigned;
        // The set is numeric database-derived IDs rather than request strings.
        String ids = allowed.stream().map(String::valueOf).collect(java.util.stream.Collectors.joining(","));
        return "(" + unassigned + " OR EXISTS(SELECT 1 FROM ioc_history_scope s JOIN customer c ON c.id=s.customer_id"
                + " WHERE s.id=ioc_history.id AND c.id IN (" + ids + ")))";
    }

    private void recheck(Session session) {
        access.recheckActor(session.actor(), session.grants());
        if (session.customer() != null) access.recheck(session.actor().username(), session.customer());
    }

    static HttpRequest.Builder tiRequest(Settings.TiConfig configuration, String kind, String input) {
        String target = configuration.baseUrl() + "/mcp-ti/threat_intelligence_query_" + kind + "?query="
                + URLEncoder.encode(input, StandardCharsets.UTF_8);
        var request = HttpRequest.newBuilder(URI.create(target)).timeout(Duration.ofSeconds(8)).GET();
        if (!configuration.apiKey().isEmpty()) request.header("Authorization", "Bearer " + configuration.apiKey());
        return request;
    }

    private static HttpClient insecureClient() {
        try {
            var trustAll = new javax.net.ssl.X509TrustManager() {
                public void checkClientTrusted(java.security.cert.X509Certificate[] chain, String authType) { }
                public void checkServerTrusted(java.security.cert.X509Certificate[] chain, String authType) { }
                public java.security.cert.X509Certificate[] getAcceptedIssuers() { return new java.security.cert.X509Certificate[0]; }
            };
            var context = javax.net.ssl.SSLContext.getInstance("TLS");
            context.init(null, new javax.net.ssl.TrustManager[]{trustAll}, null);
            var parameters = new javax.net.ssl.SSLParameters();
            parameters.setEndpointIdentificationAlgorithm(null);
            return HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2))
                    .followRedirects(HttpClient.Redirect.NEVER).sslContext(context).sslParameters(parameters).build();
        } catch (java.security.GeneralSecurityException error) {
            throw new IllegalStateException("Unable to configure explicit TI TLS compatibility", error);
        }
    }

    private static URI endpoint(String value) {
        if (value.isBlank()) return null;
        var uri = URI.create(value);
        if (!"http".equals(uri.getScheme()) || !"127.0.0.1".equals(uri.getHost()) || uri.getPort() <= 0
                || uri.getRawQuery() != null || uri.getRawUserInfo() != null || uri.getRawFragment() != null) {
            throw new IllegalArgumentException("Collaboration controlled IOC endpoint must use loopback");
        }
        return uri;
    }

    private static String kind(String value) {
        if (value.matches("[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64}")) return "hash";
        if (value.matches("[0-9]{1,3}(\\.[0-9]{1,3}){3}")) {
            for (String octet : value.split("\\.")) if (Integer.parseInt(octet) > 255) return "";
            return "ip";
        }
        if (value.matches("(?i)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,63}")) return "domain";
        return "";
    }
}
