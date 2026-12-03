package io.tracelens.importer;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;

@Service
@ConditionalOnExpression("'${TL_COLLAB_PHASE:off}' != 'off'")
class Reports {
    private static final LinkOption NO_LINKS = LinkOption.NOFOLLOW_LINKS;
    private static final String REPORT = "export_incident_report";
    private final CollabMode mode;
    private final CollabScope access;
    private final CollabStore store;
    private final Catalog catalog;
    private final PilotIdentity identity;
    private final JdbcTemplate pg;
    private final TransactionTemplate tx;
    private final Path directory;
    private final java.util.concurrent.Semaphore generations = new java.util.concurrent.Semaphore(1);

    record Record(ObjectNode metadata, long customer, Set<Catalog.Key> members, List<Long> notes, Path file) {}
    private record SourceSnapshot(String customerName, ArrayNode notes, ArrayNode traces) {}

    Reports(CollabMode mode, CollabScope access, CollabStore store,
                  Catalog catalog, PilotIdentity identity, JdbcTemplate pg, TransactionTemplate tx,
                  @Value("${TL_REPORT_DIR:${TL_PILOT_DATA}/reports}") Path directory) throws IOException {
        this.mode = mode;
        this.access = access;
        this.store = store;
        this.catalog = catalog;
        this.identity = identity;
        this.pg = pg;
        this.tx = tx;
        this.directory = LegacyNamingMigration.prepareReportDirectory(directory);
    }

    Object command(String username, String command, JsonNode args) {
        mode.require("reports");
        if (REPORT.equals(command)) return generate(username, args);
        if ("list_export_files".equals(command)) return list(username, args);
        throw Customers.error(HttpStatus.NOT_FOUND);
    }

    void recordTrace(String username, JsonNode request, Object result) {
        Long id = Customers.optionalId(request, "customerId");
        if (id == null || !mode.writable()) return;
        JsonNode body = store.json.valueToTree(result);
        JsonNode rawSources = body.path("sources");
        if (!rawSources.isArray() || rawSources.isEmpty() || body.path("partial").asBoolean()) return;
        var refs = keys(rawSources);
        var initial = access.snapshot(username, id);
        if (!initial.members().containsAll(refs)) throw CollabScope.forbidden();
        if (!CollabScope.writeRole(initial.actor())) return;
        tx.executeWithoutResult(status -> {
            identity.active(username, true);
            store.write(c -> {
                access.recheck(username, initial);
                String traceId = UUID.randomUUID().toString();
                CollabStore.change(c, "INSERT INTO trace_record(id,customer_id,actor,body,sources) VALUES(?,?,?,?,?)",
                        traceId, id, username, body.toString(), references(refs).toString());
                store.audit(c, username, "trace_recorded", traceId,
                        store.json.createObjectNode().put("customerId", id).put("sources", refs.size())
                                .put("ruleSha256", body.path("ruleSha256").asText()));
                return null;
            });
        });
    }

    private Object generate(String username, JsonNode args) {
        mode.write();
        long customer = Customers.requiredId(args, "customerId");
        var scope = access.snapshot(username, customer);
        if (!CollabScope.writeRole(scope.actor())) throw CollabScope.forbidden();
        String request = Customers.uuidOrFresh(args.path("requestId"));
        String fingerprint = Customers.digest(args.toString());
        var previous = store.read(c -> store.rows(c, "SELECT kind,fingerprint,response FROM collab_request WHERE actor=? AND request_id=?",
                username, request));
        if (!previous.isEmpty()) {
            var old = previous.get(0);
            if (!REPORT.equals(old.path("kind").asText()) || !fingerprint.equals(old.path("fingerprint").asText())) {
                throw Customers.error(HttpStatus.CONFLICT);
            }
            var response = store.object(old.path("response").asText());
            requireVisible(username, record(response.path("artifactId").asText()));
            return response;
        }
        if (!generations.tryAcquire()) throw Customers.error(HttpStatus.TOO_MANY_REQUESTS);
        Path scratch = null, output = null;
        try {
            var authorization = catalog.scope(username, Catalog.MODULES);
            var inventory = catalog.inventory(authorization, Catalog.MODULES, scope.members(), 100);
            if (inventory.partial() || inventory.batches().size() != scope.members().size()) {
                throw Customers.error(HttpStatus.SERVICE_UNAVAILABLE);
            }
            var current = snapshot(customer, scope.members());
            var counts = store.json.createArrayNode();
            for (var batch : inventory.batches()) counts.addObject()
                    .put("module", batch.key().module()).put("batchId", batch.originalId())
                    .put("name", batch.name()).put("rows", count(batch));
            var sources = references(scope.members());
            var noteIds = store.json.createArrayNode();
            for (var note : current.notes()) noteIds.add(note.path("id"));
            String id = UUID.randomUUID().toString();
            scratch = Files.createTempFile(directory, ".report-", ".part");
            output = directory.resolve(id + ".html");
            String html = html(current, counts);
            Files.writeString(scratch, html, StandardCharsets.UTF_8);
            var digest = BatchPackage.digest(scratch);
            var result = store.json.createObjectNode().put("artifactId", id).put("filename", "incident-" + id + ".html")
                    .put("customerId", customer).put("bytes", digest.size()).put("sha256", digest.sha())
                    .put("generatedAt", java.time.Instant.now().toString());
            result.set("summary", store.json.createObjectNode().put("batches", counts.size()).put("notes", noteIds.size())
                    .put("traces", current.traces().size()));
            catalog.recheck(username, authorization, inventory.batches());
            Path work = scratch, file = output;
            try {
                return tx.execute(status -> {
                    identity.active(username, true);
                    return store.write(c -> {
                        access.recheck(username, scope);
                        if (!snapshot(customer, scope.members()).equals(current)) {
                            throw new ResponseStatusException(HttpStatus.CONFLICT, "Report sources changed; retry");
                        }
                        try {
                            Files.move(work, file, StandardCopyOption.ATOMIC_MOVE);
                        } catch (IOException failure) {
                            throw new UncheckedIOException(failure);
                        }
                        CollabStore.change(c, "INSERT INTO collab_report(id,customer_id,actor,body,sources,note_ids) VALUES(?,?,?,?,?,?)",
                                id, customer, username, result.toString(), sources.toString(), noteIds.toString());
                        CollabStore.change(c, "INSERT INTO collab_request VALUES(?,?,?,?,?)",
                                username, request, REPORT, fingerprint, result.toString());
                        store.audit(c, username, REPORT, id, store.json.createObjectNode()
                                .put("customerId", customer).put("sha256", digest.sha()));
                        return result;
                    });
                });
            } catch (RuntimeException failure) {
                // SQLite is the authoritative publication point. Keep a committed
                // artifact even if the outer role-lock transaction suffered a late error.
                if (store.read(c -> store.rows(c, "SELECT id FROM collab_report WHERE id=?", id)).isEmpty()) {
                    Files.deleteIfExists(file);
                }
                throw failure;
            }
        } catch (IOException | SQLException | UncheckedIOException unavailable) {
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Report source unavailable", unavailable);
        } finally {
            if (scratch != null) {
                try { Files.deleteIfExists(scratch); }
                catch (IOException error) { org.slf4j.LoggerFactory.getLogger(getClass()).warn("Report scratch cleanup failed", error); }
            }
            generations.release();
        }
    }

    private SourceSnapshot snapshot(long customer, Set<Catalog.Key> members) {
        return store.read(c -> {
            var account = store.rows(c, "SELECT name FROM customer WHERE id=?", customer);
            if (account.isEmpty()) throw CollabScope.forbidden();
            var notes = store.rows(c, """
                    SELECT id,victimHost,attackMachine,attackMethod,attackTime,aiConclusion,manualConclusion
                    FROM note WHERE customer_id=? ORDER BY id LIMIT 129
                    """, customer);
            long characters = 0;
            for (var note : notes) {
                for (var field : note) if (field.isTextual()) characters += field.asText().length();
            }
            if (notes.size() > 128 || characters > 512_000) throw Customers.error(HttpStatus.SERVICE_UNAVAILABLE);
            var traces = store.json.createArrayNode();
            for (var row : store.rows(c, """
                    SELECT id,body,sources FROM trace_record WHERE customer_id=? ORDER BY created_at DESC,rowid DESC LIMIT 24
                    """, customer)) {
                var recorded = keys(tree(row.path("sources").asText()));
                if (recorded.isEmpty() || !members.containsAll(recorded)) continue;
                var result = store.object(row.path("body").asText());
                var trace = traces.addObject().put("id", row.path("id").asText())
                        .put("ruleSha256", result.path("ruleSha256").asText()).put("attackTime", result.path("attackTime").asLong());
                var evidence = trace.putArray("evidence");
                for (var item : result.path("evidence")) {
                    if (evidence.size() == 16) break;
                    var reference = item.path("reference");
                    if (reference.isObject() && recorded.contains(key(reference))) evidence.add(reference);
                }
                if (traces.size() == 3) break;
            }
            return new SourceSnapshot(account.get(0).path("name").asText(), notes, traces);
        });
    }

    private Object list(String username, JsonNode args) {
        var actor = identity.active(username, false);
        var allowed = access.customers(actor);
        Long customer = Customers.optionalId(args, "customerId");
        if (customer != null) access.authorize(actor, customer);
        if (allowed != null && allowed.isEmpty()) {
            access.recheckActor(actor, allowed);
            var empty = store.json.createObjectNode().put("total", 0).put("partial", false);
            empty.putArray("files");
            return empty;
        }
        var parameters = new java.util.ArrayList<Object>();
        parameters.add(customer);
        parameters.add(customer);
        String permitted = "";
        if (allowed != null) {
            permitted = " AND customer_id IN (" + String.join(",", java.util.Collections.nCopies(allowed.size(), "?")) + ")";
            parameters.addAll(allowed);
        }
        String byScope = permitted;
        var rows = store.read(c -> store.rows(c, """
                SELECT id,customer_id,body,sources,note_ids FROM collab_report
                WHERE (? IS NULL OR customer_id=?)
                """ + byScope + " ORDER BY created_at DESC,rowid DESC LIMIT 501", parameters.toArray()));
        var response = store.json.createObjectNode();
        var result = response.putArray("files");
        var kept = new java.util.ArrayList<Record>();
        for (var row : rows) {
            if (allowed != null && !allowed.contains(row.path("customer_id").longValue())) continue;
            var report = record(row);
            try {
                requireVisible(username, report);
                result.add(report.metadata());
                kept.add(report);
            } catch (ResponseStatusException unavailable) {
                if (unavailable.getStatusCode() != HttpStatus.FORBIDDEN
                        && unavailable.getStatusCode() != HttpStatus.NOT_FOUND) throw unavailable;
            }
        }
        for (var report : kept) requireVisible(username, report);
        access.recheckActor(actor, allowed);
        return response.put("total", result.size()).put("partial", rows.size() > 500);
    }

    void download(String username, UUID id, HttpServletResponse response) throws IOException {
        mode.require("reports");
        identity.active(username, false);
        var report = record(id.toString());
        requireVisible(username, report);
        if (!Files.isRegularFile(report.file(), NO_LINKS)) throw Customers.error(HttpStatus.NOT_FOUND);
        var digest = BatchPackage.digest(report.file());
        if (!digest.sha().equals(report.metadata().path("sha256").asText())
                || digest.size() != report.metadata().path("bytes").longValue()) {
            throw Customers.error(HttpStatus.SERVICE_UNAVAILABLE);
        }
        requireVisible(username, report);
        // Serve the immutable file as an opaque attachment to preserve its bytes.
        response.setContentType("application/octet-stream");
        response.setContentLengthLong(digest.size());
        response.setHeader("Content-Disposition", "attachment; filename=\"" + report.metadata().path("filename").asText() + "\"");
        response.setHeader("X-Content-Type-Options", "nosniff");
        response.setHeader("X-TraceLens-SHA256", digest.sha());
        response.setHeader("X-Accel-Buffering", "no");
        response.setHeader("Connection", "close");
        long delivered = 0;
        boolean complete = false;
        try (var file = Files.newInputStream(report.file())) {
            byte[] buffer = new byte[64 * 1024];
            for (int read; (read = file.read(buffer)) >= 0;) {
                requireVisible(username, report);
                response.getOutputStream().write(buffer, 0, read);
                delivered += read;
            }
            requireVisible(username, report);
            response.getOutputStream().flush();
            complete = delivered == digest.size();
        } catch (ResponseStatusException revoked) {
            if (!response.isCommitted()) {
                response.resetBuffer();
                response.setContentLength(0);
                response.setStatus(revoked.getStatusCode().value());
            }
        } finally {
            long count = delivered;
            boolean success = complete;
            store.write(c -> {
                store.audit(c, username, success ? "incident_report_download" : "incident_report_download_interrupted",
                        id.toString(), store.json.createObjectNode().put("bytes", count).put("sha256", digest.sha()));
                return null;
            });
        }
    }

    private void requireVisible(String username, Record report) {
        CollabScope.Customer snapshot;
        try { snapshot = access.snapshot(username, report.customer()); }
        catch (ResponseStatusException unavailable) {
            if (unavailable.getStatusCode() == HttpStatus.NOT_FOUND) throw CollabScope.forbidden();
            throw unavailable;
        }
        if (!snapshot.members().containsAll(report.members())) throw CollabScope.forbidden();
        boolean notesPresent = store.read(c -> {
            var existing = store.rows(c, "SELECT id FROM note WHERE customer_id=?", report.customer());
            var ids = new java.util.HashSet<Long>();
            for (var note : existing) ids.add(note.path("id").longValue());
            return ids.containsAll(report.notes());
        });
        if (!notesPresent) throw CollabScope.forbidden();
        access.recheck(username, snapshot);
    }

    private Record record(String id) {
        var rows = store.read(c -> store.rows(c, "SELECT id,customer_id,body,sources,note_ids FROM collab_report WHERE id=?", id));
        if (rows.isEmpty()) throw Customers.error(HttpStatus.NOT_FOUND);
        return record(rows.get(0));
    }

    private Record record(JsonNode row) {
        String id = UUID.fromString(row.path("id").asText()).toString();
        var notes = new java.util.ArrayList<Long>();
        for (var value : tree(row.path("note_ids").asText())) notes.add(value.longValue());
        return new Record(store.object(row.path("body").asText()), row.path("customer_id").longValue(),
                keys(tree(row.path("sources").asText())), notes, directory.resolve(id + ".html"));
    }

    private String html(SourceSnapshot snapshot, ArrayNode counts) {
        var out = new StringBuilder(4096).append("<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">")
                .append("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\">")
                .append("<title>应急响应报告</title><style>body{max-width:60rem;margin:2rem auto;font-family:sans-serif;padding:1rem}td,th{padding:.5rem;border-bottom:1px solid #aaa}p{white-space:pre-wrap}</style>")
                .append("</head><body><h1>应急响应报告</h1><h2>").append(escape(snapshot.customerName()))
                .append("</h2><h3>批次与证据</h3><table><thead><tr><th>模块</th><th>批次</th><th>原 ID</th><th>行数</th></tr></thead><tbody>");
        for (var batch : counts) {
            out.append("<tr><td>").append(escape(batch.path("module").asText())).append("</td><td>")
                    .append(escape(batch.path("name").asText())).append("</td><td>")
                    .append(escape(batch.path("batchId").asText())).append("</td><td>")
                    .append(batch.path("rows").asLong()).append("</td></tr>");
        }
        out.append("</tbody></table><h3>应急笔记</h3>");
        for (var note : snapshot.notes()) {
            out.append("<section><h4>#").append(note.path("id").asLong()).append(" ")
                    .append(escape(note.path("victimHost").asText(""))).append("</h4>");
            for (String field : List.of("attackMachine", "attackMethod", "attackTime", "aiConclusion", "manualConclusion")) {
                out.append("<p>").append(escape(note.path(field).asText(""))).append("</p>");
            }
            out.append("</section>");
        }
        out.append("<h3>本地溯源</h3><ul>");
        for (var trace : snapshot.traces()) {
            out.append("<li>").append(trace.path("attackTime").asLong()).append(" · ").append(escape(trace.path("ruleSha256").asText()));
            for (var item : trace.path("evidence")) {
                out.append("<code>").append(escape(item.path("module").asText())).append("/")
                        .append(escape(item.path("batchId").asText())).append("/")
                        .append(escape(item.path("table").asText())).append("/")
                        .append(escape(item.path("id").asText())).append("</code>");
            }
            out.append("</li>");
        }
        return out.append("</ul></body></html>").toString();
    }

    private long count(Catalog.Batch batch) throws SQLException {
        if (batch.pg() != null) {
            Long rows = pg.queryForObject("SELECT rows FROM batch_events WHERE batch_id=? AND module=? AND status='ready'",
                    Long.class, batch.pg(), batch.key().module());
            if (rows == null) throw new SQLException("Missing published count");
            return rows;
        }
        String module = batch.key().module();
        var path = batch.directory().resolve(BatchPackage.database(module));
        try (var connection = DriverManager.getConnection("jdbc:sqlite:" + path.toUri().toASCIIString() + "?mode=ro");
             var query = connection.createStatement()) {
            query.execute("PRAGMA query_only=ON");
            query.execute("PRAGMA trusted_schema=OFF");
            List<String> names;
            if ("edr".equals(module)) {
                var all = store.rows(connection, "SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name LIMIT 201");
                if (all.size() > 200) throw new SQLException("Too many EDR tables");
                names = new java.util.ArrayList<>();
                for (var row : all) names.add(row.path("name").asText());
            } else {
                names = switch (module) {
                    case "windows" -> List.of("windows_event");
                    case "linux" -> List.of("linux_event");
                    case "middleware" -> List.of("MiddlewareAccessLog", "MiddlewareErrorEvent");
                    case "database" -> List.of("database_event");
                    default -> throw new SQLException("Unsupported report module");
                };
            }
            long total = 0;
            for (String name : names) {
                if ("MiddlewareErrorEvent".equals(name) &&
                        store.rows(connection, "SELECT name FROM sqlite_schema WHERE type='table' AND name=?", name).isEmpty()) continue;
                try (var count = query.executeQuery("SELECT COUNT(*) FROM \"" + name.replace("\"", "\"\"") + "\"")) {
                    if (!count.next()) throw new SQLException("Missing legacy count");
                    total = Math.addExact(total, count.getLong(1));
                }
            }
            return total;
        }
    }

    private ArrayNode references(Set<Catalog.Key> keys) {
        var sources = store.json.createArrayNode();
        keys.stream().sorted(java.util.Comparator.comparing(Catalog.Key::module).thenComparing(Catalog.Key::id))
                .forEach(key -> sources.addObject().put("module", key.module()).put("batchId", key.id()));
        return sources;
    }

    private static Catalog.Key key(JsonNode node) {
        String module = Customers.module(node), batch = Customers.requiredText(node, "batchId", 64);
        if (!Catalog.validId(batch)) throw Customers.error(HttpStatus.BAD_REQUEST);
        return new Catalog.Key(module, Workbench.identity(batch));
    }

    private static Set<Catalog.Key> keys(JsonNode value) {
        var keys = new LinkedHashSet<Catalog.Key>();
        for (var row : value) keys.add(key(row));
        return Set.copyOf(keys);
    }

    private JsonNode tree(String value) {
        try { return store.json.readTree(value); }
        catch (IOException malformed) { throw new UncheckedIOException(malformed); }
    }

    static String escape(String value) {
        return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                .replace("\"", "&quot;").replace("'", "&#39;");
    }
}
