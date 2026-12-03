package io.tracelens.importer;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.time.Instant;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

@Service
@ConditionalOnExpression("'${TL_COLLAB_PHASE:off}' != 'off'")
class Analysis {
    private static final LinkOption NO_LINKS = LinkOption.NOFOLLOW_LINKS;
    private static final int ENTITY_BATCHES = 100;
    private static final int TRACE_BATCHES = 40;
    private static final int HISTOGRAM_LIMIT = 2048;
    private final Catalog catalog;
    private final CollabScope collaboration;
    private final CollabStore store;
    private final Readers readers;
    private final Projection projection;
    private final EdrProjection edr;
    private final Cache cache;
    private final CollabMode mode;
    private final ObjectMapper json;
    private final Path parser;
    private final Path config;
    private final Semaphore work = new Semaphore(1, true);

    Analysis(Catalog catalog, CollabScope collaboration, CollabStore store,
                   Readers readers, Projection projection, EdrProjection edr,
                   Cache cache, CollabMode mode, ObjectMapper json,
                   @Value("${TL_PARSER_BIN}") Path parser, @Value("${TL_PILOT_DATA}") Path location) {
        this.catalog = catalog;
        this.collaboration = collaboration;
        this.store = store;
        this.readers = readers;
        this.projection = projection;
        this.edr = edr;
        this.cache = cache;
        this.mode = mode;
        this.json = json;
        this.parser = parser.toAbsolutePath().normalize();
        this.config = location.toAbsolutePath().normalize().resolve("db/config.db");
    }

    private record Scope(Catalog.Scope grants, CollabScope.Customer customer,
                         Catalog.Inventory inventory) {}
    private record Host(long id, String name) {}

    public Object command(String user, String command, JsonNode args) {
        mode.require("analysis");
        if (!work.tryAcquire()) throw reject(HttpStatus.TOO_MANY_REQUESTS);
        try {
            return switch (command) {
                case "entity_profile" -> entity(user, args);
                case "trace_analyze" -> trace(user, args);
                default -> throw reject(HttpStatus.NOT_FOUND);
            };
        } finally {
            work.release();
        }
    }

    private ObjectNode entity(String user, JsonNode args) {
        String kind = PilotIdentity.requiredText(args, "kind", 8);
        String value = PilotIdentity.requiredText(args, "value", 512).strip();
        if (!List.of("ip", "user", "host").contains(kind) || value.isEmpty() || value.indexOf(0) >= 0) {
            throw reject(HttpStatus.BAD_REQUEST);
        }
        Scope selected = select(user, args, ENTITY_BATCHES);
        var result = json.createObjectNode().put("kind", kind).put("value", value)
                .put("generatedAt", Instant.now().toString());
        if (selected.customer() != null) result.put("customerId", selected.customer().id());
        if ("host".equals(kind)) return hostProfile(user, value, selected, result);
        var modules = result.putArray("modules");
        var hosts = new TreeSet<String>();
        Map<String, Long> users = new HashMap<>(), agents = new HashMap<>(), types = new HashMap<>();
        Map<Long, Long> histogram = new TreeMap<>();
        Map<String, Long> scanned = new TreeMap<>(), unavailable = new TreeMap<>();
        long total = 0, first = 0, last = 0, undated = 0;
        boolean partial = selected.inventory().partial();
        for (var batch : selected.inventory().batches()) {
            try {
                verifyVisible(batch);
                var stats = readers.entity(batch.reader(), kind, value);
                scanned.merge(batch.key().module(), 1L, Long::sum);
                if (stats.total() == 0) continue;
                total = Math.addExact(total, stats.total());
                undated = Math.addExact(undated, stats.undated());
                first = first(first, stats.first());
                last = Math.max(last, stats.last());
                partial |= stats.partial();
                merge(users, stats.users());
                merge(agents, stats.agents());
                merge(types, stats.types());
                merge(histogram, stats.hours());
                var hit = modules.addObject().put("module", batch.key().module()).put("batchId", batch.originalId())
                        .put("batchName", batch.name()).put("count", stats.total())
                        .put("first", stats.first()).put("last", stats.last());
                var samples = hit.putArray("samples");
                for (var sample : stats.samples()) samples.addObject().put("time", sample.time())
                        .put("text", limited(sample.text())).set("reference", reference(batch, sample.table(), Long.toString(sample.id())));
                Host host = host(batch);
                if (host != null) hosts.add(host.name());
            } catch (IOException | DataAccessException missing) {
                unavailable.merge(batch.key().module(), 1L, Long::sum);
            }
        }
        result.put("found", total > 0).put("total", total).put("undatedCount", undated)
                .put("firstSeen", first).put("lastSeen", last)
                .put("partial", partial || !unavailable.isEmpty() || histogram.size() > HISTOGRAM_LIMIT);
        result.set("hosts", json.valueToTree(hosts));
        result.set("users", json.valueToTree(top(users, 10, "key")));
        result.set("uas", json.valueToTree(top(agents, 5, "ua")));
        result.set("eventTypes", json.valueToTree(top(types, 10, "key")));
        result.set("histogram", json.valueToTree(histogram.entrySet().stream().limit(HISTOGRAM_LIMIT)
                .map(e -> Map.of("hour", e.getKey(), "count", e.getValue())).toList()));
        result.set("scanned", json.valueToTree(scanned));
        result.set("unavailable", json.valueToTree(unavailable));
        recheck(user, selected);
        return result;
    }

    private ObjectNode hostProfile(String user, String value, Scope selected, ObjectNode result) {
        var batches = json.createArrayNode();
        var modules = result.putArray("modules");
        long first = 0, last = 0, events = 0;
        Host found = null;
        var scanned = new TreeMap<String, Long>();
        for (var batch : selected.inventory().batches()) {
            verifyVisible(batch);
            scanned.merge(batch.key().module(), 1L, Long::sum);
            Host host = host(batch);
            if (host == null || !host.name().equalsIgnoreCase(value)) continue;
            if (found == null) found = host;
            JsonNode range = batch.metadata().path("timeRange");
            long start = range.path(0).asLong(0), end = range.path(1).asLong(0);
            long count = batch.metadata().path("totalEvents").asLong(
                    batch.metadata().path("totalLogs").asLong(batch.metadata().path("totalRows").asLong(0)));
            first = first(first, start);
            last = Math.max(last, end);
            events = Math.addExact(events, Math.max(0, count));
            batches.addObject().put("module", batch.key().module()).put("batchId", batch.originalId())
                    .put("name", batch.name()).put("totalEvents", count).set("timeRange", range);
            modules.addObject().put("module", batch.key().module()).put("batchId", batch.originalId())
                    .put("batchName", batch.name()).put("count", count).put("first", start).put("last", end)
                    .putArray("samples");
        }
        result.put("found", found != null).put("total", events).put("firstSeen", first).put("lastSeen", last)
                .put("partial", selected.inventory().partial());
        var hosts = result.putArray("hosts");
        if (found != null) {
            hosts.add(found.name());
            var host = result.putObject("host");
            if (found.id() != 0) host.put("id", found.id());
            host.put("name", found.name()).put("firstSeen", first).put("lastSeen", last).set("batches", batches);
        }
        for (String key : List.of("users", "uas", "eventTypes", "histogram")) result.putArray(key);
        result.set("scanned", json.valueToTree(scanned));
        result.putObject("unavailable");
        recheck(user, selected);
        return result;
    }

    private Host host(Catalog.Batch batch) {
        String key = batch.key().id();
        String alias = GovernanceCustody.uuid(key) == null ? key : key.replace("-", "");
        var known = store.read(conn -> store.rows(conn, """
                SELECT DISTINCT h.id,h.name FROM host_batch b JOIN host h ON h.id=b.host_id
                WHERE b.module=? AND b.batch_id IN (?,?,?) ORDER BY h.id LIMIT 2
                """, batch.key().module(), batch.originalId(), key, alias));
        if (known.size() == 1) return new Host(known.get(0).path("id").asLong(), known.get(0).path("name").asText());
        String fallback = batch.metadata().path("hostname").asText("");
        return fallback.isBlank() ? null : new Host(0, fallback);
    }

    private ObjectNode trace(String user, JsonNode args) {
        long time = positive(args, "attackTime", 0), hours = positive(args, "windowHours", 12);
        if (time == 0 || time > 4_102_444_800L || hours > 72 || args.hasNonNull("modelType")) {
            throw reject(HttpStatus.BAD_REQUEST);
        }
        Scope selected = select(user, args, TRACE_BATCHES);
        Path temporary = null;
        try {
            temporary = Files.createTempDirectory("tracelens-trace-");
            var request = json.createObjectNode().put("attackTime", time).put("windowHours", hours);
            Path rules = snapshotRules(temporary);
            if (rules != null) request.put("configDb", rules.toString());
            var batches = request.putArray("batches");
            var actual = new LinkedHashMap<Catalog.Key, Catalog.Batch>();
            var unavailable = new TreeMap<String, Long>();
            for (var batch : selected.inventory().batches()) {
                verifyVisible(batch);
                try {
                    Path directory = traceSource(temporary, batch, actual.size(), () -> recheck(user, selected));
                    batches.addObject().put("module", batch.key().module()).put("batchId", batch.originalId())
                            .put("name", batch.name()).put("directory", directory.toString());
                    actual.put(batch.key(), batch);
                } catch (IOException | SQLException | DataAccessException missing) {
                    unavailable.merge(batch.key().module(), 1L, Long::sum);
                }
            }
            recheck(user, selected);
            var analysis = invoke(temporary, request);
            var sources = analysis.putArray("sources");
            for (var batch : actual.values()) sources.addObject()
                    .put("module", batch.key().module()).put("batchId", batch.originalId());
            if (selected.customer() != null) analysis.put("customerId", selected.customer().id());
            analysis.put("mode", "local").put("partial", selected.inventory().partial() || !unavailable.isEmpty()
                    || !analysis.path("evidenceTruncated").isEmpty()
                    || analysis.path("evidenceTotal").asLong() > analysis.path("evidenceShown").asLong());
            analysis.set("unavailable", json.valueToTree(unavailable));
            for (var item : analysis.path("evidence")) {
                if (!(item instanceof ObjectNode evidence)) continue;
                String row = evidence.path("rowId").textValue();
                String module = evidence.path("module").asText();
                var batch = actual.get(new Catalog.Key(module,
                        Workbench.identity(evidence.path("batch").asText())));
                String table = switch (module) {
                    case "windows" -> "windows_event";
                    case "linux" -> "linux_event";
                    case "middleware" -> "MiddlewareAccessLog";
                    case "database" -> "database_event";
                    case "edr" -> evidence.path("rowTable").asText("net_connect_operator");
                    default -> null;
                };
                if (row != null && batch != null && table != null) evidence.set("reference", reference(batch, table, row));
                evidence.remove("rowId");
                evidence.remove("rowTable");
            }
            recheck(user, selected);
            return analysis;
        } catch (IOException | SQLException failure) {
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Scoped trace evidence unavailable", failure);
        } finally {
            if (temporary != null) {
                try {
                    Cache.cleanup(temporary);
                } catch (IOException failure) {
                    org.slf4j.LoggerFactory.getLogger(getClass()).warn("Could not clean scoped trace scratch", failure);
                }
            }
        }
    }

    private Path traceSource(Path scratch, Catalog.Batch batch, int index, Runnable verify)
            throws SQLException, IOException {
        if (batch.pg() == null) return batch.directory();
        Path output = Files.createTempDirectory(scratch, "projected-" + index + "-");
        switch (batch.key().module()) {
            case "windows" -> projection.materializeHostEvents("windows", batch.pg(), output.resolve("win.db"));
            case "linux" -> projection.materializeHostEvents("linux", batch.pg(), output.resolve("linux.db"));
            case "middleware", "database" -> projection.materialize(batch.key().module(), batch.pg(), output);
            case "edr" -> edr.materialize(batch.pg(), "risk", output);
            default -> throw new IOException("Unsupported scoped trace source");
        }
        String module = batch.key().module();
        if (("linux".equals(module) || "windows".equals(module)) && batch.archive() != null) {
            Path retained = cache.batch(module, batch.pg(), batch.archive(), verify);
            // TLSC-03：Windows 与 Linux 对称透传 manifest.json，供 tracelens-parser 计算批次快照锚点
            copyIfPresent(retained.resolve("evidence/manifest.json"), output.resolve("manifest.json"));
            if ("windows".equals(module)) {
                Path note = retained.resolve("evidence/snapshots/win_ransom.jsonl");
                if (Files.isRegularFile(note, NO_LINKS)) {
                    Files.createDirectory(output.resolve("snapshots"));
                    copyIfPresent(note, output.resolve("snapshots/win_ransom.jsonl"));
                }
            }
        }
        if ("linux".equals(module) || "windows".equals(module)) {
            json.writeValue(output.resolve("meta.json").toFile(), batch.metadata());
        }
        return output;
    }

    private static void copyIfPresent(Path from, Path to) throws IOException {
        if (Files.isRegularFile(from, NO_LINKS)) {
            try (var input = Files.newInputStream(from, NO_LINKS); var output = Files.newOutputStream(to)) {
                Storage.copy(input, output, 16L * 1024 * 1024);
            }
        }
    }

    private Path snapshotRules(Path scratch) throws IOException, SQLException {
        if (!Files.exists(config, NO_LINKS)) return null;
        if (!Files.isRegularFile(config, NO_LINKS) || Files.isSymbolicLink(config.resolveSibling("config.db-wal"))
                || Files.isSymbolicLink(config.resolveSibling("config.db-shm"))
                || Files.isSymbolicLink(config.resolveSibling("config.db-journal"))) {
            throw new IOException("Invalid trace rule database");
        }
        try (var connection = DriverManager.getConnection("jdbc:sqlite:" + config.toUri().toASCIIString() + "?mode=ro");
             var schema = connection.createStatement()) {
            try (var table = schema.executeQuery("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='trace_rule'")) {
                if (!table.next() || table.getLong(1) == 0) return null;
            }
            Path snapshot = scratch.resolve("rules.sqlite");
            try (var backup = connection.prepareStatement("VACUUM INTO ?")) {
                backup.setString(1, snapshot.toString());
                backup.execute();
            }
            return snapshot;
        }
    }

    private ObjectNode invoke(Path scratch, JsonNode args) throws IOException {
        Path request = scratch.resolve("scope.json"), response = scratch.resolve("trace.json");
        json.writeValue(request.toFile(), args);
        var process = new ProcessBuilder(parser.toString(), "workbench", "windows", scratch.toString(),
                "scoped_trace", request.toString()).directory(scratch.toFile())
                .redirectOutput(response.toFile()).redirectError(ProcessBuilder.Redirect.DISCARD).start();
        try {
            if (!process.waitFor(25, TimeUnit.SECONDS) || process.exitValue() != 0) {
                throw new IOException("Scoped trace parser failed");
            }
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new IOException("Scoped trace interrupted", interrupted);
        } finally {
            if (process.isAlive()) process.destroyForcibly();
        }
        if (Files.size(response) > 16L * 1024 * 1024) throw new IOException("Scoped trace result too large");
        JsonNode result = json.readTree(response.toFile());
        if (!"ready".equals(result.path("status").asText()) || !(result.path("data") instanceof ObjectNode data)
                || !data.path("ruleSha256").asText().matches("[0-9a-f]{64}")) {
            throw new IOException("Invalid scoped trace result");
        }
        return data;
    }

    private Scope select(String user, JsonNode args, int limit) {
        var modules = new LinkedHashSet<>(Catalog.MODULES);
        if (args.has("modules")) {
            if (!args.path("modules").isArray() || args.path("modules").size() > Catalog.MODULES.size()) {
                throw reject(HttpStatus.BAD_REQUEST);
            }
            modules.clear();
            for (JsonNode module : args.path("modules")) modules.add(module(module));
        }
        if (args.hasNonNull("module")) modules.retainAll(Set.of(module(args.path("module"))));
        Set<Catalog.Key> keys = null;
        if (args.has("batchIds")) {
            if (!args.path("batchIds").isArray() || args.path("batchIds").size() > ENTITY_BATCHES) {
                throw reject(HttpStatus.BAD_REQUEST);
            }
            keys = new LinkedHashSet<>();
            for (JsonNode batch : args.path("batchIds")) keys.add(key(module(batch.path("module")), batch.path("batchId")));
        }
        if (args.hasNonNull("batchId")) {
            if (!args.hasNonNull("module") || keys != null) throw reject(HttpStatus.BAD_REQUEST);
            keys = new LinkedHashSet<>(Set.of(key(module(args.path("module")), args.path("batchId"))));
        }
        var selected = args.hasNonNull("customerId")
                ? collaboration.snapshot(user, positive(args, "customerId", 0)) : null;
        List<String> requested = List.copyOf(modules);
        var scope = catalog.scope(user, requested);
        if (selected != null) {
            if (keys == null) keys = selected.members();
            else keys.retainAll(selected.members());
        }
        return new Scope(scope, selected, catalog.inventory(scope, requested, keys, limit));
    }

    private void recheck(String user, Scope selected) {
        if (selected.customer() != null) collaboration.recheck(user, selected.customer());
        catalog.recheck(user, selected.grants(), selected.inventory().batches());
    }

    private void verifyVisible(Catalog.Batch batch) {
        if (!catalog.visible(batch.key())) throw reject(HttpStatus.FORBIDDEN);
    }

    private ObjectNode reference(Catalog.Batch batch, String table, String row) {
        return json.createObjectNode().put("module", batch.key().module()).put("batchId", batch.originalId())
                .put("kind", "edr".equals(batch.key().module()) ? "edr_row" : "event")
                .put("table", table).put("id", row);
    }

    private static String limited(String text) {
        if (text.length() <= 4096) return text;
        return text.substring(0, Character.isHighSurrogate(text.charAt(4095)) ? 4095 : 4096);
    }

    private static long first(long old, long next) { return next <= 0 ? old : old <= 0 ? next : Math.min(old, next); }

    private static <K> void merge(Map<K, Long> target, Map<K, Long> adds) {
        adds.forEach((key, count) -> target.merge(key, count, Long::sum));
    }

    private static List<Map<String, Object>> top(Map<String, Long> values, int count, String key) {
        return values.entrySet().stream().sorted(Map.Entry.<String, Long>comparingByValue(Comparator.reverseOrder())
                .thenComparing(Map.Entry.comparingByKey())).limit(count)
                .map(entry -> Map.<String,Object>of(key, entry.getKey(), "count", entry.getValue())).toList();
    }

    private static long positive(JsonNode args, String key, long fallback) {
        JsonNode value = args.path(key);
        if (value.isMissingNode() || value.isNull()) return fallback;
        if (!value.isIntegralNumber() || !value.canConvertToLong() || value.asLong() < 1) throw reject(HttpStatus.BAD_REQUEST);
        return value.asLong();
    }

    private static String module(JsonNode value) {
        String key = value.textValue();
        if (key == null || !Catalog.MODULES.contains(key)) throw reject(HttpStatus.BAD_REQUEST);
        return key;
    }

    private static Catalog.Key key(String module, JsonNode value) {
        String id = value.textValue();
        if (!Catalog.validId(id)) throw reject(HttpStatus.BAD_REQUEST);
        return new Catalog.Key(module, Workbench.identity(id));
    }

    private static ResponseStatusException reject(HttpStatus status) { return new ResponseStatusException(status); }
}
