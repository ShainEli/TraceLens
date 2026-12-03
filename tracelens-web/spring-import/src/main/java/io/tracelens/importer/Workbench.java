package io.tracelens.importer;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.function.Predicate;
import java.util.regex.Pattern;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

@Service
@ConditionalOnProperty(name = "TL_WORKBENCH_ENABLED", havingValue = "true")
class Workbench {
    private static final Pattern ID = Pattern.compile("[A-Za-z0-9-]{1,64}");
    private static final Pattern UUID_ID = Pattern.compile("(?i)[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}|[0-9a-f]{32}");
    private static final LinkOption NO_LINKS = LinkOption.NOFOLLOW_LINKS;
    private static final Set<String> STATUSES = Set.of("ready", "empty", "unavailable", "missing", "corrupt");
    private static final Set<String> ARTIFACTS = Set.of("system", "process", "network", "service", "browser", "ransom");

    private final JdbcTemplate pg;
    private final ObjectMapper json;
    private final Statistics statistics;
    private final Projection projection;
    private final EdrProjection edrProjection;
    private final Cache cache;
    private final Path data;
    private final Path parser;
    private final boolean governance;
    private final long workbenchTimeoutSeconds;
    private final long workbenchResponseBytes;

    Workbench(JdbcTemplate pg, ObjectMapper json, Statistics statistics, Projection projection,
                    EdrProjection edrProjection, Cache cache,
                    @Value("${TL_PILOT_DATA}") Path root, @Value("${TL_PARSER_BIN}") Path parser,
                    @Value("${TL_GOVERNANCE:off}") String governance,
                    @Value("${TL_WORKBENCH_TIMEOUT_SECONDS:25}") long workbenchTimeoutSeconds,
                    @Value("${TL_WORKBENCH_RESPONSE_MB:32}") long workbenchResponseMb) {
        this.pg = pg;
        this.json = json;
        this.statistics = statistics;
        this.projection = projection;
        this.edrProjection = edrProjection;
        this.cache = cache;
        this.data = root.toAbsolutePath().normalize().resolve("data");
        this.parser = parser.toAbsolutePath().normalize();
        this.governance = !"off".equals(governance);
        if (workbenchTimeoutSeconds < 1) throw new IllegalArgumentException("Workbench timeout must be positive");
        this.workbenchTimeoutSeconds = workbenchTimeoutSeconds;
        if (workbenchResponseMb < 1) throw new IllegalArgumentException("Workbench response budget must be positive");
        this.workbenchResponseBytes = workbenchResponseMb * 1024 * 1024;
    }

    private record Batch(UUID id, boolean ready, String objectKey, boolean spring) {}
    private record Timeline(ObjectNode payload, String linkedEdr) {}

    static boolean canOpen(String module) {
        return "windows".equals(module) || "linux".equals(module)
                || "middleware".equals(module) || "database".equals(module) || "edr".equals(module);
    }

    Object fileline(String module, String id, Predicate<String> allowEdr) {
        return timeline(module, id, allowEdr).payload();
    }

    ObjectNode compare(String module, String left, String right) {
        Batch a = batch(module, left), b = batch(module, right);
        try {
            Path first = directory(module, left, a), second = directory(module, right, b);
            if (first == null || second == null) return json.createObjectNode().put("evidenceStatus", "unavailable");
            Path scratch = Files.createTempDirectory("tracelens-diff-");
            try {
                var args = json.createObjectNode().put("otherDir", second.toString());
                attachEvents(args, "eventDb", module, a, scratch.resolve("a.sqlite"));
                attachEvents(args, "otherEventDb", module, b, scratch.resolve("b.sqlite"));
                return payload(run(module, first, "diff_batches", args));
            } finally {
                Cache.cleanup(scratch);
            }
        } catch (IOException | SQLException e) {
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Evidence unavailable", e);
        }
    }

    Object supplementReference(String module, String id, JsonNode args, Predicate<String> allowEdr) {
        String key = PilotIdentity.requiredText(args, "itemKey", 4096);
        if ("fileline".equals(args.path("kind").asText())) {
            var timeline = timeline(module, id, allowEdr);
            for (JsonNode item : timeline.payload().path("items")) {
                if (key.equals(item.path("basename").textValue())) {
                    return resolveWitness(module, id, item.path("provenance"), timeline.linkedEdr(), allowEdr);
                }
            }
        } else {
            String category = PilotIdentity.requiredText(args, "category", 64);
            String a = PilotIdentity.requiredText(args, "a", 64);
            String b = PilotIdentity.requiredText(args, "b", 64);
            String side = args.path("side").asText("");
            String field = switch (side) {
                case "a" -> "removed";
                case "b" -> "added";
                default -> throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
            };
            if (!identity(id).equals(identity("a".equals(side) ? a : b))) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
            }
            for (JsonNode kind : compare(module, a, b).path("kinds")) {
                if (!category.equals(kind.path("kind").textValue())) continue;
                for (JsonNode item : kind.path(field)) {
                    if (key.equals(item.path("key").textValue())) {
                        return resolveWitness(module, id, item.path("provenance"), null, allowEdr);
                    }
                }
            }
        }
        throw new ResponseStatusException(HttpStatus.NOT_FOUND);
    }

    private Object resolveWitness(String module, String id, JsonNode witness, String relatedEdr,
                                  Predicate<String> allowEdr) {
        String kind = witness.path("kind").asText("");
        var args = json.createObjectNode().put("module", module).put("kind", kind);
        if ("event".equals(kind) && witness.path("id").canConvertToLong()) {
            args.set("id", witness.path("id"));
        } else if ("artifact".equals(kind)) {
            String artifact = witness.path("artifactKind").textValue();
            if (artifact == null || !ARTIFACTS.contains(artifact)) return absent("unregistered");
            args.put("artifactKind", artifact);
        } else if ("edr".equals(kind) && relatedEdr != null && allowEdr.test(relatedEdr)
                && witness.path("id").canConvertToLong()) {
            args.put("module", "edr").put("kind", "edr_row").put("table", witness.path("table").asText("processes"));
            args.set("id", witness.path("id"));
            Object source = reference("edr", relatedEdr, args);
            if (!allowEdr.test(relatedEdr)) throw new ResponseStatusException(HttpStatus.FORBIDDEN);
            return source;
        } else {
            return absent("unregistered");
        }
        return reference(module, id, args);
    }

    private Timeline timeline(String module, String id, Predicate<String> allowEdr) {
        Batch batch = batch(module, id);
        try {
            Path directory = directory(module, id, batch);
            if (directory == null) return new Timeline(json.createObjectNode().put("evidenceStatus", "unavailable"), null);
            Path scratch = Files.createTempDirectory("tracelens-fileline-");
            try {
                var args = json.createObjectNode().put("batchId", id);
                attachEvents(args, "eventDb", module, batch, scratch.resolve("events.sqlite"));
                String related = relatedEdr(directory, allowEdr, scratch, args);
                ObjectNode result = payload(run(module, directory, "fileline", args));
                if (related != null && !allowEdr.test(related)) throw new ResponseStatusException(HttpStatus.FORBIDDEN);
                return new Timeline(result, related);
            } finally {
                Cache.cleanup(scratch);
            }
        } catch (IOException | SQLException e) {
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Evidence unavailable", e);
        }
    }

    private void attachEvents(ObjectNode args, String key, String module, Batch batch, Path file) throws SQLException {
        if (batch.ready()) {
            projection.materializeHostEvents(module, batch.id(), file);
            args.put(key, file.toString());
        }
    }

    private String relatedEdr(Path directory, Predicate<String> allowed, Path scratch, ObjectNode args)
            throws IOException, SQLException {
        Path meta = directory.resolve("meta.json");
        if (!Files.isRegularFile(meta, NO_LINKS)) return null;
        JsonNode body = json.readTree(meta.toFile());
        String id = body == null ? null : body.path("edrBatch").textValue();
        if (id == null || !ID.matcher(id).matches() || !allowed.test(id)) return null;
        Batch batch = batch("edr", id);
        if (batch.ready()) {
            Path target = Files.createDirectory(scratch.resolve("related-edr"));
            edrProjection.materialize(batch.id(), "fileline", target);
            args.put("edrDb", target.resolve("edr.db").toString());
        } else {
            Path folder = directory("edr", id, batch);
            if (folder == null) return null;
            args.put("edrDb", folder.resolve("edr.db").toString());
        }
        return id;
    }

    Object read(String module, String operation, String id, JsonNode args) {
        Batch batch = batch(module, id);
        boolean edr = "edr".equals(module);
        boolean report = edr || "middleware".equals(module) || "database".equals(module);
        if (batch.ready()) {
            if (report) {
                try {
                    Path scratch = Files.createTempDirectory("tracelens-pg-report-");
                    try {
                        if (edr) edrProjection.materialize(batch.id(), operation, scratch);
                        else projection.materialize(module, batch.id(), scratch);
                        return payload(run(module, scratch, operation, args));
                    } finally {
                        Cache.cleanup(scratch);
                    }
                } catch (IOException | SQLException e) {
                    throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Evidence unavailable", e);
                }
            }
            if ("stats".equals(operation)) return statistics.summarize(module, batch.id());
            if ("linux".equals(module) && "host_summary".equals(operation)) return statistics.linuxHost(batch.id());
        }
        if ("artifact".equals(operation) && !ARTIFACTS.contains(args.path("kind").asText(""))) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        }
        try {
            Path directory = directory(module, id, batch);
            if (directory == null) return Map.of("evidenceStatus", "unavailable");
            return payload(run(module, directory, operation, args));
        } catch (IOException e) {
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Evidence unavailable", e);
        }
    }

    Object reference(String module, String id, JsonNode args) {
        Batch batch = batch(module, id);
        if (!module.equals(args.path("module").asText())) throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        String kind = args.path("kind").asText("");
        String source;
        String state = "ready";
        if ("edr".equals(module) && "edr_row".equals(kind)) {
            long event = number(args);
            String table = PilotIdentity.requiredText(args, "table", 512);
            if (!batch.ready()) return absent("unregistered");
            List<String> paths = pg.query("""
                    SELECT source_path FROM ev_edr_rows WHERE batch_id=? AND table_name=? AND id=?
                    """, (row, index) -> row.getString(1), batch.id(), table, event);
            if (paths.isEmpty()) throw new ResponseStatusException(HttpStatus.NOT_FOUND);
            source = paths.get(0);
            if (source == null || source.isBlank()) return absent("unregistered");
        } else if ("event".equals(kind) || ("error".equals(kind) && "middleware".equals(module))) {
            long event = number(args);
            if (!batch.ready()) return absent("unregistered");
            String table = switch (module) {
                case "windows" -> "ev_windows";
                case "linux" -> "ev_linux";
                case "middleware" -> "error".equals(kind) ? "ev_middleware_errors" : "ev_middleware";
                case "database" -> "ev_database";
                default -> throw new IllegalArgumentException("Unsupported evidence module");
            };
            List<String> paths = pg.query("SELECT source_path FROM " + table + " WHERE batch_id=? AND id=?",
                    (row, index) -> row.getString(1), batch.id(), event);
            if (paths.isEmpty()) throw new ResponseStatusException(HttpStatus.NOT_FOUND);
            source = paths.get(0);
            if (source == null || source.isBlank()) return absent("unregistered");
        } else if (("windows".equals(module) || "linux".equals(module))
                && ("process".equals(kind) || "artifact".equals(kind))) {
            source = null;
        } else {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        }
        try {
            Path directory = directory(module, id, batch);
            if (directory == null) return absent("unavailable");
            if (source == null) {
                String artifact = "process".equals(kind) ? "process" : args.path("artifactKind").asText("");
                if (!ARTIFACTS.contains(artifact)) throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
                if ("process".equals(kind)) {
                    long pid = number(args);
                    var tree = run(module, directory, "process_tree", json.createObjectNode());
                    var nodes = tree.path("data").path("nodes");
                    if (!nodes.isArray()) return absent(status(tree));
                    boolean identified = false;
                    for (JsonNode node : nodes) {
                        if (node.path("pid").isIntegralNumber() && node.path("pid").longValue() == pid) {
                            identified = true;
                            break;
                        }
                    }
                    if (!identified) return absent("unregistered");
                }
                JsonNode resolved = run(module, directory, "artifact_source", json.createObjectNode().put("kind", artifact));
                state = status(resolved);
                source = resolved.path("sourcePath").textValue();
                if (source == null) return absent(state);
            } else if (!declared(directory, source)) {
                return absent("missing");
            }
            Path file = evidenceFile(directory, source);
            if (file == null) return absent("missing");
            try (var stream = Files.newInputStream(file)) {
                var digest = Storage.copy(stream, OutputStream.nullOutputStream(), 8L * 1024 * 1024 * 1024);
                return Map.of("available", true, "sourcePath", source, "size", digest.size(),
                        "sha256", digest.sha(), "reason", state);
            }
        } catch (IOException e) {
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Evidence unavailable", e);
        }
    }

    private boolean declared(Path directory, String source) throws IOException {
        Path manifest = directory.resolve("manifest.json");
        if (!Files.isRegularFile(manifest, NO_LINKS)) return false;
        JsonNode list = json.readTree(manifest.toFile()).path("evidenceFiles");
        for (JsonNode file : list) {
            if (source.equals(file.textValue())) return true;
        }
        return false;
    }

    private static Path evidenceFile(Path root, String relative) {
        if (relative.isBlank() || relative.contains("\\") || relative.contains(":") || relative.indexOf('\0') >= 0) return null;
        Path name = Path.of(relative);
        if (name.isAbsolute() || !name.normalize().equals(name)) return null;
        Path current = root;
        for (Path segment : name) {
            current = current.resolve(segment);
            if (!current.startsWith(root) || Files.isSymbolicLink(current)) return null;
        }
        return Files.isRegularFile(current, NO_LINKS) ? current : null;
    }

    private Batch batch(String module, String id) {
        if (!canOpen(module) || !ID.matcher(id).matches()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        }
        String canonical = identity(id);
        if (UUID_ID.matcher(canonical).matches()) {
            UUID uuid = UUID.fromString(canonical);
            List<Batch> matches = pg.query("""
                    SELECT COALESCE(e.status='ready' AND b.status IN ('ready','archived'),false),
                        b.object_key, COALESCE(b.meta->>'importer'='spring',false)
                    FROM batches b LEFT JOIN batch_events e ON b.id=e.batch_id AND b.module=e.module
                    WHERE b.id=? AND b.module=?
                    """, (r, index) -> new Batch(uuid, r.getBoolean(1), r.getString(2), r.getBoolean(3)), uuid, module);
            if (!matches.isEmpty()) {
                Batch batch = matches.get(0);
                if (batch.spring() && !batch.ready()) throw new ResponseStatusException(HttpStatus.NOT_FOUND);
                return batch;
            }
        }
        return new Batch(null, false, null, false);
    }

    private Path directory(String module, String id, Batch batch) throws IOException {
        if (batch.ready() && batch.objectKey() != null) {
            return cache.batch(module, batch.id(), batch.objectKey(), () -> {
                if (governance && Boolean.TRUE.equals(pg.queryForObject("""
                        SELECT EXISTS (SELECT 1 FROM batch_governance WHERE module=? AND batch_key=? AND state<>'active')
                        """, Boolean.class, module, identity(id)))) {
                    throw new ResponseStatusException(HttpStatus.NOT_FOUND);
                }
            });
        }
        Path root = data.resolve(switch (module) {
            case "middleware" -> "web";
            case "database" -> "db";
            default -> module;
        });
        if (!Files.isDirectory(data, NO_LINKS) || !Files.isDirectory(root, NO_LINKS)) return null;
        String canonical = identity(id);
        try (var paths = Files.list(root)) {
            var valid = paths.filter(path -> Files.isDirectory(path, NO_LINKS)
                    && canonical.equals(identity(path.getFileName().toString()))).limit(2).toList();
            if (valid.size() != 1) return null;
            Path directory = valid.get(0);
            String legacyDb = switch (module) {
                case "windows" -> "win.db";
                case "linux" -> "linux.db";
                case "middleware" -> "log.db";
                case "database" -> "db.db";
                case "edr" -> "edr.db";
                default -> throw new IllegalArgumentException("Unsupported evidence module");
            };
            if (!batch.ready() && !Files.isRegularFile(directory.resolve(legacyDb), NO_LINKS)) return null;
            for (String suffix : List.of("-wal", "-shm", "-journal")) {
                if (Files.isSymbolicLink(directory.resolve(legacyDb + suffix))) return null;
            }
            return directory;
        }
    }

    JsonNode run(String module, Path directory, String operation, JsonNode args) throws IOException {
        JsonNode result = invoke(args, "workbench", module, directory.toString(), operation);
        if (result == null || !STATUSES.contains(result.path("status").asText())) {
            throw new IOException("Invalid workbench response");
        }
        return result;
    }

    JsonNode compileTemplate(JsonNode args) {
        try {
            JsonNode compiled = invoke(args, "middleware-template");
            if (compiled == null || !compiled.path("pattern").isTextual()) {
                throw new IOException("Invalid template output");
            }
            return compiled;
        } catch (IOException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Template could not be compiled", e);
        }
    }

    ObjectNode validateMiddlewareRule(JsonNode args) {
        Path scratch = null;
        try {
            String pattern = args.path("pattern").asText("");
            String timeFormat = args.path("timeFormat").asText("");
            String type = args.path("middlewareType").asText("");
            if (pattern.isEmpty() || pattern.length() > 65536 || timeFormat.isBlank() || timeFormat.length() > 128
                    || type.isBlank() || type.length() > 128 || args.path("sampleLines").size() > 100) {
                throw new IOException("Invalid middleware rule");
            }
            scratch = Files.createTempDirectory("tracelens-middleware-rule-");
            Path source = scratch.resolve("sample.log"), output = scratch.resolve("output");
            var lines = new StringBuilder();
            if (args.path("sampleLines").isArray()) {
                for (var line : args.path("sampleLines")) {
                    if (!line.isTextual() || line.asText().length() > 65536 || lines.length() > 1024 * 1024) {
                        throw new IOException("Invalid middleware sample");
                    }
                    lines.append(line.asText()).append('\n');
                }
            }
            if (lines.isEmpty()) lines.append("fixture\n");
            Files.writeString(source, lines.toString());
            var snapshot = json.createObjectNode().put("version", "validation-v1");
            snapshot.putArray("rules").addObject().put("id", 1).put("pattern", pattern)
                    .put("timeFormat", timeFormat).put("middlewareType", type).put("enabled", true);
            Path frozen = scratch.resolve("rules.json");
            json.writeValue(frozen.toFile(), snapshot);
            ParserRunner.run(parser.toString(), BatchImportService.Module.MIDDLEWARE, source, output, json,
                    (stage, percent) -> { }, 25, frozen);
            JsonNode manifest = json.readTree(output.resolve("manifest.json").toFile());
            int hits = manifest.path("totalLogs").asInt();
            var response = json.createObjectNode().put("valid", true).put("sampleHit", hits)
                    .put("totalLogs", hits).put("totalErrors", manifest.path("totalErrors").asInt());
            if (hits == 0) response.putArray("warnings").add("样例未产生访问事件，请核对命名组与时间格式");
            return response;
        } catch (InterruptedException error) {
            Thread.currentThread().interrupt();
            return json.createObjectNode().put("valid", false).put("error", "规则验证已中断");
        } catch (Exception error) {
            return json.createObjectNode().put("valid", false).put("error", "规则或样例无法由当前解析器处理");
        } finally {
            if (scratch != null) {
                try {
                    Cache.cleanup(scratch);
                } catch (IOException ignored) { }
            }
        }
    }

    private ObjectNode payload(JsonNode result) {
        ObjectNode body = result.path("data") instanceof ObjectNode object ? object : json.createObjectNode();
        body.put("evidenceStatus", status(result));
        return body;
    }

    private JsonNode invoke(JsonNode args, String... arguments) throws IOException {
        byte[] input = json.writeValueAsBytes(args);
        boolean edrEvidence = arguments.length == 4 && "workbench".equals(arguments[0])
                && "edr".equals(arguments[1]) && "analysis_evidence".equals(arguments[3]);
        if (input.length > (edrEvidence ? 1024 * 1024 : 64 * 1024)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        }
        Path temporary = Files.createTempDirectory("tracelens-workbench-");
        try {
            Path request = temporary.resolve("request.json"), response = temporary.resolve("response.json");
            Files.write(request, input);
            var command = new ArrayList<String>();
            command.add(parser.toString());
            command.addAll(Arrays.asList(arguments));
            command.add(request.toString());
            var process = new ProcessBuilder(command).directory(temporary.toFile())
                    .redirectOutput(response.toFile()).redirectError(ProcessBuilder.Redirect.DISCARD).start();
            try {
                // Pilot fixtures finish well inside the 25 s default; large real libraries
                // (e.g. a 520k-process EDR tree) need a deployment-level budget instead.
                if (!process.waitFor(workbenchTimeoutSeconds, TimeUnit.SECONDS) || process.exitValue() != 0) {
                    throw new IOException("Workbench parser failed");
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IOException("Workbench parser interrupted", e);
            } finally {
                if (process.isAlive()) process.destroyForcibly();
            }
            if (Files.size(response) > workbenchResponseBytes) throw new IOException("Workbench response too large");
            return json.readTree(response.toFile());
        } finally {
            Cache.cleanup(temporary);
        }
    }

    static String identity(String id) {
        if (!UUID_ID.matcher(id).matches()) return id;
        String digits = id.replace("-", "").toLowerCase(Locale.ROOT);
        return digits.replaceFirst("^(.{8})(.{4})(.{4})(.{4})(.{12})$", "$1-$2-$3-$4-$5");
    }

    JsonNode governanceRead(String module, String id, String operation, ObjectNode args) throws IOException {
        Batch batch = batch(module, id);
        if ("health".equals(operation)) return run(module, data.getParent(), operation, args);
        if (!batch.ready()) {
            Path local = directory(module, id, batch);
            if (local == null) return json.createObjectNode().put("evidenceStatus", "unavailable");
            return run(module, local, operation, args);
        }
        Path scratch = Files.createTempDirectory("tracelens-risk-");
        try {
            switch (module) {
                case "windows" -> projection.materializeHostEvents(module, batch.id(), scratch.resolve("win.db"));
                case "linux" -> projection.materializeHostEvents(module, batch.id(), scratch.resolve("linux.db"));
                case "edr" -> edrProjection.materialize(batch.id(), operation, scratch);
                default -> projection.materialize(module, batch.id(), scratch);
            }
            if ("windows".equals(module) || "linux".equals(module)) {
                Path source = directory(module, id, batch);
                if (source != null) {
                    Path note = evidenceFile(source, "evidence/snapshots/win_ransom.jsonl");
                    if (note == null) note = evidenceFile(source, "snapshots/win_ransom.jsonl");
                    if (note != null && "windows".equals(module)) {
                        Files.createDirectory(scratch.resolve("snapshots"));
                        Files.copy(note, scratch.resolve("snapshots/win_ransom.jsonl"));
                    }
                    if ("linux".equals(module)) {
                        Path manifest = evidenceFile(source, "evidence/manifest.json");
                        if (manifest == null) manifest = evidenceFile(source, "manifest.json");
                        if (manifest != null) Files.copy(manifest, scratch.resolve("manifest.json"));
                    }
                }
            }
            return run(module, scratch, operation, args);
        } catch (SQLException failure) {
            throw new IOException("Risk evidence unavailable", failure);
        } finally {
            Cache.cleanup(scratch);
        }
    }

    private static long number(JsonNode args) {
        JsonNode id = args.path("id");
        if (!id.isIntegralNumber() || !id.canConvertToLong() || id.longValue() < 0) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        }
        return id.longValue();
    }

    private static String status(JsonNode result) {
        return result.path("status").asText();
    }

    private static Map<String, Object> absent(String reason) {
        return Map.of("available", false, "reason", reason.equals("ready") ? "unregistered" : reason);
    }
}
