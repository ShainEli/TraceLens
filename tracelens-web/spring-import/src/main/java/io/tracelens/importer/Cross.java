package io.tracelens.importer;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Semaphore;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

@Service
@ConditionalOnExpression("'${TL_CROSS_PHASE:off}' != 'off'")
class Cross {
    private static final List<String> PHASES = List.of("search", "timeline", "evidence");
    private static final LinkOption NO_LINKS = LinkOption.NOFOLLOW_LINKS;
    private static final int TIMELINE_PER_BATCH = 3000;
    private static final int TIMELINE_LIMIT = 6_000;
    private final Catalog catalog;
    private final Readers reader;
    private final Cache cache;
    private final ObjectMapper json;
    private final String phase;
    private final String profile;
    private final int batchLimit;
    private final Semaphore reads;

    record Locator(Catalog.Key batch, String table, long id) {}
    private record Selected(Catalog.Scope scope, Catalog.Inventory inventory) {}
    private record TimelineRow(Catalog.Batch batch, Readers.Row event) {}
    private record Semantic(long time, String module, String actor, String summary) {}
    private static final Comparator<TimelineRow> ORDER = Comparator.comparingLong((TimelineRow row) -> row.event().time())
            .thenComparing(row -> row.batch().key().module()).thenComparing(row -> row.batch().key().id())
            .thenComparing(row -> row.event().table()).thenComparingLong(row -> row.event().id());

    Cross(Catalog catalog, Readers reader, Cache cache, ObjectMapper json,
                @Value("${TL_CROSS_PHASE:off}") String phase,
                @Value("${TL_CROSS_PROFILE:candidate}") String profile) {
        if (!PHASES.contains(phase) || !List.of("candidate", "compatibility").contains(profile)) {
            throw new IllegalArgumentException("Invalid cross-module pilot settings");
        }
        this.catalog = catalog;
        this.reader = reader;
        this.cache = cache;
        this.json = json;
        this.phase = phase;
        this.profile = profile;
        this.batchLimit = "compatibility".equals(profile) ? 40 : 100;
        this.reads = new Semaphore("compatibility".equals(profile) ? 1 : 2, true);
    }

    String phase() { return phase; }
    String profile() { return profile; }

    Object command(String username, String command, JsonNode args) {
        int minimum = switch (command) {
            case "global_search" -> 0;
            case "unified_timeline" -> 1;
            case "cross_evidence_open" -> 2;
            default -> throw rejected(HttpStatus.NOT_FOUND);
        };
        if (PHASES.indexOf(phase) < minimum) throw rejected(HttpStatus.NOT_FOUND);
        if (!reads.tryAcquire()) throw rejected(HttpStatus.TOO_MANY_REQUESTS);
        try {
            return switch (command) {
                case "global_search" -> search(username, args);
                case "unified_timeline" -> timeline(username, args);
                default -> evidence(username, args);
            };
        } finally {
            reads.release();
        }
    }

    private Object search(String username, JsonNode args) {
        String q = optionalText(args, "q");
        if (q == null) throw rejected(HttpStatus.BAD_REQUEST);
        int samples = (int) Math.min(5L, positive(args, "samplePerBatch", 5));
        var selected = select(username, args);
        var scanned = new LinkedHashMap<String, Integer>();
        var unavailable = new LinkedHashMap<String, Integer>();
        var groups = new LinkedHashMap<String, List<ObjectNode>>();
        for (var batch : selected.inventory().batches()) {
            try {
                if (!catalog.visible(batch.key())) throw rejected(HttpStatus.FORBIDDEN);
                var found = reader.search(batch.reader(), q, samples);
                increment(scanned, batch.key().module());
                if (found.total() == 0) continue;
                var hit = json.createObjectNode().put("id", batch.originalId()).put("name", batch.name()).put("total", found.total());
                var values = hit.putArray("samples");
                for (var result : found.rows()) {
                    var sample = values.addObject().put("time", result.time()).put("text", preview(result.text()));
                    sample.set("reference", reference(batch, result));
                }
                groups.computeIfAbsent(batch.key().module(), ignored -> new ArrayList<>()).add(hit);
            } catch (IOException | DataAccessException unavailableBatch) {
                increment(unavailable, batch.key().module());
            }
        }
        catalog.recheck(username, selected.scope(), selected.inventory().batches());
        var reply = json.createObjectNode().put("q", q).put("generatedAt", Instant.now().toString())
                .put("partial", selected.inventory().partial() || !unavailable.isEmpty());
        reply.set("scanned", json.valueToTree(scanned));
        reply.set("unavailable", json.valueToTree(unavailable));
        var result = reply.putArray("modules");
        for (String module : Catalog.MODULES) {
            if (groups.containsKey(module)) result.addObject().put("module", module).set("batches", json.valueToTree(groups.get(module)));
        }
        return reply;
    }

    private Object timeline(String username, JsonNode args) {
        Long start = time(args, "timeStart"), end = time(args, "timeEnd");
        if (start != null && end != null && start > end) throw rejected(HttpStatus.BAD_REQUEST);
        long page = positive(args, "page", 1);
        int perPage = (int) Math.min(500L, positive(args, "perPage", 50));
        var query = new Readers.Filter(start, end, optionalText(args, "q"),
                optionalText(args, "ip"), optionalText(args, "user"));
        var selected = select(username, args);
        var scanned = new LinkedHashMap<String, Integer>();
        var unavailable = new LinkedHashMap<String, Integer>();
        var truncated = new LinkedHashMap<String, Integer>();
        var undated = new LinkedHashMap<String, Long>();
        var earliest = new java.util.PriorityQueue<TimelineRow>(ORDER.reversed());
        boolean globalLimit = false;
        for (var batch : selected.inventory().batches()) {
            try {
                if (!catalog.visible(batch.key())) throw rejected(HttpStatus.FORBIDDEN);
                var found = reader.timeline(batch.reader(), query, TIMELINE_PER_BATCH);
                increment(scanned, batch.key().module());
                if (found.truncated()) increment(truncated, batch.key().module());
                if (found.undated() > 0) undated.merge(batch.key().module(), found.undated(), Long::sum);
                for (var event : found.rows()) {
                    if (event.time() <= 0) continue;
                    var match = new TimelineRow(batch, event);
                    if (earliest.size() == TIMELINE_LIMIT) {
                        globalLimit = true;
                        if (ORDER.compare(match, earliest.peek()) >= 0) continue;
                        earliest.poll();
                    }
                    earliest.add(match);
                }
            } catch (IOException | DataAccessException unavailableBatch) {
                increment(unavailable, batch.key().module());
            }
        }
        var rows = new ArrayList<>(earliest);
        rows.sort(ORDER);
        Set<Semantic> unique = new HashSet<>();
        rows.removeIf(row -> !unique.add(new Semantic(row.event().time(), row.batch().key().module(),
                row.event().actor(), row.event().summary())));
        int from = page > rows.size() / perPage + 1L ? rows.size() : (int) Math.min(rows.size(), (page - 1) * perPage);
        int to = Math.min(rows.size(), from + perPage);
        long undatedCount = undated.values().stream().mapToLong(Long::longValue).sum();
        var reply = json.createObjectNode().put("total", rows.size()).put("page", page).put("perPage", perPage)
                .put("undatedCount", undatedCount)
                .put("partial", globalLimit || selected.inventory().partial() || !unavailable.isEmpty() || !truncated.isEmpty());
        reply.set("scanned", json.valueToTree(scanned));
        reply.set("unavailable", json.valueToTree(unavailable));
        reply.set("truncated", json.valueToTree(truncated));
        reply.set("undated", json.valueToTree(undated));
        var data = reply.putArray("data");
        for (TimelineRow match : rows.subList(from, to)) {
            var row = match.event();
            var batch = match.batch();
            var item = data.addObject().put("time", row.time()).put("module", batch.key().module())
                    .put("batchId", batch.originalId()).put("batchName", batch.name()).put("kind", row.kind())
                    .put("desc", preview(row.desc())).put("actor", preview(row.actor())).put("summary", preview(row.summary()));
            item.set("reference", reference(batch, row));
        }
        catalog.recheck(username, selected.scope(), selected.inventory().batches());
        return reply;
    }

    private Object evidence(String username, JsonNode args) {
        Locator source = locator(args.path("source")), target = locator(args.path("target"));
        List<String> modules = source.batch().module().equals(target.batch().module())
                ? List.of(source.batch().module()) : List.of(source.batch().module(), target.batch().module());
        var scope = catalog.scope(username, modules);
        if (!scope.allows(source.batch()) || !scope.allows(target.batch())) throw rejected(HttpStatus.FORBIDDEN);
        var from = catalog.required(scope, source.batch());
        var to = source.batch().equals(target.batch()) ? from : catalog.required(scope, target.batch());
        if (!source.equals(target) && !linked(from, to)) throw rejected(HttpStatus.FORBIDDEN);
        try {
            var found = reader.lookup(to.reader(), target.table(), target.id());
            if (found == null) throw rejected(HttpStatus.NOT_FOUND);
            if (!source.equals(target) && reader.lookup(from.reader(), source.table(), source.id()) == null) {
                throw rejected(HttpStatus.NOT_FOUND);
            }
            var event = json.createObjectNode().put("id", Long.toString(found.id())).put("time", found.time())
                    .put("kind", found.kind()).put("desc", found.desc()).put("table", found.table())
                    .put("actor", found.actor()).put("summary", found.summary()).put("text", found.text())
                    .put("ip", found.ip()).put("user", found.user());
            var used = List.of(from, to);
            var proof = proof(to, found.sourcePath(), () -> catalog.recheck(username, scope, used));
            catalog.recheck(username, scope, used);
            return Map.of("event", event, "target", reference(to, found), "evidence", proof);
        } catch (IOException | DataAccessException unavailable) {
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Evidence row unavailable", unavailable);
        }
    }

    private Map<String, ?> proof(Catalog.Batch batch, String path, Runnable authorized) throws IOException {
        if (path == null || path.isBlank()) return absent("unregistered");
        if (path.contains("\\") || path.contains(":") || path.codePoints().anyMatch(Character::isISOControl)) {
            return absent("corrupt");
        }
        Path relative = Path.of(path);
        if (relative.isAbsolute() || !relative.normalize().equals(relative) || path.startsWith("/") || path.contains("//")) {
            return absent("corrupt");
        }
        Path directory = batch.directory();
        java.util.Properties verified = null;
        if (batch.pg() != null) {
            if (batch.archive() == null) return absent("unavailable");
            try {
                directory = cache.batch(batch.key().module(), batch.pg(), batch.archive(), authorized);
                verified = Cache.memberHashes(directory);
            } catch (IOException failure) {
                String detail = failure.getMessage();
                return absent(detail != null && (detail.contains("mismatch") || detail.startsWith("Invalid"))
                        ? "corrupt" : "unavailable");
            }
        }
        if (directory == null) return absent("unavailable");
        Path manifest = directory.resolve("manifest.json");
        if (!Files.isRegularFile(manifest, NO_LINKS)) return absent("unregistered");
        if (Files.size(manifest) > 8L * 1024 * 1024) return absent("corrupt");
        if (verified != null && !matchesFingerprint(manifest, verified.getProperty("manifest.json"))) return absent("corrupt");
        boolean declared = false;
        try {
            for (var registered : json.readTree(manifest.toFile()).path("evidenceFiles")) {
                if (path.equals(registered.textValue())) {
                    declared = true;
                    break;
                }
            }
        } catch (IOException error) {
            return absent("corrupt");
        }
        if (!declared) return absent("unregistered");
        Path file = directory;
        for (Path part : relative) {
            if (".".equals(part.toString()) || "..".equals(part.toString())) return absent("corrupt");
            file = file.resolve(part);
            if (Files.isSymbolicLink(file)) return absent("corrupt");
        }
        if (!Files.isRegularFile(file, NO_LINKS)) return absent("missing");
        try (var contents = Files.newInputStream(file)) {
            var digest = Storage.copy(contents, OutputStream.nullOutputStream(), 8L * 1024 * 1024 * 1024);
            if (verified != null && !digest.sha().equals(verified.getProperty(path))) return absent("corrupt");
            return Map.of("available", true, "sourcePath", path, "size", digest.size(), "sha256", digest.sha(), "reason", "ready");
        }
    }

    private static boolean matchesFingerprint(Path file, String expected) throws IOException {
        try (var contents = Files.newInputStream(file)) {
            return Storage.copy(contents, OutputStream.nullOutputStream(), 8L * 1024 * 1024).sha().equals(expected);
        }
    }

    private static String preview(String text) {
        if (text == null || text.length() <= 2048) return text;
        int cut = Character.isHighSurrogate(text.charAt(2047)) ? 2047 : 2048;
        return text.substring(0, cut) + "…";
    }

    private static boolean linked(Catalog.Batch from, Catalog.Batch to) {
        if (from.key().module().equals(to.key().module())) return false;
        String field = switch (to.key().module()) {
            case "edr" -> "edrBatch";
            case "database" -> "dbBatch";
            case "middleware" -> "middlewareBatch";
            default -> "";
        };
        return !field.isEmpty() && to.key().id().equals(Workbench.identity(from.metadata().path(field).asText("")));
    }

    private Selected select(String username, JsonNode args) {
        List<String> modules = modules(args);
        Set<Catalog.Key> keys = selectors(args);
        var scope = catalog.scope(username, modules);
        return new Selected(scope, catalog.inventory(scope, modules, keys, batchLimit));
    }

    private static List<String> modules(JsonNode args) {
        JsonNode value = args.path("modules");
        if (value.isMissingNode()) return Catalog.MODULES;
        if (!value.isArray() || value.size() > Catalog.MODULES.size()) throw rejected(HttpStatus.BAD_REQUEST);
        var modules = new LinkedHashSet<String>();
        for (JsonNode item : value) {
            if (!item.isTextual() || !Catalog.MODULES.contains(item.asText())) throw rejected(HttpStatus.BAD_REQUEST);
            modules.add(item.asText());
        }
        return List.copyOf(modules);
    }

    private static Set<Catalog.Key> selectors(JsonNode args) {
        JsonNode value = args.path("batchIds");
        if (value.isMissingNode()) return null;
        if (!value.isArray() || value.size() > 100) throw rejected(HttpStatus.BAD_REQUEST);
        var selected = new LinkedHashSet<Catalog.Key>();
        for (var item : value) selected.add(key(item));
        return selected;
    }

    private ObjectNode reference(Catalog.Batch batch, Readers.Row row) {
        return json.createObjectNode().put("module", batch.key().module()).put("batchId", batch.originalId())
                .put("kind", rowKind(batch.key().module(), row.table())).put("table", row.table())
                .put("id", Long.toString(row.id()));
    }

    private static String rowKind(String module, String table) {
        return "edr".equals(module) ? "edr_row" : "MiddlewareErrorEvent".equals(table) ? "error" : "event";
    }

    private static Catalog.Key key(JsonNode args) {
        if (!args.isObject()) throw rejected(HttpStatus.BAD_REQUEST);
        String module = args.path("module").textValue(), id = args.path("batchId").textValue();
        if (module == null || !Catalog.MODULES.contains(module) || !Catalog.validId(id)) {
            throw rejected(HttpStatus.BAD_REQUEST);
        }
        return new Catalog.Key(module, Workbench.identity(id));
    }

    private static Locator locator(JsonNode args) {
        var key = key(args);
        var id = args.path("id");
        long serial;
        try {
            if (id.isIntegralNumber() && id.canConvertToLong()) serial = id.longValue();
            else if (id.isTextual() && id.asText().matches("[0-9]{1,19}")) serial = Long.parseLong(id.asText());
            else throw rejected(HttpStatus.BAD_REQUEST);
        } catch (NumberFormatException invalid) {
            throw rejected(HttpStatus.BAD_REQUEST);
        }
        String kind = args.path("kind").textValue(), table = args.path("table").textValue();
        if (serial < 0 || kind == null || (table != null && (table.isBlank() || table.length() > 128
                || table.codePoints().anyMatch(Character::isISOControl)))) throw rejected(HttpStatus.BAD_REQUEST);
        String expected = switch (key.module()) {
            case "windows" -> "windows_event";
            case "linux" -> "linux_event";
            case "middleware" -> "error".equals(kind) ? "MiddlewareErrorEvent" : "MiddlewareAccessLog";
            case "database" -> "database_event";
            default -> table;
        };
        if (expected == null || !kind.equals(rowKind(key.module(), expected)) || (table != null && !expected.equals(table))) {
            throw rejected(HttpStatus.BAD_REQUEST);
        }
        return new Locator(key, expected, serial);
    }

    private static String optionalText(JsonNode args, String name) {
        JsonNode value = args.path(name);
        if (value.isMissingNode() || value.isNull()) return null;
        if (!value.isTextual() || value.asText().length() > 512 || value.asText().indexOf(0) >= 0) {
            throw rejected(HttpStatus.BAD_REQUEST);
        }
        String text = value.asText().trim();
        return text.isEmpty() ? null : text;
    }

    private static Long time(JsonNode args, String name) {
        JsonNode value = args.path(name);
        if (value.isMissingNode() || value.isNull()) return null;
        if (!value.isIntegralNumber() || !value.canConvertToLong() || value.longValue() < 0) throw rejected(HttpStatus.BAD_REQUEST);
        return value.longValue();
    }

    private static long positive(JsonNode args, String name, long fallback) {
        Long value = time(args, name);
        if (value == null) return fallback;
        if (value == 0) throw rejected(HttpStatus.BAD_REQUEST);
        return value;
    }

    private static Map<String, ?> absent(String status) { return Map.of("available", false, "reason", status); }

    private static void increment(Map<String, Integer> counters, String key) { counters.merge(key, 1, Integer::sum); }

    private static ResponseStatusException rejected(HttpStatus status) { return new ResponseStatusException(status); }
}
