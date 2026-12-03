package io.tracelens.importer;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.SQLException;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

/**
 * Read-only investigation tools for the customer multi-host agent session. Every tool is
 * confined to the session's explicit member batches: an explicit batch_id must belong to the
 * member set, module-specific tools resolve a member of that module, and global_search is
 * post-filtered to members. Results are bounded and turns are sanitized upstream.
 */
@Component
@ConditionalOnProperty(name = "TL_CUSTOMER_ANALYSIS_ENABLED", havingValue = "true")
class CustomerTools {
    private static final Map<String, List<String>> INPUTS = Map.ofEntries(
            Map.entry("global_search", List.of("q", "limit")),
            Map.entry("windows_events", List.of("keyword", "source", "event_id", "ip", "user", "time_start", "time_end", "limit")),
            Map.entry("user_activity_window", List.of("time", "minutes", "limit")),
            Map.entry("middleware_logs", List.of("keyword", "ip", "limit")),
            Map.entry("linux_events", List.of("keyword", "ip", "user", "limit")),
            Map.entry("database_events", List.of("keyword", "ip", "user", "limit")),
            Map.entry("edr_query", List.of("table", "keyword", "limit")),
            Map.entry("edr_process_connections", List.of("keyword", "limit")),
            Map.entry("artifact_rows", List.of("kind", "keyword", "limit")),
            Map.entry("event_detail", List.of("id")),
            Map.entry("file_first_seen", List.of()),
            Map.entry("host_summary", List.of()),
            Map.entry("trace_analyze", List.of("attack_time", "window_hours")));
    private static final Set<String> NUMBERS = Set.of("limit", "time", "minutes", "id", "attack_time", "window_hours",
            "event_id", "time_start", "time_end");
    private static final Set<String> ARTIFACTS = Set.of("task", "browser", "service", "recent", "process", "network");
    private static final Set<String> MODULE_TOOLS = Set.of("windows_events", "user_activity_window", "middleware_logs",
            "linux_events", "database_events", "edr_query", "edr_process_connections", "artifact_rows", "event_detail",
            "file_first_seen", "host_summary");

    private final ObjectMapper json;
    private final PilotWindows windows;
    private final Readers readers;
    private final GovernanceCustody custody;
    private final Workbench workbench;
    private final Projection projection;
    private final EdrProjection edrProjection;

    CustomerTools(ObjectMapper json, PilotWindows windows, Readers readers,
                        GovernanceCustody custody, Workbench workbench,
                        Projection projection, EdrProjection edrProjection) {
        this.json = json;
        this.windows = windows;
        this.readers = readers;
        this.custody = custody;
        this.workbench = workbench;
        this.projection = projection;
        this.edrProjection = edrProjection;
    }

    JsonNode specs() {
        var specs = json.createArrayNode();
        INPUTS.keySet().stream().sorted().forEach(name -> {
            var fn = specs.addObject().put("type", "function").putObject("function");
            fn.put("name", name).put("description", "只读查询当前客户会话成员批次范围");
            var parameters = fn.putObject("parameters").put("type", "object").put("additionalProperties", false);
            var props = parameters.putObject("properties");
            props.putObject("batch_id").put("type", "string");
            for (String field : INPUTS.get(name)) props.putObject(field).put("type", NUMBERS.contains(field) ? "integer" : "string");
        });
        return specs;
    }

    JsonNode execute(String name, JsonNode args, Set<CustomerScope.Key> members, Runnable guard) {
        var allowed = INPUTS.get(name);
        if (allowed == null || args == null || !args.isObject()) return denied();
        for (var field : args.properties()) {
            String key = field.getKey();
            if (!allowed.contains(key) && !key.equals("batch_id")) return denied();
            var value = field.getValue();
            if (NUMBERS.contains(key) ? !value.isIntegralNumber() || !value.canConvertToLong()
                    : !value.isTextual() || value.textValue().length() > 256) return denied();
        }
        String selected = args.path("batch_id").textValue();
        if (selected != null) {
            if (!Catalog.validId(selected)) return denied();
            String canonical = Workbench.identity(selected);
            if (members.stream().noneMatch(key -> key.id().equals(canonical))) return denied();
            selected = canonical;
        }
        guard.run();
        Object value;
        try {
            int limit = (int) Math.max(1, Math.min(100, args.path("limit").asLong(20)));
            var paging = json.createObjectNode().put("page", 1).put("perPage", limit);
            String query = args.path("keyword").asText("");
            value = switch (name) {
                case "global_search" -> search(members, selected, args.path("q").asText(""), Math.min(limit, 10));
                case "windows_events" -> windows.read("windows_get_log", member(members, selected, "windows"), windowsArgs(paging, args));
                case "user_activity_window" -> activity(members, selected, args, paging);
                case "event_detail" -> args.path("id").asLong() > 0
                        ? windows.read("windows_get_event_detail", member(members, selected, "windows"), args) : denied();
                case "middleware_logs" -> timeline(members, selected, "middleware", query, args, limit);
                case "linux_events" -> timeline(members, selected, "linux", query, args, limit);
                case "database_events" -> timeline(members, selected, "database", query, args, limit);
                case "edr_query" -> searchOne("edr", member(members, selected, "edr"), query, limit);
                case "edr_process_connections" -> workbench.read("edr", "net_connections", member(members, selected, "edr"), paging.put("q", query));
                case "artifact_rows" -> artifacts(members, selected, args.path("kind").asText(), query, paging);
                case "host_summary" -> workbench.read("windows", "host_summary", member(members, selected, "windows"), paging);
                case "file_first_seen" -> projected(members, selected, args, false);
                case "trace_analyze" -> validTime(args.path("attack_time").asLong())
                        ? projected(members, selected, args, true) : denied();
                default -> denied();
            };
        } catch (IOException | SQLException | RuntimeException unavailable) {
            value = json.createObjectNode().put("status", "unavailable").put("message", "当前已授权证据不可读取");
        }
        guard.run();
        return json.valueToTree(value);
    }

    private String member(Set<CustomerScope.Key> members, String selected, String module) {
        if (selected != null) {
            return members.stream().filter(key -> key.id().equals(selected) && key.module().equals(module))
                    .map(CustomerScope.Key::id).findFirst().orElseThrow(() -> new IllegalArgumentException("out of scope"));
        }
        return members.stream().filter(key -> key.module().equals(module)).map(CustomerScope.Key::id)
                .findFirst().orElseThrow(() -> new IllegalArgumentException("no member"));
    }

    private Object activity(Set<CustomerScope.Key> members, String selected, JsonNode args, ObjectNode paging) throws IOException {
        long time = args.path("time").asLong();
        if (!validTime(time)) return denied();
        long width = Math.max(1, Math.min(120, args.path("minutes").asLong(15))) * 60;
        return windows.read("windows_get_log", member(members, selected, "windows"),
                paging.put("timeStart", time - width).put("timeEnd", time + width));
    }

    private ObjectNode windowsArgs(ObjectNode paging, JsonNode input) {
        Map.of("source", "sourceFile", "event_id", "eventId", "time_start", "timeStart", "time_end", "timeEnd",
                "ip", "ip", "user", "user", "keyword", "keyword")
                .forEach((from, to) -> { if (input.has(from)) paging.set(to, input.get(from)); });
        return paging;
    }

    private Object timeline(Set<CustomerScope.Key> members, String selected, String module,
                            String query, JsonNode args, int limit) throws IOException {
        String id = member(members, selected, module);
        var target = custody.target(module, id);
        var batch = new Readers.Batch(module, target.pg() ? target.uuid() : null, target.pg() ? null : target.local());
        var filter = new Readers.Filter(null, null, query.isBlank() ? null : query,
                args.path("ip").isTextual() ? args.path("ip").asText() : null,
                args.path("user").isTextual() ? args.path("user").asText() : null);
        var result = readers.timeline(batch, filter, limit);
        return json.createObjectNode().put("total", result.rows().size()).put("truncated", result.truncated())
                .set("rows", json.valueToTree(result.rows()));
    }

    private Object artifacts(Set<CustomerScope.Key> members, String selected, String kind, String query, ObjectNode paging) throws IOException {
        if (!ARTIFACTS.contains(kind)) return denied();
        String id = member(members, selected, "windows");
        if ("task".equals(kind) || "recent".equals(kind)) {
            // WEB-003：按来源归类取数，认旧格式文件名 + TLSC 来源名
            return windows.read("windows_get_log", id, paging.put("keyword", query)
                    .put("sourceFile", "task".equals(kind) ? "category:task" : "category:run"));
        }
        return workbench.read("windows", "artifact", id, paging.put("kind", kind).put("q", query));
    }

    private Object search(Set<CustomerScope.Key> members, String selected, String q, int limit) throws IOException {
        var result = json.createObjectNode();
        var rows = result.putArray("batches");
        if (q.isBlank()) return result.put("scanned", 0);
        for (var key : members) {
            if (selected != null && !key.id().equals(selected)) continue;
            rows.add(searchOne(key.module(), key.id(), q, limit));
        }
        return result.put("scanned", rows.size());
    }

    private ObjectNode searchOne(String module, String id, String q, int limit) throws IOException {
        var target = custody.target(module, id);
        var batch = new Readers.Batch(module, target.pg() ? target.uuid() : null, target.pg() ? null : target.local());
        var found = readers.search(batch, q, limit);
        return json.createObjectNode().put("module", module).put("batchId", id).put("total", found.total())
                .set("rows", json.valueToTree(found.rows()));
    }

    private Object projected(Set<CustomerScope.Key> members, String selected, JsonNode args, boolean trace)
            throws IOException, SQLException {
        Path temp = Files.createTempDirectory("tracelens-customer-tool-");
        try {
            var request = json.createObjectNode();
            if (trace) {
                request.put("attackTime", args.path("attack_time").asLong())
                        .put("windowHours", Math.max(1, Math.min(24, args.path("window_hours").asLong(12))));
                var scope = request.putArray("batches");
                for (var key : members) {
                    if (selected != null && !key.id().equals(selected)) continue;
                    if (!"windows".equals(key.module()) && !"edr".equals(key.module())) continue;
                    scope.add(traceBatch(temp, key.module(), key.id()));
                }
            } else {
                String id = member(members, selected, "windows");
                Path win = materialize(temp, "windows", id);
                request.put("batchId", id).put("eventDb", win.resolve("win.db").toString());
            }
            return workbench.run("windows", temp, trace ? "scoped_trace" : "fileline", request).path("data");
        } finally {
            Cache.cleanup(temp);
        }
    }

    private ObjectNode traceBatch(Path temp, String module, String id) throws IOException, SQLException {
        return json.createObjectNode().put("module", module).put("batchId", id)
                .put("directory", materialize(temp, module, id).toString());
    }

    private Path materialize(Path temp, String module, String id) throws IOException, SQLException {
        var target = custody.target(module, id);
        if (!target.pg()) return target.local();
        Path path = Files.createDirectory(temp.resolve(module + "-" + id.substring(0, Math.min(8, id.length()))));
        if ("edr".equals(module)) edrProjection.materialize(target.uuid(), "risk", path);
        else projection.materializeHostEvents("windows", target.uuid(), path.resolve("win.db"));
        return path;
    }

    private JsonNode denied() {
        return json.createObjectNode().put("status", "denied").put("scanned", 0);
    }

    private static boolean validTime(long time) {
        return time > 0 && time < 4_102_444_800L;
    }
}
