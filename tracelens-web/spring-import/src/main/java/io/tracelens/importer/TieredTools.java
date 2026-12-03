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

@Component
@ConditionalOnProperty(name = "TL_WINDOWS_TIERED", havingValue = "true")
class TieredTools {
    private static final Map<String, List<String>> INPUTS = Map.of(
            "global_search", List.of("q","limit"), "windows_events", List.of("keyword","source","event_id","ip","user","time_start","time_end","limit"),
            "user_activity_window", List.of("time","minutes","limit"), "event_detail", List.of("id"),
            "edr_query", List.of("table","keyword","limit"), "edr_process_connections", List.of("keyword","limit"),
            "artifact_rows", List.of("kind","keyword","limit"), "file_first_seen", List.of(),
            "host_summary", List.of(), "trace_analyze", List.of("attack_time","window_hours"));
    private static final Set<String> NUMBERS = Set.of("limit","time","minutes","id","attack_time","window_hours",
            "event_id","time_start","time_end");
    private static final Set<String> EDR_TABLES = Set.of("processes","cmds","files","file_desc","dns_operator",
            "net_connect_operator","processes_create","gen_processes_create","schtask_create","service_create",
            "account_create","module_load");
    private static final Set<String> ARTIFACTS = Set.of("task","browser","service","recent","process","network");
    private final ObjectMapper json;
    private final PilotWindows windows;
    private final PilotEdr edr;
    private final Readers readers;
    private final GovernanceCustody custody;
    private final Workbench workbench;
    private final FusionEvidence fusion;
    private final Projection projection;
    private final EdrProjection edrProjection;

    TieredTools(ObjectMapper json, PilotWindows windows, PilotEdr edr, Readers readers,
                      GovernanceCustody custody, Workbench workbench, FusionEvidence fusion,
                      Projection projection, EdrProjection edrProjection) {
        this.json = json;
        this.windows = windows;
        this.edr = edr;
        this.readers = readers;
        this.custody = custody;
        this.workbench = workbench;
        this.fusion = fusion;
        this.projection = projection;
        this.edrProjection = edrProjection;
    }

    JsonNode specs() {
        var specs = json.createArrayNode();
        INPUTS.keySet().stream().sorted().forEach(name -> {
            var fn = specs.addObject().put("type", "function").putObject("function");
            fn.put("name", name).put("description", "只读查询当前 Windows 主批次或固定关联 EDR 范围");
            var parameters = fn.putObject("parameters").put("type","object").put("additionalProperties", false);
            var props = parameters.putObject("properties");
            props.putObject("batch_id").put("type","string");
            for (String field : INPUTS.get(name)) props.putObject(field).put("type", NUMBERS.contains(field) ? "integer" : "string");
        });
        return specs;
    }

    JsonNode execute(String name, JsonNode args, String anchor, List<FusionEvidence.Source> sources, Runnable guard) {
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
        String edrId = sources.stream().filter(source -> source.module().equals("edr"))
                .map(FusionEvidence.Source::id).findFirst().orElse(null);
        if (selected != null && !Catalog.validId(selected)) return denied();
        if (selected != null) selected = Workbench.identity(selected);
        boolean broad = Set.of("trace_analyze","global_search").contains(name);
        boolean edrTool = Set.of("edr_query","edr_process_connections").contains(name);
        if (selected != null && !(broad ? selected.equals(anchor) || selected.equals(edrId)
                : selected.equals(edrTool ? edrId : anchor))) return denied();
        if (edrTool && edrId == null) return denied();
        guard.run();
        Object value;
        try {
            String query = args.path("keyword").asText("");
            int limit = (int) Math.max(1, Math.min(100,args.path("limit").asLong(20)));
            var paging = json.createObjectNode().put("page",1).put("perPage",limit);
            value = switch (name) {
                case "windows_events" -> windows.read("windows_get_log", anchor, windowsArgs(paging,args));
                case "user_activity_window" -> activity(anchor, args, paging);
                case "event_detail" -> args.path("id").asLong() > 0
                        ? windows.read("windows_get_event_detail", anchor, args) : denied();
                case "edr_query" -> EDR_TABLES.contains(args.path("table").asText())
                        ? edr.query(edrId,false,paging.put("table",args.path("table").asText()).put("q",query)) : denied();
                case "edr_process_connections" -> workbench.read("edr","net_connections",edrId,paging.put("q",query));
                case "global_search" -> search(anchor,edrId,selected,args.path("q").asText(""),Math.min(limit,10));
                case "artifact_rows" -> artifacts(anchor,args.path("kind").asText(),query,paging);
                case "host_summary" -> local(anchor,"host_summary",paging);
                case "file_first_seen" -> projected(anchor,edrId,null,args,false);
                case "trace_analyze" -> validTime(args.path("attack_time").asLong())
                        ? projected(anchor,edrId,selected,args,true) : denied();
                default -> denied();
            };
        } catch (IOException | SQLException | RuntimeException unavailable) {
            value = json.createObjectNode().put("status","unavailable").put("message","当前已授权证据不可读取");
        }
        guard.run();
        return json.valueToTree(value);
    }

    private Object activity(String anchor, JsonNode args, ObjectNode paging) throws IOException {
        long time = args.path("time").asLong();
        if (!validTime(time)) return denied();
        long width = Math.max(1, Math.min(120, args.path("minutes").asLong(15))) * 60;
        return windows.read("windows_get_log", anchor, paging.put("timeStart", time-width).put("timeEnd", time+width));
    }

    private ObjectNode windowsArgs(ObjectNode paging, JsonNode input) {
        Map.of("source","sourceFile","event_id","eventId","time_start","timeStart","time_end","timeEnd",
                "ip","ip","user","user","keyword","keyword")
                .forEach((from,to) -> { if (input.has(from)) paging.set(to,input.get(from)); });
        return paging;
    }

    private Object artifacts(String anchor, String kind, String keyword, ObjectNode paging) throws IOException {
        if (!ARTIFACTS.contains(kind)) return denied();
        if ("process".equals(kind)) {
            var path = custody.target("windows",anchor).local();
            return path == null ? denied() : fusion.tieredProcess(path);
        }
        if ("task".equals(kind) || "recent".equals(kind)) {
            // WEB-003：按来源归类取数，认旧格式文件名 + TLSC 来源名
            return windows.read("windows_get_log",anchor,paging.put("keyword",keyword)
                    .put("sourceFile", "task".equals(kind) ? "category:task" : "category:run"));
        }
        return local(anchor,"artifact",paging.put("kind",kind).put("q",keyword));
    }

    private Object local(String anchor, String operation, ObjectNode paging) throws IOException {
        Path path = custody.target("windows", anchor).local();
        return path == null ? json.createObjectNode().put("status","unavailable")
                : workbench.run("windows",path,operation,paging).path("data");
    }

    private Object search(String anchor, String edrId, String selected, String q, int limit) throws IOException {
        var result = json.createObjectNode();
        var rows = result.putArray("batches");
        if (q.isBlank()) return result.put("scanned",0);
        if (selected == null || selected.equals(anchor)) rows.add(searchOne("windows",anchor,q,limit));
        if (edrId != null && (selected == null || selected.equals(edrId))) rows.add(searchOne("edr",edrId,q,limit));
        return result.put("scanned",rows.size());
    }

    private ObjectNode searchOne(String module, String id, String q, int limit) throws IOException {
        var target = custody.target(module,id);
        var reader = new Readers.Batch(module, target.pg() ? target.uuid() : null, target.pg() ? null : target.local());
        var found = readers.search(reader,q,limit);
        return json.createObjectNode().put("module",module).put("batchId",id).put("total",found.total())
                .set("rows",json.valueToTree(found.rows()));
    }

    private Object projected(String anchor, String edrId, String selected, JsonNode args, boolean trace)
            throws IOException, SQLException {
        Path temp = Files.createTempDirectory("tracelens-tier-tool-");
        try {
            var request = json.createObjectNode();
            if (trace) {
                request.put("attackTime",args.path("attack_time").asLong()).put("windowHours",
                        Math.max(1,Math.min(24,args.path("window_hours").asLong(12))));
                var scope = request.putArray("batches");
                if (selected == null || selected.equals(anchor)) scope.add(traceBatch(temp,"windows",anchor));
                if (edrId != null && (selected == null || selected.equals(edrId))) scope.add(traceBatch(temp,"edr",edrId));
            } else {
                Path win = materialize(temp,"windows",anchor,"fileline");
                request.put("batchId",anchor).put("eventDb",win.resolve("win.db").toString());
                if (edrId != null) request.put("edrDb",materialize(temp,"edr",edrId,"fileline").resolve("edr.db").toString());
            }
            return workbench.run("windows",temp,trace ? "scoped_trace" : "fileline",request).path("data");
        } finally {
            Cache.cleanup(temp);
        }
    }

    private ObjectNode traceBatch(Path temp, String module, String id) throws IOException, SQLException {
        return json.createObjectNode().put("module",module).put("batchId",id).put("directory",
                materialize(temp,module,id,"risk").toString());
    }

    private Path materialize(Path temp, String module, String id, String operation) throws IOException, SQLException {
        var target = custody.target(module,id);
        if (!target.pg()) return target.local();
        Path path = Files.createDirectory(temp.resolve(module));
        if ("edr".equals(module)) edrProjection.materialize(target.uuid(),operation,path);
        else projection.materializeHostEvents("windows",target.uuid(),path.resolve("win.db"));
        return path;
    }

    private JsonNode denied() {
        return json.createObjectNode().put("status","denied").put("scanned",0);
    }

    private static boolean validTime(long time) {
        return time > 0 && time < 4_102_444_800L;
    }
}
