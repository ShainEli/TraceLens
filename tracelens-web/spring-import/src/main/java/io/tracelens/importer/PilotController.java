package io.tracelens.importer;

import com.fasterxml.jackson.databind.JsonNode;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.Map;
import java.util.UUID;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api")
@ConditionalOnProperty(name = "TL_PILOT_ENABLED", havingValue = "true")
class PilotController {
    record Login(String username, String password) {}
    record Refresh(String refresh_token) {}

    private final PilotIdentity identity;
    private final PilotSessions sessions;
    private final PilotWindows windows;
    private final PilotLinux linux;
    private final PilotMiddleware middleware;
    private final PilotDatabase database;
    private final PilotEdr edr;
    private final ObjectProvider<Workbench> workbench;
    private final ObjectProvider<Rules> rules;
    private final ObjectProvider<Governance> governance;
    private final ObjectProvider<Export> exports;
    private final ObjectProvider<Cross> cross;
    private final ObjectProvider<CollabMode> collaboration;
    private final ObjectProvider<Analysis> analysis;
    private final ObjectProvider<Customers> customers;
    private final ObjectProvider<InvestigationViews> investigationViews;
    private final ObjectProvider<Movement> movement;
    private final ObjectProvider<Ioc> ioc;
    private final ObjectProvider<Reports> reports;
    private final ObjectProvider<CollabStore> collaborationStore;
    private final ObjectProvider<Mode> analysisDeployment;
    private final ObjectProvider<CustomerMode> customerMode;
    private final ObjectProvider<Settings> settings;
    private final String module;
    private final boolean workbenchEnabled;
    private final boolean supplements;
    private final boolean unified;
    private final java.util.Set<String> servedModules;

    PilotController(PilotIdentity identity, PilotSessions sessions, PilotWindows windows, PilotLinux linux,
                    PilotMiddleware middleware, PilotDatabase database, PilotEdr edr, ObjectProvider<Workbench> workbench,
                    ObjectProvider<Rules> rules, ObjectProvider<Governance> governance,
                    ObjectProvider<Export> exports, ObjectProvider<Cross> cross,
                    ObjectProvider<CollabMode> collaboration, ObjectProvider<Analysis> analysis,
                    ObjectProvider<Customers> customers, ObjectProvider<InvestigationViews> investigationViews,
                    ObjectProvider<Movement> movement,
                    ObjectProvider<Ioc> ioc, ObjectProvider<Reports> reports,
                    ObjectProvider<CollabStore> collaborationStore,
                    ObjectProvider<Mode> analysisDeployment,
                    ObjectProvider<CustomerMode> customerMode,
                    ObjectProvider<Settings> settings,
                    @Value("${TL_UPLOAD_ENABLED:false}") boolean upload,
                    @Value("${TL_WORKBENCH_ENABLED:false}") boolean workbenchEnabled,
                    @Value("${TL_SUPPLEMENTS_ENABLED:false}") boolean supplements,
                    @Value("${TL_IMPORT_MODULE:windows}") String module,
                    @Value("${TL_UNIFIED:false}") boolean unified,
                    @Value("${TL_UNIFIED_MODULES:}") String unifiedModules) {
        this.identity = identity;
        this.sessions = sessions;
        this.windows = windows;
        this.linux = linux;
        this.middleware = middleware;
        this.database = database;
        this.edr = edr;
        this.workbench = workbench;
        this.rules = rules;
        this.governance = governance;
        this.exports = exports;
        this.cross = cross;
        this.collaboration = collaboration;
        this.analysis = analysis;
        this.customers = customers;
        this.investigationViews = investigationViews;
        this.movement = movement;
        this.ioc = ioc;
        this.reports = reports;
        this.collaborationStore = collaborationStore;
        this.analysisDeployment = analysisDeployment;
        this.customerMode = customerMode;
        this.settings = settings;
        boolean middlewareUploads = "middleware".equals(module) && analysisDeployment.getIfAvailable() == null;
        if (!unified && workbenchEnabled && (!Workbench.canOpen(module) || upload != middlewareUploads)) {
            throw new IllegalArgumentException("Workbench permits uploads only on the isolated middleware pilot");
        }
        this.workbenchEnabled = workbenchEnabled;
        if (!unified && supplements && (!workbenchEnabled || !("windows".equals(module) || "linux".equals(module)))) {
            throw new IllegalArgumentException("Evidence supplements require the Windows or Linux Workbench pilot");
        }
        this.supplements = supplements;
        this.module = upload || workbenchEnabled ? module : "windows";
        this.unified = unified;
        this.servedModules = new java.util.LinkedHashSet<>();
        if (unified) {
            for (String entry : (unifiedModules.isBlank() ? module : unifiedModules).split(",")) {
                if (!entry.isBlank() && !Catalog.MODULES.contains(entry)) {
                    throw new IllegalArgumentException("TL_UNIFIED_MODULES must list the five analysis modules");
                }
                if (!entry.isBlank()) servedModules.add(entry);
            }
            if (servedModules.isEmpty()) throw new IllegalArgumentException("TL_UNIFIED_MODULES must list served modules");
        } else {
            servedModules.add(this.module);
        }
    }

    @ModelAttribute
    void setHeaders(HttpServletResponse response) {
        response.setHeader("Cache-Control", "no-store");
        response.setHeader("X-TraceLens-Backend", "spring-pilot");
        var investigation = cross.getIfAvailable();
        if (investigation != null) {
            response.setHeader("X-TraceLens-Workbench", "collaboration");
            response.setHeader("X-TraceLens-Cross-Profile", investigation.profile());
        } else if (workbenchEnabled) {
            response.setHeader("X-TraceLens-Workbench", "workbench");
        }
        var pilot = collaboration.getIfAvailable();
        if (pilot != null) response.setHeader("X-TraceLens-Collab-Profile", pilot.profile());
        var analysis = analysisDeployment.getIfAvailable();
        if (analysis != null) Controller.headers(response, analysis);
    }

    @GetMapping("/healthz")
    Map<String, ?> health() {
        var pilot = governance.getIfAvailable();
        var data = pilot == null ? Map.<String,Object>of("status", "ok") : pilot.health();
        var service = exports.getIfAvailable();
        var result = new java.util.HashMap<String, Object>(data);
        if (service != null) result.put("exports", service.mode());
        var investigation = cross.getIfAvailable();
        if (investigation != null) {
            result.put("crossStage", investigation.phase());
            result.put("crossProfile", investigation.profile());
        }
        var collab = collaboration.getIfAvailable();
        if (collab != null) {
            result.put("collabStage", collab.phase());
            result.put("collabProfile", collab.profile());
        }
        var analysis = analysisDeployment.getIfAvailable();
        if (analysis != null) {
            result.put("analysisProfile", analysis.profile());
            if (analysis.tiered()) result.put("analysisTiered", true);
            result.put("analysisReplica", analysis.replica());
            if (analysis.unified()) {
                result.put("unified", true);
                result.put("analysisModules", analysis.modules());
            }
        }
        if (settings.getIfAvailable() != null) result.put("settings", true);
        var customer = customerMode.getIfAvailable();
        if (customer != null) {
            result.put("customerAnalysis", true);
            result.put("analysisProfile", customer.profile());
            result.put("analysisReplica", customer.replica());
        }
        return result;
    }

    @GetMapping("/reports/{id}")
    void downloadIncidentReport(@PathVariable UUID id, HttpServletResponse response,
            @RequestHeader(name = "Authorization", defaultValue = "") String authorization) throws IOException {
        String actor = subject(authorization);
        requireCollaboration();
        reports.getObject().download(actor, id, response);
    }

    @GetMapping("/exports/{id}")
    void downloadExport(@PathVariable UUID id, HttpServletResponse response,
            @RequestHeader(name = "Authorization", defaultValue = "") String authorization) throws IOException {
        String actor = subject(authorization);
        var service = exportService();
        var export = service.prepareDownload(actor, id);
        var details = export.metadata();
        response.setContentType("excel".equals(details.path("kind").asText())
                ? "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" : "application/zip");
        response.setContentLengthLong(details.path("bytes").longValue());
        response.setHeader("Content-Disposition", "attachment; filename=\"" + details.path("filename").asText() + "\"");
        response.setHeader("X-Content-Type-Options", "nosniff");
        response.setHeader("X-Accel-Buffering", "no");
        response.setHeader("X-TraceLens-SHA256", details.path("sha256").asText());
        response.setHeader("Connection", "close");
        try {
            service.stream(actor, export, response.getOutputStream());
        } catch (ResponseStatusException revoked) {
            if (!response.isCommitted()) {
                response.reset();
                setHeaders(response);
                throw revoked;
            }
            // The declared length allows clients to detect a partial body; finish
            // this response and close the connection without forwarding other bytes.
        }
    }

    @PostMapping(path = "/exports/restore", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    Object restoreExport(@RequestParam String module, @RequestParam MultipartFile file,
                         @RequestHeader(name = "Authorization", defaultValue = "") String authorization) throws IOException {
        String actor = subject(authorization);
        var service = exportService();
        try (var input = file.getInputStream()) {
            return service.restore(actor, module, input);
        }
    }

    @PostMapping("/auth/login")
    Map<String, String> login(@RequestBody Login login, HttpServletRequest request) {
        var actor = identity.login(login.username(), login.password(), request.getRemoteAddr());
        return Map.of("accessToken", sessions.issue(actor.username(), actor.role(), "access"),
                "refreshToken", sessions.issue(actor.username(), actor.role(), "refresh"),
                "username", actor.username(), "role", actor.role());
    }

    @PostMapping("/auth/refresh")
    Map<String, String> refresh(@RequestBody Refresh refresh) {
        String username = sessions.subject(refresh.refresh_token(), "refresh");
        var actor = identity.active(username, false);
        return Map.of("accessToken", sessions.issue(actor.username(), actor.role(), "access"));
    }

    @PostMapping("/cmd/{command}")
    Object command(@PathVariable String command, @RequestBody JsonNode args,
                   @RequestHeader(name = "Authorization", defaultValue = "") String authorization,
                   HttpServletRequest request) throws IOException {
        String username = subject(authorization);
        if (!args.isObject()) throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        return switch (command) {
            case "admin_list_users", "admin_audit_log", "admin_create_user", "admin_disable_user",
                    "admin_set_role", "admin_assign_customer", "admin_unassign_customer" ->
                    identity.administer(username, command, args, request.getRemoteAddr());
            case "windows_get_file_list" -> {
                var scope = scope(username, "windows");
                yield batches(username, "windows", scope, windows.batches());
            }
            case "windows_get_log", "windows_fuzzy_search", "windows_get_event_detail" -> {
                var scope = scope(username, "windows");
                String id = PilotIdentity.requiredText(args, "file", 64);
                if (!scope.allows(id)) throw new ResponseStatusException(HttpStatus.FORBIDDEN);
                responseVisible("windows", id);
                var result = windows.read(command, id, args);
                responseAuthorized(username, "windows", id);
                yield result;
            }
            case "linux_get_file_list", "linux_get_log", "linux_fuzzy_search" -> {
                var scope = scope(username, "linux");
                if (command.equals("linux_get_file_list")) {
                    yield batches(username, "linux", scope, linux.batches());
                }
                String id = PilotIdentity.requiredText(args, "file", 64);
                if (!scope.allows(id)) throw new ResponseStatusException(HttpStatus.FORBIDDEN);
                responseVisible("linux", id);
                var result = linux.events(id, command.equals("linux_fuzzy_search"), args);
                responseAuthorized(username, "linux", id);
                yield result;
            }
            case "middleware_get_file_list", "middleware_get_log", "middleware_fuzzy_search", "middleware_get_errors" -> {
                var scope = scope(username, "middleware");
                if (command.equals("middleware_get_file_list")) {
                    yield batches(username, "middleware", scope, middleware.batches());
                }
                String id = PilotIdentity.requiredText(args, "file", 64);
                if (!scope.allows(id)) throw new ResponseStatusException(HttpStatus.FORBIDDEN);
                responseVisible("middleware", id);
                var result = middleware.query(id, command, args);
                responseAuthorized(username, "middleware", id);
                yield result;
            }
            case "database_get_file_list", "database_get_log", "database_fuzzy_search" -> {
                var scope = scope(username, "database");
                if (command.equals("database_get_file_list")) {
                    yield batches(username, "database", scope, database.batches());
                }
                String id = PilotIdentity.requiredText(args, "file", 64);
                if (!scope.allows(id)) throw new ResponseStatusException(HttpStatus.FORBIDDEN);
                responseVisible("database", id);
                var result = database.events(id, command.equals("database_fuzzy_search"), args);
                responseAuthorized(username, "database", id);
                yield result;
            }
            case "edr_get_file_list", "edr_get_tables", "edr_get_log" -> {
                var scope = scope(username, "edr");
                if (command.equals("edr_get_file_list")) {
                    yield batches(username, "edr", scope, edr.batches());
                }
                String id = PilotIdentity.requiredText(args, "file", 64);
                if (!scope.allows(id)) throw new ResponseStatusException(HttpStatus.FORBIDDEN);
                responseVisible("edr", id);
                var result = edr.query(id, command.equals("edr_get_tables"), args, workbenchEnabled);
                responseAuthorized(username, "edr", id);
                yield result;
            }
            case "windows_stats", "windows_host_summary", "windows_get_artifact", "windows_get_process_tree",
                    "linux_stats", "linux_host_summary", "linux_get_process_tree",
                    "middleware_dashboard_stats", "middleware_time_range_analysis", "middleware_sessions",
                    "database_stats", "edr_dns_records", "edr_net_connections", "edr_get_process_tree",
                    "evidence_get_reference" ->
                    workbench(username, command, args);
            case "middleware_compile_template", "middleware_list_rules", "middleware_save_rule", "middleware_toggle_rule",
                    "middleware_update_rule", "middleware_delete_rule", "middleware_validate_rule" -> {
                Rules pilot = rules.getIfAvailable();
                if (pilot == null) {
                    identity.active(username, false);
                    throw new ResponseStatusException(HttpStatus.NOT_FOUND);
                }
                yield pilot.command(username, command, args);
            }
            case "windows_get_ransom_notes", "linux_get_ransom_notes", "file_first_seen",
                    "windows_diff_batches", "linux_diff_batches" -> supplement(username, command, args);
            case "batch_health", "batch_set_remark", "risk_rescan", "batch_governance_restore",
                    "windows_delete_batch", "linux_delete_batch", "middleware_delete_batch",
                    "database_delete_batch", "edr_delete_batch" -> govern(username, command, args);
            case "batch_export_create" -> exportService().create(username, args);
            case "batch_assign_customer" -> collaboration.getIfAvailable() == null
                    ? exportService().assignRestored(username, args) : customers.getObject().command(username, command, args);
            case "global_search", "unified_timeline", "cross_evidence_open" -> {
                identity.active(username, false);
                var investigation = cross.getIfAvailable();
                if (investigation == null || !workbenchEnabled) throw new ResponseStatusException(HttpStatus.NOT_FOUND);
                yield investigation.command(username, command, args);
            }
            case "entity_profile", "trace_analyze" -> {
                requireCollaboration();
                Object result = analysis.getObject().command(username, command, args);
                if ("trace_analyze".equals(command)) reports.getObject().recordTrace(username, args, result);
                yield result;
            }
            case "customer_list", "customer_create", "customer_update", "customer_delete", "customer_batches",
                    "customer_assignable", "batch_assign_customer_bulk", "get_notes", "get_notes_by_time", "get_note_count",
                    "add_note", "update_note", "delete_note" -> {
                requireCollaboration();
                yield customers.getObject().command(username, command, args);
            }
            case "view_list", "view_get", "view_save", "view_update", "view_delete" -> {
                requireCollaboration();
                yield investigationViews.getObject().command(username, command, args);
            }
            case "movement_graph" -> {
                requireCollaboration();
                yield movement.getObject().graph(username, args);
            }
            case "analyze_ioc", "analyze_ioc_batch", "get_ioc_history", "get_ioc_history_detail",
                    "delete_ioc_history", "clear_ioc_history", "ioc_progress" -> {
                requireCollaboration();
                yield ioc.getObject().command(username, command, args);
            }
            case "export_incident_report", "list_export_files" -> {
                requireCollaboration();
                yield reports.getObject().command(username, command, args);
            }
            case "collab_audit_log" -> {
                requireCollaboration();
                if (!identity.active(username, false).isAdmin()) throw CollabScope.forbidden();
                var store = collaborationStore.getObject();
                yield store.read(c -> store.rows(c, "SELECT id,actor,kind,target,detail,created_at FROM collab_operation ORDER BY rowid DESC LIMIT 500"));
            }
            case "settings_models_list", "settings_model_save", "settings_model_delete", "settings_model_default",
                    "settings_ti_get", "settings_ti_save", "settings_risk_get", "settings_risk_save",
                    "settings_trace_list", "settings_trace_save", "settings_trace_toggle", "settings_trace_delete",
                    "settings_trace_validate", "settings_rules_export", "settings_rules_import" -> {
                var service = settings.getIfAvailable();
                if (service == null) {
                    identity.active(username, false);
                    throw new ResponseStatusException(HttpStatus.NOT_FOUND);
                }
                yield service.command(username, command, args);
            }
            default -> {
                identity.active(username, false);
                throw new ResponseStatusException(HttpStatus.NOT_FOUND);
            }
        };
    }

    private String subject(String authorization) {
        if (!authorization.startsWith("Bearer ")) throw PilotSessions.unauthorized();
        return sessions.subject(authorization.substring(7), "access");
    }

    private void requireCollaboration() {
        if (collaboration.getIfAvailable() == null || !workbenchEnabled) throw new ResponseStatusException(HttpStatus.NOT_FOUND);
    }

    private Export exportService() {
        var service = exports.getIfAvailable();
        if (service == null || !workbenchEnabled) throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        return service;
    }

    private Object workbench(String username, String command, JsonNode args) {
        if (!workbenchEnabled) {
            identity.active(username, false);
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }
        boolean reference = "evidence_get_reference".equals(command);
        if (reference && ("fileline".equals(args.path("kind").asText()) || "diff".equals(args.path("kind").asText()))) {
            return supplement(username, command, args);
        }
        String requested = reference ? args.path("module").asText() : command.substring(0, command.indexOf('_'));
        var authorized = scope(username, requested);
        String id = PilotIdentity.requiredText(args, "file", 64);
        if (!authorized.allows(id)) throw new ResponseStatusException(HttpStatus.FORBIDDEN);
        responseVisible(requested, id);
        var trial = workbench.getObject();
        Object result = reference ? trial.reference(requested, id, args) : trial.read(requested, switch (command) {
            case "windows_stats", "linux_stats", "middleware_dashboard_stats", "database_stats" -> "stats";
            case "middleware_time_range_analysis" -> "time_range";
            case "middleware_sessions" -> "sessions";
            case "edr_dns_records" -> "dns_records";
            case "edr_net_connections" -> "net_connections";
            case "edr_get_process_tree" -> "process_tree";
            case "windows_host_summary", "linux_host_summary" -> "host_summary";
            case "windows_get_artifact" -> "artifact";
            case "windows_get_process_tree", "linux_get_process_tree" -> "process_tree";
            default -> throw new IllegalArgumentException("Unknown workbench command");
        }, id, args);
        if (!scope(username, requested).allows(id)) throw new ResponseStatusException(HttpStatus.FORBIDDEN);
        responseVisible(requested, id);
        return result;
    }

    private Object supplement(String username, String command, JsonNode args) {
        if (!supplements) {
            identity.active(username, false);
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }
        boolean reference = "evidence_get_reference".equals(command);
        boolean timeline = "file_first_seen".equals(command);
        boolean comparison = command.endsWith("_diff_batches")
                || (reference && "diff".equals(args.path("kind").asText()));
        String requested = reference || timeline ? args.path("module").asText()
                : command.substring(0, command.indexOf('_'));
        String id = timeline ? PilotIdentity.requiredText(args, "batchId", 64)
                : (!comparison || reference ? PilotIdentity.requiredText(args, "file", 64) : null);
        String a = comparison ? PilotIdentity.requiredText(args, "a", 64) : null;
        String b = comparison ? PilotIdentity.requiredText(args, "b", 64) : null;
        assertSupplementScope(username, requested, id, a, b);
        var trial = workbench.getObject();
        java.util.function.Predicate<String> allowEdr =
                related -> identity.scope(identity.active(username, false), "edr").allows(related)
                        && (governance.getIfAvailable() == null || governance.getObject().visible("edr", related));
        Object result;
        if (reference) result = trial.supplementReference(requested, id, args, allowEdr);
        else if (timeline) result = trial.fileline(requested, id, allowEdr);
        else if (comparison) result = trial.compare(requested, a, b);
        else result = trial.read(requested, "ransom", id, args);
        assertSupplementScope(username, requested, id, a, b);
        return result;
    }

    private void assertSupplementScope(String username, String module, String id, String a, String b) {
        var access = scope(username, module);
        if ((id != null && !access.allows(id)) || (a != null && !access.allows(a)) || (b != null && !access.allows(b))) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN);
        }
        if (id != null) responseVisible(module, id);
        if (a != null) responseVisible(module, a);
        if (b != null) responseVisible(module, b);
    }

    private Object govern(String username, String command, JsonNode args) {
        identity.active(username, false);
        var pilot = governance.getIfAvailable();
        if (pilot == null || !workbenchEnabled) throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        String requested = command.endsWith("_delete_batch") ? command.substring(0, command.indexOf('_'))
                : PilotIdentity.requiredText(args, "module", 20);
        if (!servedModules.contains(requested)) throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        return pilot.command(requested, username, command, args);
    }

    private java.util.List<? extends JsonNode> batches(String username, String module, PilotIdentity.Scope scope,
                                                      java.util.List<? extends JsonNode> values) {
        var allowed = values.stream().filter(batch -> scope.allows(batch.path("id").asText())).toList();
        var pilot = governance.getIfAvailable();
        var result = pilot == null ? allowed : pilot.overlay(module, allowed);
        if (cross.getIfAvailable() != null && !scope(username, module).equals(scope)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN);
        }
        return result;
    }

    private void responseAuthorized(String username, String module, String id) {
        if (cross.getIfAvailable() != null && !scope(username, module).allows(id)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN);
        }
        responseVisible(module, id);
    }

    private void responseVisible(String module, String id) {
        var pilot = governance.getIfAvailable();
        if (pilot != null) pilot.requireVisible(module, id);
    }

    private PilotIdentity.Scope scope(String username, String requestedModule) {
        var actor = identity.active(username, false);
        if (!module.equals(requestedModule) &&
                (cross.getIfAvailable() == null || !Catalog.MODULES.contains(requestedModule))) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }
        return identity.scope(actor, requestedModule);
    }
}
