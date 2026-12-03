package io.tracelens.importer;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import jakarta.servlet.http.HttpServletResponse;
import java.util.Set;
import java.util.UUID;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/**
 * REST surface for the customer multi-host session pilot. Mirrors the Analysis controller shape
 * (models/config/runs SSE/state/cancel/history) but is customer-scoped: runs are keyed by
 * customerId, and the actor's granted customers and the persisted shared session are exposed.
 */
@RestController
@RequestMapping("/api/customer/analysis")
@ConditionalOnProperty(name = "TL_CUSTOMER_ANALYSIS_ENABLED", havingValue = "true")
class CustomerController {
    private final PilotSessions sessions;
    private final CustomerMode mode;
    private final CustomerModel model;
    private final CustomerRuns runs;
    private final CustomerSession session;
    private final PilotIdentity identity;
    private final CustomerScope scope;
    private final ObjectMapper json;

    CustomerController(PilotSessions sessions, CustomerMode mode, CustomerModel model,
                             CustomerRuns runs, CustomerSession session, PilotIdentity identity,
                             CustomerScope scope, ObjectMapper json) {
        this.sessions = sessions;
        this.mode = mode;
        this.model = model;
        this.runs = runs;
        this.session = session;
        this.identity = identity;
        this.scope = scope;
        this.json = json;
    }

    @ModelAttribute
    void applyHeaders(HttpServletResponse response) {
        response.setHeader("Cache-Control", "no-store");
        response.setHeader("X-TraceLens-Backend", "spring-pilot");
        response.setHeader("X-TraceLens-Workbench", "customer-analysis");
        response.setHeader("X-TraceLens-Analysis-Replica", mode.replica());
        response.setHeader("X-TraceLens-Analysis-Profile", mode.profile());
        response.setHeader("X-TraceLens-Analysis-Customer", "true");
    }

    @GetMapping("/models")
    Object models(@RequestHeader(name = "Authorization", defaultValue = "") String token) {
        var result = model.list(sessions.access(token).actor(), false);
        result.set("models", result.get("platforms"));
        return result;
    }

    @GetMapping("/config")
    Object config(@RequestHeader(name = "Authorization", defaultValue = "") String token) {
        return model.list(sessions.access(token).actor(), true);
    }

    @PutMapping("/config")
    Object configure(@RequestHeader(name = "Authorization", defaultValue = "") String token,
                     @RequestBody JsonNode request) {
        return model.update(sessions.access(token).actor(), request);
    }

    @GetMapping("/customers")
    Object customers(@RequestHeader(name = "Authorization", defaultValue = "") String token) {
        var user = identity.active(sessions.access(token).actor(), false);
        Set<Long> allowed = scope.customers(user);
        var response = json.createObjectNode();
        var items = response.putArray("customers");
        for (PilotIdentity.CustomerInfo info : identity.customerList(allowed)) {
            items.addObject().put("id", info.id()).put("name", info.name()).put("remark", info.remark());
        }
        return response;
    }

    @PostMapping(value = "/runs", produces = MediaType.TEXT_EVENT_STREAM_VALUE)
    void start(@RequestHeader(name = "Authorization", defaultValue = "") String token,
               @RequestBody JsonNode request, HttpServletResponse response) throws java.io.IOException {
        var access = sessions.access(token);
        mode.requireWritable();
        String analysisMode = mode.requireAnalysisMode(request.path("mode").asText("fusion"));
        String id = PilotIdentity.requiredText(request, "runId", 36);
        UUID runId = GovernanceCustody.uuid(id);
        if (runId == null || id.length() != 36) throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid run ID");
        var customerValue = request.path("customerId");
        if (!customerValue.isIntegralNumber() || !customerValue.canConvertToLong() || customerValue.longValue() <= 0) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid customer ID");
        }
        long customerId = customerValue.longValue();
        var leadsValue = request.path("leads");
        String leads = "";
        if (!leadsValue.isMissingNode() && !leadsValue.isNull()) {
            if (!leadsValue.isTextual() || leadsValue.textValue().length() > 1000 || leadsValue.textValue().indexOf(0) >= 0) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid analysis leads");
            }
            leads = leadsValue.textValue();
        }
        var run = runs.start(access.actor(), customerId, PilotIdentity.requiredText(request, "platformId", 48),
                runId, access.expiresAt(), analysisMode, leads);
        response.setContentType(MediaType.TEXT_EVENT_STREAM_VALUE);
        response.setCharacterEncoding("UTF-8");
        response.setHeader("X-Accel-Buffering", "no");
        runs.stream(run, response.getOutputStream());
    }

    @GetMapping("/runs/{id}")
    Object state(@RequestHeader(name = "Authorization", defaultValue = "") String token,
                 @RequestParam long customerId, @PathVariable UUID id,
                 @RequestParam(defaultValue = "fusion", name = "mode") String analysisMode) {
        return runs.state(sessions.access(token).actor(), customerId, id, mode.requireAnalysisMode(analysisMode));
    }

    @DeleteMapping("/runs/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void cancel(@RequestHeader(name = "Authorization", defaultValue = "") String token,
                @RequestParam long customerId, @PathVariable UUID id,
                @RequestParam(defaultValue = "fusion", name = "mode") String analysisMode) {
        var access = sessions.access(token);
        mode.requireWritable();
        runs.cancel(access.actor(), customerId, id, mode.requireAnalysisMode(analysisMode));
    }

    @GetMapping("/history")
    Object history(@RequestHeader(name = "Authorization", defaultValue = "") String token,
                   @RequestParam long customerId, @RequestParam(defaultValue = "fusion", name = "mode") String analysisMode) {
        return runs.history(sessions.access(token).actor(), customerId, mode.requireAnalysisMode(analysisMode));
    }

    @GetMapping("/history/{id}")
    Object historyDetail(@RequestHeader(name = "Authorization", defaultValue = "") String token,
                         @PathVariable UUID id, @RequestParam long customerId,
                         @RequestParam(defaultValue = "fusion", name = "mode") String analysisMode) {
        return runs.historyDetail(sessions.access(token).actor(), customerId, id, mode.requireAnalysisMode(analysisMode));
    }

    @GetMapping("/session")
    Object session(@RequestHeader(name = "Authorization", defaultValue = "") String token,
                   @RequestParam long customerId) {
        String actor = sessions.access(token).actor();
        model.authorize(actor, customerId, false, false);
        ObjectNode saved = session.load(customerId);
        if (saved == null) return null;
        runs.authorizeSavedMembers(actor, customerId, saved.path("members"));
        var response = json.createObjectNode();
        response.put("customerId", saved.path("customerId").asLong());
        response.put("conclusion", saved.path("conclusion").asText(""));
        response.set("turns", saved.path("turns"));
        response.set("members", saved.path("members"));
        response.put("sessionRound", saved.path("sessionRound").asLong());
        response.put("leads", saved.path("leads").asText(""));
        response.put("mode", saved.path("mode").asText(""));
        response.put("llmError", saved.path("llmError").asBoolean(false));
        response.put("updatedAt", saved.path("updatedAt").asLong());
        return response;
    }
}