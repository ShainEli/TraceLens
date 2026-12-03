package io.tracelens.importer;

import com.fasterxml.jackson.databind.JsonNode;
import jakarta.servlet.http.HttpServletResponse;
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
 * Analysis analysis endpoints, mounted per module as {@code /api/{module}/analysis/*}. The module
 * resolves to its {@link Stacks.Stack} (one stack per served module in the unified
 * deployment; a single stack on legacy single-module pilots).
 */
@RestController
@RequestMapping("/api/{module}/analysis")
@ConditionalOnProperty(name = "TL_ANALYSIS_ENABLED", havingValue = "true")
class Controller {
    private final PilotSessions sessions;
    private final Stacks stacks;

    Controller(PilotSessions sessions, Stacks stacks) {
        this.sessions = sessions;
        this.stacks = stacks;
    }

    @ModelAttribute
    void applyHeaders(@PathVariable String module, HttpServletResponse response) {
        headers(response, stacks.get(module).mode());
    }

    static void headers(HttpServletResponse response, Mode mode) {
        response.setHeader("Cache-Control", "no-store");
        response.setHeader("X-TraceLens-Backend", "spring-pilot");
        response.setHeader("X-TraceLens-Workbench", "analysis");
        response.setHeader("X-TraceLens-Analysis-Replica", mode.replica());
        response.setHeader("X-TraceLens-Analysis-Profile", mode.profile());
        if (mode.fusion()) response.setHeader("X-TraceLens-Analysis-Fusion", "true");
        if (mode.tiered()) response.setHeader("X-TraceLens-Analysis-Tiered", "true");
    }

    @GetMapping("/models")
    Object models(@PathVariable String module, @RequestHeader(name = "Authorization", defaultValue = "") String token) {
        var result = stacks.get(module).model().list(sessions.access(token).actor(), false);
        result.set("models", result.get("platforms"));
        return result;
    }

    @GetMapping("/config")
    Object config(@PathVariable String module, @RequestHeader(name = "Authorization", defaultValue = "") String token) {
        return stacks.get(module).model().list(sessions.access(token).actor(), true);
    }

    @PutMapping("/config")
    Object configure(@PathVariable String module, @RequestHeader(name = "Authorization", defaultValue = "") String token,
                     @RequestBody JsonNode request) {
        return stacks.get(module).model().update(sessions.access(token).actor(), request);
    }

    @PostMapping(value = "/runs", produces = MediaType.TEXT_EVENT_STREAM_VALUE)
    void start(@PathVariable String module, @RequestHeader(name = "Authorization", defaultValue = "") String token,
               @RequestBody JsonNode request, HttpServletResponse response) throws java.io.IOException {
        var access = sessions.access(token);
        var stack = stacks.get(module);
        stack.mode().requireWritable();
        String analysisMode = stack.mode().requireAnalysisMode(request.path("mode").asText("single"));
        String id = PilotIdentity.requiredText(request, "runId", 36);
        UUID runId = GovernanceCustody.uuid(id);
        if (runId == null || id.length() != 36) throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid run ID");
        var leadsValue = request.path("leads");
        String leads = "";
        if (Mode.isTiered(analysisMode) && !leadsValue.isMissingNode() && !leadsValue.isNull()) {
            if (!leadsValue.isTextual() || leadsValue.textValue().length() > 1000 || leadsValue.textValue().indexOf(0) >= 0) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid analysis leads");
            }
            leads = leadsValue.textValue();
        }
        var run = stack.runs().start(access.actor(), PilotIdentity.requiredText(request, "batchId", 64),
                PilotIdentity.requiredText(request, "platformId", 48), runId, access.expiresAt(), analysisMode, leads);
        response.setContentType(MediaType.TEXT_EVENT_STREAM_VALUE);
        response.setCharacterEncoding("UTF-8");
        response.setHeader("X-Accel-Buffering", "no");
        stack.runs().stream(run, response.getOutputStream());
    }

    @GetMapping("/runs/{id}")
    Object state(@PathVariable String module, @RequestHeader(name = "Authorization", defaultValue = "") String token,
                 @RequestParam String batchId, @PathVariable UUID id,
                 @RequestParam(defaultValue = "single", name = "mode") String analysisMode) {
        var stack = stacks.get(module);
        return stack.runs().state(sessions.access(token).actor(), batchId, id,
                stack.mode().requireAnalysisMode(analysisMode));
    }

    @DeleteMapping("/runs/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void cancel(@PathVariable String module, @RequestHeader(name = "Authorization", defaultValue = "") String token,
                @RequestParam String batchId, @PathVariable UUID id,
                @RequestParam(defaultValue = "single", name = "mode") String analysisMode) {
        var access = sessions.access(token);
        var stack = stacks.get(module);
        stack.mode().requireWritable();
        stack.runs().cancel(access.actor(), batchId, id, stack.mode().requireAnalysisMode(analysisMode));
    }

    @GetMapping("/history")
    Object history(@PathVariable String module, @RequestHeader(name = "Authorization", defaultValue = "") String token,
                   @RequestParam String batchId, @RequestParam(defaultValue = "single", name = "mode") String analysisMode) {
        var stack = stacks.get(module);
        return stack.runs().history(sessions.access(token).actor(), batchId,
                stack.mode().requireAnalysisMode(analysisMode));
    }

    @GetMapping("/history/{id}")
    Object historyDetail(@PathVariable String module, @RequestHeader(name = "Authorization", defaultValue = "") String token,
                         @PathVariable UUID id, @RequestParam(required = false) String batchId,
                         @RequestParam(defaultValue = "single", name = "mode") String analysisMode) {
        var stack = stacks.get(module);
        return stack.runs().historyDetail(sessions.access(token).actor(), batchId, id,
                stack.mode().requireAnalysisMode(analysisMode));
    }

    @GetMapping("/coverage")
    Object coverage(@PathVariable String module, @RequestHeader(name = "Authorization", defaultValue = "") String token,
                    @RequestParam String batchId, @RequestParam(defaultValue = "fusion", name = "mode") String analysisMode) {
        var stack = stacks.get(module);
        if (!stack.mode().fusion()) throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        stack.mode().requireAnalysisMode(analysisMode);
        return stack.runs().coverage(sessions.access(token).actor(), batchId, analysisMode);
    }
    @GetMapping("/legacy-history/{id}")
    Object legacyHistory(@PathVariable String module, @RequestHeader(name = "Authorization", defaultValue = "") String token,
                         @PathVariable long id) {
        return stacks.get(module).model().legacyArchive(sessions.access(token).actor(), id);
    }

    @GetMapping("/legacy-deep-history/{id}")
    Object legacyDeepHistory(@PathVariable String module, @RequestHeader(name = "Authorization", defaultValue = "") String token,
                             @PathVariable long id) {
        var stack = stacks.get(module);
        if (!stack.mode().tiered()) throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        return stack.model().legacyDeepArchive(sessions.access(token).actor(), id);
    }
}
