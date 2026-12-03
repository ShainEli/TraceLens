package io.tracelens.importer;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.util.UUID;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

@Service
@ConditionalOnProperty(name = "TL_UNIFIED", havingValue = "true")
class RiskAutomation {
    private final Settings settings;
    private final Governance governance;
    private final JdbcTemplate pg;
    private final ObjectMapper json;

    RiskAutomation(Settings settings, Governance governance, JdbcTemplate pg, ObjectMapper json) {
        this.settings = settings;
        this.governance = governance;
        this.pg = pg;
        this.json = json;
    }

    ObjectNode afterUpload(String module, UUID batchId, String owner) {
        try {
            if (!settings.riskEnabled()) return json.createObjectNode().put("status", "disabled");
            var args = json.createObjectNode().put("batchId", batchId.toString())
                    .put("requestId", UUID.randomUUID().toString());
            Object result = governance.command(module, owner, "risk_rescan", args);
            JsonNode risk = json.valueToTree(result).path("risk");
            emit(owner, json.createObjectNode().put("module", module).put("batchId", batchId.toString()).set("risk", risk));
            return json.createObjectNode().put("status", "done").set("risk", risk);
        } catch (RuntimeException failure) {
            try {
                pg.update("INSERT INTO audit_log(username,action,target,detail) VALUES (?,?,?,?::jsonb)",
                        owner, "risk_auto_failed", batchId.toString(),
                        json.createObjectNode().put("module", module).put("error", "AUTO_RISK_FAILED").toString());
            } catch (RuntimeException ignored) { }
            try {
                emit(owner, json.createObjectNode().put("module", module).put("batchId", batchId.toString())
                        .put("error", "AUTO_RISK_FAILED"));
            } catch (RuntimeException ignored) { }
            return json.createObjectNode().put("status", "failed").put("error", "AUTO_RISK_FAILED");
        }
    }

    private void emit(String owner, ObjectNode payload) {
        var event = json.createObjectNode().put("origin", "spring-import").put("taskOwner", owner)
                .put("event", "risk-scan-done");
        event.set("payload", payload);
        pg.query("SELECT pg_notify('tl_events', ?)", rs -> { }, event.toString());
    }
}
