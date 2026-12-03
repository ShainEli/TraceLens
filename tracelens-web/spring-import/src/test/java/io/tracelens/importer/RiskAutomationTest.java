package io.tracelens.importer;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;

class RiskAutomationTest {
    private final Settings settings = mock(Settings.class);
    private final Governance governance = mock(Governance.class);
    private final JdbcTemplate pg = mock(JdbcTemplate.class);
    private final ObjectMapper json = new ObjectMapper();
    private final UUID batch = UUID.randomUUID();

    @Test void disabledSettingDoesNotStartRiskEvaluation() {
        when(settings.riskEnabled()).thenReturn(false);
        var automation = new RiskAutomation(settings, governance, pg, json);
        assertEquals("disabled", automation.afterUpload("windows", batch, "alice").path("status").asText());
        verifyNoInteractions(governance, pg);
    }

    @Test void successfulEvaluationEmitsRiskWithoutChangingImportOutcome() {
        when(settings.riskEnabled()).thenReturn(true);
        when(governance.command(eq("windows"), eq("alice"), eq("risk_rescan"), any()))
                .thenReturn(Map.of("risk", Map.of("level", "high")));
        var automation = new RiskAutomation(settings, governance, pg, json);
        assertEquals("done", automation.afterUpload("windows", batch, "alice").path("status").asText());
        verify(governance).command(eq("windows"), eq("alice"), eq("risk_rescan"), argThat(args ->
                args.path("batchId").asText().equals(batch.toString()) && !args.path("requestId").asText().isBlank()));
        verify(pg).query(eq("SELECT pg_notify('tl_events', ?)"),
                any(org.springframework.jdbc.core.RowCallbackHandler.class), anyString());
    }

    @Test void evaluationFailureIsVisibleButNeverThrowsIntoTheUploadWorker() {
        when(settings.riskEnabled()).thenReturn(true);
        when(governance.command(anyString(), anyString(), anyString(), any()))
                .thenThrow(new IllegalStateException("revoked"));
        var automation = new RiskAutomation(settings, governance, pg, json);
        assertDoesNotThrow(() -> {
            var result = automation.afterUpload("windows", batch, "alice");
            assertEquals("failed", result.path("status").asText());
            assertEquals("AUTO_RISK_FAILED", result.path("error").asText());
        });
        verify(pg).update(startsWith("INSERT INTO audit_log"), any(), any(), any(), any());
    }
}
