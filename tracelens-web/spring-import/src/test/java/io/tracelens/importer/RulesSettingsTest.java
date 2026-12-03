package io.tracelens.importer;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.server.ResponseStatusException;

class RulesSettingsTest {
    private final ObjectMapper json = new ObjectMapper();
    private final JdbcTemplate pg = mock(JdbcTemplate.class);
    private final Workbench workbench = mock(Workbench.class);
    private final PilotIdentity identity = mock(PilotIdentity.class);
    private final AtomicLong revision = new AtomicLong(2);

    private Rules service() {
        when(identity.active("admin", true)).thenReturn(new PilotIdentity.Actor("admin", "admin"));
        when(pg.queryForObject(anyString(), eq(Long.class))).thenAnswer(invocation -> {
            String sql = invocation.getArgument(0);
            if (sql.startsWith("SELECT revision FROM middleware_rule_revision")) return revision.get();
            if (sql.startsWith("UPDATE middleware_rule_revision")) return revision.incrementAndGet();
            return null;
        });
        return new Rules(pg, json, workbench, identity);
    }

    @Test void updatesAndDeletesRulesOnlyAtTheExpectedRevision() {
        var rules = service();
        when(workbench.validateMiddlewareRule(any())).thenReturn(json.createObjectNode().put("valid", true));
        when(pg.update(startsWith("UPDATE middleware_rules SET"), any(), any(), any(), any(), anyLong())).thenReturn(1);
        when(pg.update(startsWith("DELETE FROM middleware_rules"), anyLong())).thenReturn(1);
        var input = json.createObjectNode().put("id", 9).put("expectedRevision", 2)
                .put("pattern", "^fixture$").put("timeFormat", "none").put("middlewareType", "fixture")
                .put("enabled", true);
        assertEquals("middleware-3", json.valueToTree(rules.command("admin", "middleware_update_rule", input)).path("version").asText());
        var remove = json.createObjectNode().put("id", 9).put("expectedRevision", 3);
        assertEquals("middleware-4", json.valueToTree(rules.command("admin", "middleware_delete_rule", remove)).path("version").asText());
        assertThrows(ResponseStatusException.class, () -> rules.command("admin", "middleware_delete_rule", remove));
    }

    @Test void invalidRuleNeverReachesTheDatabaseAndValidationUsesTheRealWorkbenchBoundary() {
        var rules = service();
        when(workbench.validateMiddlewareRule(any())).thenReturn(json.createObjectNode().put("valid", false)
                .put("error", "invalid regular expression"));
        var input = json.createObjectNode().put("id", 9).put("expectedRevision", 2)
                .put("pattern", "[").put("timeFormat", "none").put("middlewareType", "fixture");
        assertEquals(400, assertThrows(ResponseStatusException.class,
                () -> rules.command("admin", "middleware_update_rule", input)).getStatusCode().value());
        assertFalse(json.valueToTree(rules.command("admin", "middleware_validate_rule", input)).path("valid").asBoolean());
        verify(pg, never()).update(anyString(), any(Object[].class));
        verify(workbench, times(2)).validateMiddlewareRule(any());
    }
}
