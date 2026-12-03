package io.tracelens.importer;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.server.ResponseStatusException;

class TraceRulesTest {
    @TempDir Path root;
    private final ObjectMapper json = new ObjectMapper();
    private final JdbcTemplate pg = mock(JdbcTemplate.class);
    private final AtomicLong revision = new AtomicLong();

    private TraceRules rules() {
        when(pg.queryForList("SELECT revision FROM app_setting WHERE key='trace_rules'"))
                .thenAnswer(ignored -> revision.get() == 0 ? List.of() : List.of(Map.of("revision", revision.get())));
        doAnswer(invocation -> {
            if (invocation.getArgument(0).toString().contains("app_setting")) {
                revision.set(invocation.getArgument(2, Long.class));
            }
            return 1;
        }).when(pg).update(anyString(), any(Object[].class));
        return new TraceRules(root, pg, json);
    }

    private ObjectNode customRule(String name, String matcher) {
        return json.createObjectNode().put("name", name).put("title", "合成规则").put("module", "windows")
                .put("attackType", "").put("killChain", "initial-access").put("severity", "高危")
                .put("mitre", "T1110").put("matcher", matcher).put("description", "test fixture")
                .put("enabled", true).put("expectedRevision", 0);
    }

    @Test void initializesBuiltinsOnceAndSupportsCustomCrud() {
        var service = rules();
        var initial = service.command("admin", "settings_trace_list", json.createObjectNode());
        assertEquals(116, initial.path("total").asInt());
        assertEquals(0, initial.path("revision").asInt());
        assertEquals(116, service.command("admin", "settings_trace_list", json.createObjectNode())
                .path("total").asInt());

        var created = service.command("admin", "settings_trace_save", customRule("x-test-logon", "{\"event_id\":4625}"));
        long id = created.path("id").asLong();
        assertTrue(id > 0);
        assertEquals(1, created.path("revision").asLong());
        assertEquals(117, service.command("admin", "settings_trace_list", json.createObjectNode())
                .path("total").asInt());

        var toggle = customRule("x-test-logon", "{\"event_id\":4625}").put("expectedRevision", 1)
                .put("enabled", false).put("id", id);
        assertFalse(service.command("admin", "settings_trace_toggle", toggle).path("enabled").asBoolean());
        var edit = customRule("x-test-logon", "{\"event_id\":4688,\"text_regex\":\"(?i)cmd\"}")
                .put("expectedRevision", 2).put("id", id);
        assertEquals(4688, service.command("admin", "settings_trace_save", edit).path("matcher").asText()
                .contains("4688") ? 4688 : 0);
        var remove = json.createObjectNode().put("id", id).put("expectedRevision", 3);
        assertTrue(service.command("admin", "settings_trace_delete", remove).path("deleted").asBoolean());
        assertEquals(116, service.command("admin", "settings_trace_list", json.createObjectNode())
                .path("total").asInt());
    }

    @Test void rejectsSystemDeleteStaleRevisionsAndInvalidCompositeReferences() {
        var service = rules();
        service.command("admin", "settings_trace_list", json.createObjectNode());
        var system = service.command("admin", "settings_trace_list", json.createObjectNode())
                .path("data").get(0);
        var denied = json.createObjectNode().put("id", system.path("id").asLong()).put("expectedRevision", 0);
        assertThrows(ResponseStatusException.class,
                () -> service.command("admin", "settings_trace_delete", denied));
        assertThrows(ResponseStatusException.class,
                () -> service.command("admin", "settings_trace_save",
                        customRule("x-stale", "{\"event_id\":1}").put("expectedRevision", 9)));
        var missing = customRule("x-composite", "{\"threshold\":{\"ref\":\"missing\",\"count\":2}}");
        var validation = service.command("admin", "settings_trace_validate", missing);
        assertFalse(validation.path("valid").asBoolean());
        assertTrue(validation.path("error").asText().contains("不存在"));
        var windows = customRule("x-bad", "{}");
        assertFalse(service.command("admin", "settings_trace_validate", windows).path("valid").asBoolean());
    }

    @Test void exportsVersionedRulesAndSkipsDuplicateImports() {
        var service = rules();
        service.command("admin", "settings_trace_save", customRule("x-export", "{\"event_id\":4625}"));
        when(pg.queryForObject("SELECT revision FROM middleware_rule_revision WHERE singleton", Long.class))
                .thenReturn(3L);
        when(pg.queryForList(startsWith("SELECT id,pattern,time_format,middleware_type,enabled FROM middleware_rules")))
                .thenReturn(new ArrayList<>());
        var exported = service.command("admin", "settings_rules_export", json.createObjectNode());
        assertEquals("tracelens-rules", exported.path("format").asText());
        assertEquals(1, exported.path("version").asInt());
        assertEquals(117, exported.path("trace").path("total").asInt());

        var imported = service.command("admin", "settings_rules_import", exported);
        assertEquals(0, imported.path("imported").asInt());
        assertEquals(1, imported.path("skipped").asInt());
        assertEquals(117, service.command("admin", "settings_trace_list", json.createObjectNode())
                .path("total").asInt());
    }
}
