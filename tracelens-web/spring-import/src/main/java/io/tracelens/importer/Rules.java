package io.tracelens.importer;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.Map;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
@ConditionalOnExpression("${TL_WORKBENCH_ENABLED:false} and "
        + "(${TL_UNIFIED:false} or (!${TL_ANALYSIS_ENABLED:false} "
        + "and '${TL_IMPORT_MODULE:windows}' == 'middleware'))")
class Rules {
    private final JdbcTemplate pg;
    private final ObjectMapper json;
    private final Workbench workbench;
    private final PilotIdentity identity;

    Rules(JdbcTemplate pg, ObjectMapper json, Workbench workbench, PilotIdentity identity) {
        this.pg = pg;
        this.json = json;
        this.workbench = workbench;
        this.identity = identity;
    }

    @Transactional
    public Object command(String username, String command, JsonNode args) {
        if (!identity.active(username, true).isAdmin()) throw new ResponseStatusException(HttpStatus.FORBIDDEN);
        if ("middleware_compile_template".equals(command)) return workbench.compileTemplate(args);
        if ("middleware_list_rules".equals(command)) return view();

        if ("middleware_save_rule".equals(command)) {
            JsonNode rule = workbench.compileTemplate(args);
            String pattern = PilotIdentity.requiredText(rule, "pattern", 4096);
            String format = PilotIdentity.requiredText(rule, "timeFormat", 256);
            String type = PilotIdentity.requiredText(rule, "middlewareType", 128);
            if (args.has("enabled") && !args.path("enabled").isBoolean()) throw badRequest();
            lock();
            Long id = pg.queryForObject("""
                    INSERT INTO middleware_rules(pattern,time_format,middleware_type,enabled)
                    VALUES (?,?,?,?) RETURNING id
                    """, Long.class, pattern, format, type, args.path("enabled").asBoolean(false));
            return Map.of("id", id, "version", changed(username, command, id));
        }
        if ("middleware_toggle_rule".equals(command)) {
            JsonNode id = args.path("id"), enabled = args.path("enabled");
            if (!id.isIntegralNumber() || !id.canConvertToLong() || id.longValue() <= 0 || !enabled.isBoolean()) {
                throw badRequest();
            }
            lock();
            if (pg.update("UPDATE middleware_rules SET enabled=? WHERE id=?",
                    enabled.booleanValue(), id.longValue()) != 1) {
                throw new ResponseStatusException(HttpStatus.NOT_FOUND);
            }
            return Map.of("version", changed(username, command, id.longValue()));
        }
        if ("middleware_validate_rule".equals(command)) return workbench.validateMiddlewareRule(args);
        if ("middleware_update_rule".equals(command)) {
            long id = requiredId(args);
            long expected = expectedRevision(args);
            var validation = workbench.validateMiddlewareRule(args);
            if (!validation.path("valid").asBoolean()) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, validation.path("error").asText("Invalid rule"));
            }
            lock();
            if (currentRevision() != expected) throw conflict();
            String pattern = PilotIdentity.requiredText(args, "pattern", 65536);
            String format = PilotIdentity.requiredText(args, "timeFormat", 128);
            String type = PilotIdentity.requiredText(args, "middlewareType", 128);
            if (!args.path("enabled").isBoolean()) throw badRequest();
            if (pg.update("UPDATE middleware_rules SET pattern=?,time_format=?,middleware_type=?,enabled=? WHERE id=?",
                    pattern, format, type, args.path("enabled").asBoolean(), id) != 1) {
                throw new ResponseStatusException(HttpStatus.NOT_FOUND);
            }
            return Map.of("id", id, "version", changed(username, command, id));
        }
        if ("middleware_delete_rule".equals(command)) {
            long id = requiredId(args);
            long expected = expectedRevision(args);
            lock();
            if (currentRevision() != expected) throw conflict();
            if (pg.update("DELETE FROM middleware_rules WHERE id=?", id) != 1) throw conflict();
            return Map.of("deleted", true, "id", id, "version", changed(username, command, id));
        }
        throw new ResponseStatusException(HttpStatus.NOT_FOUND);
    }

    private long requiredId(JsonNode args) {
        var id = args.path("id");
        if (!id.isIntegralNumber() || !id.canConvertToLong() || id.longValue() <= 0) throw badRequest();
        return id.longValue();
    }

    private long expectedRevision(JsonNode args) {
        var revision = args.path("expectedRevision");
        if (!revision.isIntegralNumber() || !revision.canConvertToLong() || revision.longValue() < 0) throw badRequest();
        return revision.longValue();
    }

    private long currentRevision() {
        Long revision = pg.queryForObject("SELECT revision FROM middleware_rule_revision WHERE singleton", Long.class);
        if (revision == null) throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE);
        return revision;
    }

    private static ResponseStatusException conflict() {
        return new ResponseStatusException(HttpStatus.CONFLICT, "Middleware rules changed; refresh and retry");
    }

    private String changed(String actor, String action, long id) {
        Long revision = pg.queryForObject("""
                UPDATE middleware_rule_revision SET revision=revision+1 WHERE singleton RETURNING revision
                """, Long.class);
        pg.update("INSERT INTO audit_log(username,action,target) VALUES (?,?,?)", actor, action, Long.toString(id));
        return "middleware-" + revision;
    }

    private Map<String, Object> view() {
        lock();
        Long revision = pg.queryForObject("SELECT revision FROM middleware_rule_revision WHERE singleton", Long.class);
        var rules = pg.query("""
                SELECT id,pattern,time_format,middleware_type,enabled FROM middleware_rules ORDER BY id
                """, (row, index) -> json.createObjectNode().put("id", row.getLong(1)).put("pattern", row.getString(2))
                .put("timeFormat", row.getString(3)).put("middlewareType", row.getString(4))
                .put("enabled", row.getBoolean(5)));
        return Map.of("version", "middleware-" + revision, "rules", rules);
    }

    String snapshot() {
        // Called inside the queue's reservation transaction, so the revision and rule rows agree.
        return json.valueToTree(view()).toString();
    }

    private void lock() {
        pg.query("SELECT pg_advisory_xact_lock(73291033)", rows -> {});
    }

    private static ResponseStatusException badRequest() {
        return new ResponseStatusException(HttpStatus.BAD_REQUEST);
    }
}
