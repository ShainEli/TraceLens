package io.tracelens.importer;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.core.io.ClassPathResource;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

@Service
@ConditionalOnProperty(name = "TL_UNIFIED", havingValue = "true")
class TraceRules {
    private static final String COLUMNS = "id,name,title,module,attack_type,kill_chain,severity,mitre,matcher,description,enabled,is_system";
    private static final String SCHEMA = """
            CREATE TABLE IF NOT EXISTS trace_rule (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                title TEXT NOT NULL,
                module TEXT NOT NULL,
                attack_type TEXT NOT NULL DEFAULT '',
                kill_chain TEXT NOT NULL DEFAULT '',
                severity TEXT NOT NULL DEFAULT '中危',
                mitre TEXT NOT NULL DEFAULT '',
                matcher TEXT NOT NULL,
                description TEXT,
                enabled INTEGER NOT NULL DEFAULT 1,
                is_system INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """;
    private final Path config;
    private final JdbcTemplate pg;
    private final ObjectMapper json;

    TraceRules(@Value("${TL_PILOT_DATA}") Path root, JdbcTemplate pg, ObjectMapper json) {
        this.config = root.toAbsolutePath().normalize().resolve("db/config.db");
        this.pg = pg;
        this.json = json;
    }

    @FunctionalInterface private interface SqlWork<T> { T run(Connection connection) throws Exception; }

    ObjectNode command(String actor, String command, JsonNode args) {
        return switch (command) {
            case "settings_trace_list" -> list(args.path("q").asText(""));
            case "settings_trace_save" -> save(actor, args);
            case "settings_trace_toggle" -> toggle(actor, args);
            case "settings_trace_delete" -> delete(actor, args);
            case "settings_trace_validate" -> validate(args);
            case "settings_rules_export" -> exportRules();
            case "settings_rules_import" -> importRules(actor, args);
            default -> throw badRequest("Unknown trace rule command");
        };
    }

    private ObjectNode list(String query) {
        return locked(connection -> {
            String like = likePattern(query);
            var response = json.createObjectNode();
            var rows = response.putArray("data");
            int total = 0;
            try (var statement = connection.prepareStatement("SELECT " + COLUMNS + " FROM trace_rule"
                    + " WHERE name LIKE ? ESCAPE '\\' OR title LIKE ? ESCAPE '\\' ORDER BY module,severity,name")) {
                statement.setString(1, like);
                statement.setString(2, like);
                try (var result = statement.executeQuery()) {
                    while (result.next()) {
                        rows.add(readRule(result));
                        total++;
                    }
                }
            }
            response.put("total", total).put("revision", currentRevision());
            return response;
        });
    }

    private ObjectNode save(String actor, JsonNode input) {
        return locked(connection -> {
            long expected = expectedRevision(input);
            checkRevision(expected);
            var valid = validateRule(connection, input);
            if (!valid.path("valid").asBoolean()) throw badRequest(valid.path("error").asText("Invalid rule"));
            long id = input.path("id").asLong(0);
            if (id < 0 || input.has("id") && !input.path("id").isIntegralNumber()) throw badRequest("Invalid rule id");
            boolean enabled = input.path("enabled").asBoolean(true);
            if (id == 0) {
                try (var statement = connection.prepareStatement("""
                        INSERT INTO trace_rule(name,title,module,attack_type,kill_chain,severity,mitre,matcher,description,enabled,is_system,created_at,updated_at)
                        VALUES (?,?,?,?,?,?,?,?,?,?,0,datetime('now'),datetime('now'))
                        """, PreparedStatement.RETURN_GENERATED_KEYS)) {
                    bindRule(statement, input, enabled);
                    statement.executeUpdate();
                    try (var keys = statement.getGeneratedKeys()) {
                        if (!keys.next()) throw new SQLException("Missing generated rule id");
                        id = keys.getLong(1);
                    }
                }
            } else {
                try (var statement = connection.prepareStatement("""
                        UPDATE trace_rule SET name=?,title=?,module=?,attack_type=?,kill_chain=?,severity=?,mitre=?,matcher=?,description=?,enabled=?,updated_at=datetime('now')
                        WHERE id=?
                        """)) {
                    bindRule(statement, input, enabled);
                    statement.setLong(11, id);
                    if (statement.executeUpdate() != 1) throw new ResponseStatusException(HttpStatus.NOT_FOUND);
                }
            }
            long revision = bumpRevision(expected);
            audit(actor, "settings_trace_save", Long.toString(id), revision);
            var response = readById(connection, id);
            response.put("revision", revision);
            return response;
        });
    }

    private ObjectNode toggle(String actor, JsonNode input) {
        return locked(connection -> {
            long id = requiredId(input);
            long expected = expectedRevision(input);
            checkRevision(expected);
            if (!input.path("enabled").isBoolean()) throw badRequest("Invalid enabled state");
            try (var statement = connection.prepareStatement(
                    "UPDATE trace_rule SET enabled=?,updated_at=datetime('now') WHERE id=?")) {
                statement.setBoolean(1, input.path("enabled").asBoolean());
                statement.setLong(2, id);
                if (statement.executeUpdate() != 1) throw new ResponseStatusException(HttpStatus.NOT_FOUND);
            }
            long revision = bumpRevision(expected);
            audit(actor, "settings_trace_toggle", Long.toString(id), revision);
            var response = readById(connection, id);
            response.put("revision", revision);
            return response;
        });
    }

    private ObjectNode delete(String actor, JsonNode input) {
        return locked(connection -> {
            long id = requiredId(input);
            long expected = expectedRevision(input);
            checkRevision(expected);
            try (var statement = connection.prepareStatement("SELECT is_system FROM trace_rule WHERE id=?")) {
                statement.setLong(1, id);
                try (var row = statement.executeQuery()) {
                    if (!row.next()) throw new ResponseStatusException(HttpStatus.NOT_FOUND);
                    if (row.getBoolean(1)) throw badRequest("System rules cannot be deleted");
                }
            }
            try (var statement = connection.prepareStatement("DELETE FROM trace_rule WHERE id=?")) {
                statement.setLong(1, id);
                statement.executeUpdate();
            }
            long revision = bumpRevision(expected);
            audit(actor, "settings_trace_delete", Long.toString(id), revision);
            return json.createObjectNode().put("deleted", true).put("id", id).put("revision", revision);
        });
    }

    private ObjectNode validate(JsonNode input) {
        return locked(connection -> validateRule(connection, input));
    }

    private ObjectNode validateRule(Connection connection, JsonNode input) {
        String module = input.path("module").asText("windows");
        if (!Set.of("windows", "linux", "middleware", "database", "edr", "forensics").contains(module)) {
            return invalid("不支持的规则模块：" + module);
        }
        String raw = input.path("matcher").asText("{}");
        JsonNode matcher;
        try {
            matcher = json.readTree(raw);
        } catch (IOException error) {
            return invalid("JSON 解析失败");
        }
        if (matcher == null || !matcher.isObject()) return invalid("matcher 必须是 JSON 对象");
        if (matcher.has("text_regex")) {
            if (!matcher.path("text_regex").isTextual()) return invalid("text_regex 必须是字符串");
            try {
                Pattern.compile(matcher.path("text_regex").asText());
            } catch (RuntimeException error) {
                return invalid("正则预检失败：" + error.getMessage());
            }
        }
        var refs = new ArrayList<String>();
        if (matcher.has("threshold")) {
            var threshold = matcher.path("threshold");
            if (!threshold.path("ref").isTextual() || threshold.path("count").asLong(0) < 1) {
                return invalid("threshold 需要 ref 且 count ≥1");
            }
            refs.add(threshold.path("ref").asText());
        }
        if (matcher.has("sequence")) {
            if (!matcher.path("sequence").isArray() || matcher.path("sequence").size() < 2) {
                return invalid("sequence 需至少两个环节");
            }
            for (var step : matcher.path("sequence")) {
                if (!step.path("ref").isTextual()) return invalid("sequence 每个环节需要 ref");
                refs.add(step.path("ref").asText());
            }
        }
        if (refs.isEmpty()) {
            if ("windows".equals(module) && !matcher.has("event_id") && !matcher.has("text_regex")) {
                return invalid("windows 规则需 event_id 或 text_regex 之一");
            }
            if ("middleware".equals(module) && !matcher.has("text_regex")) {
                return invalid("middleware 规则必须提供 text_regex");
            }
        }
        if (!refs.isEmpty()) {
            var rules = new ArrayList<ObjectNode>();
            try (var statement = connection.prepareStatement("SELECT name,module,matcher FROM trace_rule");
                 var rows = statement.executeQuery()) {
                while (rows.next()) {
                    rules.add(json.createObjectNode().put("name", rows.getString(1))
                            .put("module", rows.getString(2)).put("matcher", rows.getString(3)));
                }
            } catch (SQLException error) {
                throw new IllegalStateException(error);
            }
            for (String ref : refs) {
                var found = rules.stream().filter(rule -> ref.equals(rule.path("name").asText())).findFirst();
                if (found.isEmpty()) return invalid("引用的规则不存在：" + ref);
                if (!module.equals(found.get().path("module").asText())) {
                    return invalid("引用的规则必须属于同一模块：" + ref);
                }
            }
            var queue = new ArrayDeque<>(refs);
            var seen = new HashSet<String>();
            int steps = 0;
            while (!queue.isEmpty()) {
                if (++steps > 64) return invalid("引用链过深（疑似环引用）");
                String name = queue.removeFirst();
                if (!seen.add(name)) return invalid("存在环引用：" + name);
                var found = rules.stream().filter(rule -> name.equals(rule.path("name").asText())).findFirst();
                if (found.isEmpty()) continue;
                try {
                    var nested = json.readTree(found.get().path("matcher").asText());
                    if (nested.path("threshold").path("ref").isTextual()) {
                        queue.add(nested.path("threshold").path("ref").asText());
                    }
                    if (nested.path("sequence").isArray()) {
                        for (var step : nested.path("sequence")) queue.add(step.path("ref").asText());
                    }
                } catch (IOException ignored) {
                    return invalid("被引用规则的 matcher 无效：" + name);
                }
            }
        }
        var response = json.createObjectNode().put("valid", true);
        response.set("refs", json.valueToTree(refs));
        response.putArray("groups");
        return response;
    }

    private ObjectNode exportRules() {
        var response = json.createObjectNode().put("format", "tracelens-rules").put("version", 1);
        response.set("trace", list(""));
        var middleware = json.createObjectNode();
        Long revision = pg.queryForObject("SELECT revision FROM middleware_rule_revision WHERE singleton", Long.class);
        middleware.put("version", "middleware-" + (revision == null ? 0 : revision));
        var rules = middleware.putArray("rules");
        for (var row : pg.queryForList(
                "SELECT id,pattern,time_format,middleware_type,enabled FROM middleware_rules ORDER BY id")) {
            rules.add(json.createObjectNode().put("id", ((Number) row.get("id")).longValue())
                    .put("pattern", (String) row.get("pattern")).put("timeFormat", (String) row.get("time_format"))
                    .put("middlewareType", (String) row.get("middleware_type"))
                    .put("enabled", Boolean.TRUE.equals(row.get("enabled"))));
        }
        response.set("middleware", middleware);
        return response;
    }

    private ObjectNode importRules(String actor, JsonNode input) {
        int imported = 0, skipped = 0;
        var errors = json.createArrayNode();
        var traceRows = input.path("trace").isArray() ? input.path("trace") : input.path("trace").path("data");
        if (!traceRows.isArray() || traceRows.size() > 512) throw badRequest("Invalid trace rule package");
        for (var row : traceRows) {
            if (row.path("isSystem").asBoolean(false)) continue;
            try {
                if (existsByName(row.path("name").asText(""))) {
                    skipped++;
                    continue;
                }
                var copy = row instanceof ObjectNode object ? object.deepCopy() : json.createObjectNode();
                copy.put("id", 0).put("isSystem", false).put("expectedRevision", currentRevision());
                save(actor, copy);
                imported++;
            } catch (ResponseStatusException error) {
                errors.add(row.path("name").asText("?") + ": " + error.getReason());
            }
        }
        var middlewareRows = input.path("middleware").path("rules");
        if (!middlewareRows.isArray() || middlewareRows.size() > 512) throw badRequest("Invalid middleware rule package");
        int middlewareImported = importMiddleware(actor, middlewareRows, errors);
        imported += middlewareImported;
        var response = json.createObjectNode().put("imported", imported).put("skipped", skipped)
                .put("revision", currentRevision());
        response.set("errors", errors);
        return response;
    }

    private int importMiddleware(String actor, JsonNode rows, com.fasterxml.jackson.databind.node.ArrayNode errors) {
        int imported = 0;
        for (var row : rows) {
            try {
                long id = row.path("id").asLong(0);
                if (id <= 0) throw badRequest("Invalid middleware rule id");
                if (Boolean.TRUE.equals(pg.queryForObject(
                        "SELECT EXISTS(SELECT 1 FROM middleware_rules WHERE id=?)", Boolean.class, id))) continue;
                String pattern = requiredText(row, "pattern", 65536);
                String format = requiredText(row, "timeFormat", 128);
                String type = requiredText(row, "middlewareType", 128);
                pg.update("INSERT INTO middleware_rules(id,pattern,time_format,middleware_type,enabled) VALUES (?,?,?,?,?)",
                        id, pattern, format, type, row.path("enabled").asBoolean(false));
                imported++;
            } catch (ResponseStatusException error) {
                errors.add("middleware #" + row.path("id").asLong() + ": " + error.getReason());
            }
        }
        if (imported > 0) {
            Long revision = pg.queryForObject(
                    "UPDATE middleware_rule_revision SET revision=revision+1 WHERE singleton RETURNING revision", Long.class);
            pg.update("INSERT INTO audit_log(username,action,target,detail) VALUES (?,?,?,?::jsonb)",
                    actor, "settings_rules_import_middleware", "middleware",
                    json.createObjectNode().put("imported", imported).put("revision", revision).toString());
        }
        return imported;
    }

    private boolean existsByName(String name) {
        return locked(connection -> {
            try (var statement = connection.prepareStatement("SELECT EXISTS(SELECT 1 FROM trace_rule WHERE name=?)")) {
                statement.setString(1, name);
                try (var row = statement.executeQuery()) {
                    return row.next() && row.getLong(1) == 1;
                }
            }
        });
    }

    private ObjectNode readById(Connection connection, long id) throws SQLException {
        try (var statement = connection.prepareStatement("SELECT " + COLUMNS + " FROM trace_rule WHERE id=?")) {
            statement.setLong(1, id);
            try (var row = statement.executeQuery()) {
                if (!row.next()) throw new ResponseStatusException(HttpStatus.NOT_FOUND);
                return readRule(row);
            }
        }
    }

    private ObjectNode readRule(ResultSet row) throws SQLException {
        return json.createObjectNode().put("id", row.getLong(1)).put("name", row.getString(2))
                .put("title", row.getString(3)).put("module", row.getString(4))
                .put("attackType", row.getString(5)).put("killChain", row.getString(6))
                .put("severity", row.getString(7)).put("mitre", row.getString(8))
                .put("matcher", row.getString(9)).put("description", row.getString(10))
                .put("enabled", row.getBoolean(11)).put("isSystem", row.getBoolean(12));
    }

    private void bindRule(PreparedStatement statement, JsonNode input, boolean enabled) throws SQLException {
        statement.setString(1, requiredText(input, "name", 128));
        statement.setString(2, requiredText(input, "title", 256));
        statement.setString(3, requiredText(input, "module", 32));
        statement.setString(4, input.path("attackType").asText(""));
        statement.setString(5, input.path("killChain").asText(""));
        statement.setString(6, requiredText(input, "severity", 16));
        statement.setString(7, input.path("mitre").asText(""));
        statement.setString(8, requiredText(input, "matcher", 65536));
        statement.setString(9, input.path("description").asText(""));
        statement.setBoolean(10, enabled);
    }

    private <T> T locked(SqlWork<T> work) {
        pg.query("SELECT pg_advisory_xact_lock(73291061)", rs -> {});
        try {
            Files.createDirectories(config.getParent());
            try (var connection = DriverManager.getConnection("jdbc:sqlite:" + config)) {
                connection.setAutoCommit(false);
                try {
                    initialize(connection);
                    T result = work.run(connection);
                    connection.commit();
                    return result;
                } catch (Exception error) {
                    connection.rollback();
                    if (error instanceof RuntimeException runtime) throw runtime;
                    throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "Trace rule database failed", error);
                }
            }
        } catch (IOException | SQLException error) {
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "Trace rule database unavailable", error);
        }
    }

    private void initialize(Connection connection) throws SQLException, IOException {
        try (var statement = connection.createStatement()) {
            statement.executeUpdate(SCHEMA);
            statement.executeUpdate("CREATE INDEX IF NOT EXISTS idx_trule_enabled ON trace_rule(enabled)");
        }
        JsonNode seeds;
        try (var input = new ClassPathResource("trace-rules-builtin-v1.json").getInputStream()) {
            seeds = json.readTree(input);
        }
        if (!seeds.isArray() || seeds.size() != 116) throw new IOException("Invalid builtin trace rule seed");
        // 幂等补种：新装机落全量，存量库增量补齐新增系统规则且不动既有行（用户禁用/编辑不受影响）
        try (var statement = connection.prepareStatement("""
                INSERT OR IGNORE INTO trace_rule(name,title,module,attack_type,kill_chain,severity,mitre,matcher,description,enabled,is_system,created_at,updated_at)
                VALUES (?,?,?,?,?,?,?,?,?,1,1,'builtin-v1','builtin-v1')
                """)) {
            for (var seed : seeds) {
                statement.setString(1, seed.path("name").asText());
                statement.setString(2, seed.path("title").asText());
                statement.setString(3, seed.path("module").asText());
                statement.setString(4, seed.path("attack_type").asText());
                statement.setString(5, seed.path("kill_chain").asText());
                statement.setString(6, seed.path("severity").asText());
                statement.setString(7, seed.path("mitre").asText());
                statement.setString(8, seed.path("matcher").asText());
                statement.setString(9, seed.path("description").asText());
                statement.addBatch();
            }
            statement.executeBatch();
        }
    }

    private long currentRevision() {
        var rows = pg.queryForList("SELECT revision FROM app_setting WHERE key='trace_rules'");
        return rows.isEmpty() ? 0 : ((Number) rows.get(0).get("revision")).longValue();
    }

    private void checkRevision(long expected) {
        if (expected != currentRevision()) throw conflict();
    }

    private long bumpRevision(long expected) {
        long next = expected + 1;
        pg.update("""
                INSERT INTO app_setting(key,value,revision) VALUES ('trace_rules',?::jsonb,?)
                ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value,revision=EXCLUDED.revision
                """, json.createObjectNode().put("revision", next).toString(), next);
        return next;
    }

    private void audit(String actor, String action, String target, long revision) {
        pg.update("INSERT INTO audit_log(username,action,target,detail) VALUES (?,?,?,?::jsonb)",
                actor, action, target, json.createObjectNode().put("revision", revision).toString());
    }

    private static long expectedRevision(JsonNode input) {
        var value = input.path("expectedRevision");
        if (!value.isIntegralNumber() || !value.canConvertToLong() || value.longValue() < 0) {
            throw badRequest("Invalid expected revision");
        }
        return value.longValue();
    }

    private static long requiredId(JsonNode input) {
        var value = input.path("id");
        if (!value.isIntegralNumber() || !value.canConvertToLong() || value.longValue() <= 0) {
            throw badRequest("Invalid rule id");
        }
        return value.longValue();
    }

    private static String requiredText(JsonNode input, String key, int maximum) {
        var value = input.path(key);
        if (!value.isTextual() || value.asText().isBlank() || value.asText().length() > maximum
                || value.asText().indexOf(0) >= 0) throw badRequest("Invalid " + key);
        return value.asText().strip();
    }

    private static String likePattern(String value) {
        String escaped = value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_");
        return "%" + escaped + "%";
    }

    private static ObjectNode invalid(String reason) {
        return new ObjectMapper().createObjectNode().put("valid", false).put("error", reason);
    }

    private static ResponseStatusException badRequest(String message) {
        return new ResponseStatusException(HttpStatus.BAD_REQUEST, message);
    }

    private static ResponseStatusException conflict() {
        return new ResponseStatusException(HttpStatus.CONFLICT, "Trace rules changed; refresh and retry");
    }
}
