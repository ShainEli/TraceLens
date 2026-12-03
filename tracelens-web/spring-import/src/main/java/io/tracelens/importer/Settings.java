package io.tracelens.importer;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.net.URI;
import java.util.List;
import java.util.Map;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;

@Service
@ConditionalOnProperty(name = "TL_UNIFIED", havingValue = "true")
class Settings {
    private static final String MODEL_FIELDS =
            "platform_id,name,model,enabled,revision,base_url,secret_ciphertext,is_default";
    private final PilotIdentity identity;
    private final JdbcTemplate pg;
    private final TransactionTemplate tx;
    private final ObjectMapper json;
    private final SecretBox secrets;
    private final String defaultEndpoint;
    private final String defaultSecret;
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private TraceRules traceRules;

    Settings(PilotIdentity identity, JdbcTemplate pg, TransactionTemplate tx, ObjectMapper json,
                   SecretBox secrets,
                   @org.springframework.beans.factory.annotation.Value("${TL_ANALYSIS_MODEL_URL:}") String defaultEndpoint,
                   @org.springframework.beans.factory.annotation.Value("${TL_ANALYSIS_MODEL_SECRET:}") String defaultSecret) {
        this.identity = identity;
        this.pg = pg;
        this.tx = tx;
        this.json = json;
        this.secrets = secrets;
        this.defaultEndpoint = defaultEndpoint;
        this.defaultSecret = defaultSecret;
    }

    record TiConfig(String baseUrl, String apiKey, boolean insecure) {}

    Object command(String username, String command, JsonNode args) {
        if (!identity.active(username, true).isAdmin()) throw new ResponseStatusException(HttpStatus.FORBIDDEN);
        return switch (command) {
            case "settings_models_list" -> listModels();
            case "settings_model_save" -> saveModel(username, args);
            case "settings_model_delete" -> deleteModel(username, args);
            case "settings_model_default" -> setDefaultModel(username, args);
            case "settings_ti_get" -> tiView();
            case "settings_ti_save" -> saveTi(username, args);
            case "settings_risk_get" -> riskView();
            case "settings_risk_save" -> saveRisk(username, args);
            case "settings_trace_list", "settings_trace_save", "settings_trace_toggle", "settings_trace_delete",
                    "settings_trace_validate", "settings_rules_export", "settings_rules_import" -> {
                if (traceRules == null) throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE);
                yield traceRules.command(username, command, args);
            }
            default -> throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        };
    }

    private ObjectNode listModels() {
        var response = json.createObjectNode();
        var platforms = response.putArray("platforms");
        pg.query("SELECT " + MODEL_FIELDS + " FROM analysis_models ORDER BY is_default DESC,platform_id", rs -> {
            platforms.add(modelView(rs, 1));
        });
        return response;
    }

    private ObjectNode saveModel(String actor, JsonNode input) {
        return tx.execute(status -> {
            lock();
            String id = PilotIdentity.requiredText(input, "id", 48);
            if (!id.matches("[A-Za-z0-9][A-Za-z0-9._-]{0,47}")) throw badRequest("Invalid platform id");
            String name = PilotIdentity.requiredText(input, "name", 80);
            String model = PilotIdentity.requiredText(input, "model", 128);
            if (name.codePoints().anyMatch(Character::isISOControl)
                    || model.codePoints().anyMatch(Character::isISOControl)) throw badRequest("Invalid platform text");
            long expected = revision(input);
            boolean exists = Boolean.TRUE.equals(pg.queryForObject(
                    "SELECT EXISTS(SELECT 1 FROM analysis_models WHERE platform_id=?)", Boolean.class, id));
            long currentRevision = exists ? requiredRevision(id) : 0;
            if (currentRevision != expected) throw conflict();
            String baseUrl = optionalText(input, "baseUrl", 2048);
            String endpoint = baseUrl.isEmpty() ? "" : normalizeModelEndpoint(baseUrl);
            boolean enabled = booleanValue(input, "enabled", true);
            boolean isDefault = booleanValue(input, "isDefault", false);
            boolean clearKey = booleanValue(input, "clearKey", false);
            String apiKey = optionalText(input, "apiKey", 256);
            if (!apiKey.matches("[!-~]{0,256}")) throw badRequest("Invalid API key");
            String previous = exists ? pg.queryForObject(
                    "SELECT secret_ciphertext FROM analysis_models WHERE platform_id=?", String.class, id) : null;
            String ciphertext = clearKey ? null : !apiKey.isEmpty() ? secrets.seal(apiKey) : previous;
            if (isDefault) pg.update("UPDATE analysis_models SET is_default=false");
            long next = expected + 1;
            if (exists) {
                int changed = pg.update("""
                        UPDATE analysis_models SET name=?,model=?,base_url=?,secret_ciphertext=?,enabled=?,is_default=?,revision=revision+1
                        WHERE platform_id=? AND revision=?
                        """, name, model, endpoint.isEmpty() ? null : endpoint, ciphertext, enabled, isDefault, id, expected);
                if (changed != 1) throw conflict();
            } else {
                pg.update("""
                        INSERT INTO analysis_models(platform_id,name,model,base_url,secret_ciphertext,enabled,is_default,revision)
                        VALUES (?,?,?,?,?,?,?,?)
                        """, id, name, model, endpoint.isEmpty() ? null : endpoint, ciphertext, enabled, isDefault, next);
            }
            audit(actor, "settings_model_save", id, json.createObjectNode().put("revision", next));
            return modelById(id);
        });
    }

    private ObjectNode deleteModel(String actor, JsonNode input) {
        return tx.execute(status -> {
            lock();
            String id = PilotIdentity.requiredText(input, "id", 48);
            long expected = revision(input);
            if (expected < 1 || pg.update("DELETE FROM analysis_models WHERE platform_id=? AND revision=?", id, expected) != 1) {
                throw conflict();
            }
            audit(actor, "settings_model_delete", id, json.createObjectNode().put("revision", expected + 1));
            return json.createObjectNode().put("deleted", true).put("id", id);
        });
    }

    private ObjectNode setDefaultModel(String actor, JsonNode input) {
        return tx.execute(status -> {
            lock();
            String id = PilotIdentity.requiredText(input, "id", 48);
            long expected = revision(input);
            var rows = pg.queryForList("SELECT revision,enabled FROM analysis_models WHERE platform_id=?", id);
            if (rows.size() != 1 || ((Number) rows.get(0).get("revision")).longValue() != expected) throw conflict();
            if (!Boolean.TRUE.equals(rows.get(0).get("enabled"))) throw badRequest("A disabled platform cannot be default");
            pg.update("UPDATE analysis_models SET is_default=false");
            pg.update("UPDATE analysis_models SET is_default=true,revision=revision+1 WHERE platform_id=?", id);
            audit(actor, "settings_model_default", id, json.createObjectNode().put("revision", expected + 1));
            return modelById(id);
        });
    }

    private ObjectNode modelById(String id) {
        var response = json.createObjectNode();
        var rows = pg.query("SELECT " + MODEL_FIELDS + " FROM analysis_models WHERE platform_id=?",
                (rs, rowNum) -> modelView(rs, 1), id);
        if (rows.size() != 1) throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        return rows.get(0);
    }

    private ObjectNode modelView(java.sql.ResultSet row, int ignored) {
        try {
            String baseUrl = row.getString(6);
            String ciphertext = row.getString(7);
            boolean hasKey = ciphertext != null && !ciphertext.isEmpty()
                    || (baseUrl == null || baseUrl.isEmpty()) && !defaultSecret.isEmpty();
            return json.createObjectNode().put("id", row.getString(1)).put("name", row.getString(2))
                    .put("model", row.getString(3)).put("enabled", row.getBoolean(4))
                    .put("revision", row.getLong(5)).put("baseUrl", baseUrl == null ? "" : baseUrl)
                    .put("hasKey", hasKey).put("isDefault", row.getBoolean(8));
        } catch (java.sql.SQLException error) {
            throw new IllegalStateException(error);
        }
    }

    ModelConnection modelConnection(String id, long expectedRevision) {
        var rows = pg.queryForList(
                "SELECT base_url,secret_ciphertext,revision FROM analysis_models WHERE platform_id=? AND enabled", id);
        if (rows.size() != 1 || ((Number) rows.get(0).get("revision")).longValue() != expectedRevision) {
            throw badRequest("Analysis platform unavailable or changed");
        }
        String base = string(rows.get(0).get("base_url"));
        String endpoint = base.isEmpty() ? defaultEndpoint : base;
        String secret = base.isEmpty() ? defaultSecret : secrets.open(string(rows.get(0).get("secret_ciphertext")));
        if (endpoint.isBlank()) throw badRequest("Analysis platform endpoint unavailable");
        return new ModelConnection(URI.create(endpoint), secret);
    }

    private ObjectNode tiView() {
        var setting = setting("ti");
        String ciphertext = setting.path("value").path("secretCiphertext").asText("");
        return json.createObjectNode().put("baseUrl", setting.path("value").path("baseUrl").asText(""))
                .put("hasKey", !ciphertext.isEmpty()).put("insecure", setting.path("value").path("insecure").asBoolean(false))
                .put("revision", setting.path("revision").asLong());
    }

    TiConfig tiConfig() {
        var setting = setting("ti");
        return new TiConfig(setting.path("value").path("baseUrl").asText(""),
                secrets.open(setting.path("value").path("secretCiphertext").asText("")),
                setting.path("value").path("insecure").asBoolean(false));
    }

    private ObjectNode saveTi(String actor, JsonNode input) {
        return tx.execute(status -> {
            lock();
            long expected = revision(input);
            var current = setting("ti");
            if (current.path("revision").asLong() != expected) throw conflict();
            String baseUrl = optionalText(input, "baseUrl", 2048);
            if (!baseUrl.isEmpty()) baseUrl = normalizeTiEndpoint(baseUrl);
            boolean insecure = booleanValue(input, "insecure", false);
            boolean clearKey = booleanValue(input, "clearKey", false);
            String apiKey = optionalText(input, "apiKey", 256);
            if (!apiKey.matches("[!-~]{0,256}")) throw badRequest("Invalid API key");
            String previous = current.path("value").path("secretCiphertext").asText("");
            String ciphertext = clearKey ? "" : !apiKey.isEmpty() ? secrets.seal(apiKey) : previous;
            var value = json.createObjectNode().put("baseUrl", baseUrl).put("insecure", insecure)
                    .put("secretCiphertext", ciphertext);
            upsertSetting("ti", value, expected + 1);
            audit(actor, "settings_ti_save", "ti", json.createObjectNode().put("revision", expected + 1));
            return tiView();
        });
    }

    private ObjectNode riskView() {
        var setting = setting("auto_risk");
        return json.createObjectNode().put("enabled", setting.path("value").path("enabled").asBoolean(true))
                .put("revision", setting.path("revision").asLong());
    }

    boolean riskEnabled() {
        return setting("auto_risk").path("value").path("enabled").asBoolean(true);
    }

    private ObjectNode saveRisk(String actor, JsonNode input) {
        return tx.execute(status -> {
            lock();
            long expected = revision(input);
            var current = setting("auto_risk");
            if (current.path("revision").asLong() != expected) throw conflict();
            if (!input.path("enabled").isBoolean()) throw badRequest("Invalid risk setting");
            var value = json.createObjectNode().put("enabled", input.path("enabled").asBoolean());
            upsertSetting("auto_risk", value, expected + 1);
            audit(actor, "settings_risk_save", "auto_risk", json.createObjectNode().put("revision", expected + 1));
            return riskView();
        });
    }

    private JsonNode setting(String key) {
        var rows = pg.queryForList("SELECT value::text AS value,revision FROM app_setting WHERE key=?", key);
        if (rows.isEmpty()) {
            var missing = json.createObjectNode();
            missing.set("value", json.createObjectNode());
            missing.put("revision", 0);
            return missing;
        }
        try {
            var result = json.createObjectNode();
            result.set("value", json.readTree((String) rows.get(0).get("value")));
            result.put("revision", ((Number) rows.get(0).get("revision")).longValue());
            return result;
        } catch (java.io.IOException error) {
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "Invalid settings JSON", error);
        }
    }

    private void upsertSetting(String key, JsonNode value, long revision) {
        pg.update("""
                INSERT INTO app_setting(key,value,revision) VALUES (?,?::jsonb,?)
                ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value,revision=EXCLUDED.revision
                """, key, value.toString(), revision);
    }

    private long requiredRevision(String id) {
        Long value = pg.queryForObject("SELECT revision FROM analysis_models WHERE platform_id=?", Long.class, id);
        if (value == null) throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        return value;
    }

    private static long revision(JsonNode input) {
        var value = input.path("expectedRevision");
        if (!value.isIntegralNumber() || !value.canConvertToLong() || value.longValue() < 0) {
            throw badRequest("Invalid expected revision");
        }
        return value.longValue();
    }

    private static boolean booleanValue(JsonNode input, String key, boolean fallback) {
        return input.has(key) && !input.path(key).isNull() ? input.path(key).asBoolean() : fallback;
    }

    private static String optionalText(JsonNode input, String key, int maximum) {
        var value = input.path(key);
        if (value.isMissingNode() || value.isNull()) return "";
        if (!value.isTextual() || value.asText().length() > maximum || value.asText().indexOf(0) >= 0) {
            throw badRequest("Invalid " + key);
        }
        return value.asText().strip();
    }

    static String normalizeModelEndpoint(String value) {
        URI uri = endpoint(value);
        String path = uri.getPath() == null ? "" : uri.getPath().replaceAll("/+$", "");
        if (path.isEmpty()) path = "/v1";
        if (path.endsWith("/v1")) path += "/chat/completions";
        if (!"/v1/chat/completions".equals(path)) throw badRequest("Model URL must end with /v1/chat/completions");
        return rebuild(uri, path);
    }

    private static String normalizeTiEndpoint(String value) {
        URI uri = endpoint(value);
        String path = uri.getPath() == null ? "" : uri.getPath().replaceAll("/+$", "");
        return rebuild(uri, path);
    }

    private static URI endpoint(String value) {
        try {
            URI uri = URI.create(value.strip());
            if (!(("http".equals(uri.getScheme()) || "https".equals(uri.getScheme()))
                    && uri.getHost() != null && !uri.getHost().isBlank() && uri.getUserInfo() == null
                    && uri.getQuery() == null && uri.getFragment() == null)) {
                throw badRequest("Invalid HTTP endpoint");
            }
            return uri;
        } catch (IllegalArgumentException error) {
            throw badRequest("Invalid HTTP endpoint");
        }
    }

    private static String rebuild(URI uri, String path) {
        try {
            return new URI(uri.getScheme(), null, uri.getHost(), uri.getPort(), path, null, null).toASCIIString();
        } catch (java.net.URISyntaxException error) {
            throw badRequest("Invalid HTTP endpoint");
        }
    }

    private void lock() {
        pg.query("SELECT pg_advisory_xact_lock(73291060)", rs -> {});
    }

    private void audit(String actor, String action, String target, JsonNode detail) {
        pg.update("INSERT INTO audit_log(username,action,target,detail) VALUES (?,?,?,?::jsonb)",
                actor, action, target, detail.toString());
    }

    private static String string(Object value) {
        return value == null ? "" : value.toString();
    }

    private static ResponseStatusException badRequest(String message) {
        return new ResponseStatusException(HttpStatus.BAD_REQUEST, message);
    }

    private static ResponseStatusException conflict() {
        return new ResponseStatusException(HttpStatus.CONFLICT, "Settings changed; refresh and retry");
    }
}
