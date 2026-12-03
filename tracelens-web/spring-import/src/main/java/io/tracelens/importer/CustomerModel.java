package io.tracelens.importer;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import jakarta.annotation.PreDestroy;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.function.Consumer;
import java.util.regex.Pattern;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;

/**
 * Customer-scoped multi-host analysis model. Mirrors the Analysis platform configuration and
 * the tiered agent investigation loop, but confines every read to the customer's explicit
 * member batches and persists continuity through {@link CustomerSession}. Fusion failures
 * degrade to a local evidence summary (llmError) without writing history; the agent loop uses
 * native tool_calls with a text-protocol fallback and a single citation/indicator re-ask.
 */
@Component
@ConditionalOnProperty(name = "TL_CUSTOMER_ANALYSIS_ENABLED", havingValue = "true")
class CustomerModel {
    private static final List<String> MODELS = List.of("fast", "hold", "fail-before", "fail-after", "empty", "double-fail", "lost");
    private static final int MAX_ROUNDS = 24;
    private static final int TOOL_BYTES = 64 * 1024;
    private static final Pattern CITATION = Pattern.compile("\\bE[0-9]{3,5}\\b");
    private static final Pattern INDICATOR = Pattern.compile(
            "(?i)\\b(?:[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32}|(?:[0-9]{1,3}\\.){3}[0-9]{1,3})\\b");
    private static final Pattern TEXT_CALL = Pattern.compile("\\A\\s*(?:```json\\s*)?(\\{[\\s\\S]*})(?:\\s*```)?\\s*\\z");
    private static final String TEXT_PROTOCOL = """
            需要工具时整条回复仅给一个 JSON 对象，形如 {"tool":"windows_events","args":{"limit":5}}。
            工具仅在当前客户会话成员批次范围内读取。无需工具时直接给出 Markdown 报告。
            """;
    private static final String CORRECTION = "请修正以下证据引用或无依据指标。仅输出最终报告，禁止使用工具。\n";

    private final PilotIdentity identity;
    private final CustomerScope scope;
    private final CustomerEvidence evidence;
    private final CustomerTools tools;
    private final CustomerMode mode;
    private final JdbcTemplate pg;
    private final TransactionTemplate tx;
    private final ObjectMapper json;
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private Settings settings;
    private final CustomerTransport transport;
    private final boolean hasKey;

    CustomerModel(PilotIdentity identity, CustomerScope scope, CustomerEvidence evidence,
                        CustomerTools tools, CustomerMode mode, JdbcTemplate pg, TransactionTemplate tx,
                        ObjectMapper json,
                        @Value("${TL_CUSTOMER_ANALYSIS_MODEL_URL:http://127.0.0.1:26785/v1/chat/completions}") String endpoint,
                        @Value("${TL_CUSTOMER_ANALYSIS_MODEL_SECRET:}") String secret) {
        this.identity = identity;
        this.scope = scope;
        this.evidence = evidence;
        this.tools = tools;
        this.mode = mode;
        this.pg = pg;
        this.tx = tx;
        this.json = json;
        this.transport = mode.writable() ? new CustomerTransport(json, endpoint, secret, mode.replica(), mode.unified()) : null;
        this.hasKey = !secret.isEmpty();
    }

    record Platform(String id, String name, String model, boolean enabled, long revision) {}
    sealed interface Outcome permits Result, LocalFallback {}
    record Result(String markdown, String platformName, String model, long modelRevision, String inputSha256,
                  long eventCount, String storage, JsonNode coverage, JsonNode turns, boolean llmError) implements Outcome {}
    record LocalFallback(String markdown) implements Outcome {}

    ObjectNode list(String actor, boolean admin) {
        var user = identity.active(actor, false);
        if (admin && !user.isAdmin()) throw new ResponseStatusException(HttpStatus.FORBIDDEN);
        var response = json.createObjectNode();
        var items = response.putArray("platforms");
        String defaultId = null;
        List<Platform> platforms;
        if (admin) {
            platforms = pg.query("SELECT platform_id,name,model,enabled,revision FROM analysis_models ORDER BY is_default DESC,(platform_id='fast') DESC,platform_id",
                    (row, index) -> new Platform(row.getString(1), row.getString(2), row.getString(3), row.getBoolean(4), row.getLong(5)));
        } else {
            platforms = pg.query("SELECT platform_id,name,model,enabled,revision FROM analysis_models WHERE enabled ORDER BY is_default DESC,(platform_id='fast') DESC,platform_id",
                    (row, index) -> new Platform(row.getString(1), row.getString(2), row.getString(3), row.getBoolean(4), row.getLong(5)));
        }
        for (Platform platform : platforms) {
            if (defaultId == null && platform.enabled()) defaultId = platform.id();
            items.add(view(platform));
        }
        response.put("defaultPlatformId", defaultId);
        return response;
    }

    ObjectNode update(String actor, JsonNode input) {
        mode.requireWritable();
        return tx.execute(status -> {
            if (!identity.active(actor, true).isAdmin()) throw new ResponseStatusException(HttpStatus.FORBIDDEN);
            String id = PilotIdentity.requiredText(input, "id", 48);
            String name = PilotIdentity.requiredText(input, "name", 80);
            String model = PilotIdentity.requiredText(input, "model", 48);
            var expected = input.path("expectedRevision");
            var enabled = input.path("enabled");
            if (!MODELS.contains(id) || !MODELS.contains(model) || !expected.isIntegralNumber()
                    || !expected.canConvertToLong() || expected.longValue() < 1 || !enabled.isBoolean()
                    || name.codePoints().anyMatch(Character::isISOControl)) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid platform configuration");
            }
            int changed = pg.update("""
                    UPDATE analysis_models SET name=?, model=?, enabled=?, revision=revision+1
                    WHERE platform_id=? AND revision=?
                    """, name, model, enabled.booleanValue(), id, expected.longValue());
            if (changed != 1) throw new ResponseStatusException(HttpStatus.CONFLICT, "Platform configuration changed");
            var platform = platform(id, false);
            pg.update("""
                    INSERT INTO audit_log(username,action,target,detail) VALUES (?,?,?,jsonb_build_object('revision',?::bigint))
                    """, actor, "customer_analysis_model_update", id, platform.revision());
            return view(platform);
        });
    }

    private ObjectNode view(Platform platform) {
        return json.createObjectNode().put("id", platform.id()).put("name", platform.name())
                .put("model", platform.model()).put("enabled", platform.enabled())
                .put("revision", platform.revision()).put("hasKey", hasKey);
    }

    private Platform platform(String id, boolean enabledOnly) {
        if (id == null || !mode.unified() && !MODELS.contains(id)
                || mode.unified() && !id.matches("[A-Za-z0-9][A-Za-z0-9._-]{0,47}")) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Unknown analysis platform");
        }
        List<Platform> results;
        if (enabledOnly) {
            results = pg.query("SELECT platform_id,name,model,enabled,revision FROM analysis_models WHERE platform_id=? AND enabled",
                    (row, index) -> new Platform(row.getString(1), row.getString(2), row.getString(3), row.getBoolean(4), row.getLong(5)), id);
        } else {
            results = pg.query("SELECT platform_id,name,model,enabled,revision FROM analysis_models WHERE platform_id=?",
                    (row, index) -> new Platform(row.getString(1), row.getString(2), row.getString(3), row.getBoolean(4), row.getLong(5)), id);
        }
        if (results.isEmpty()) throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Analysis platform unavailable");
        return results.get(0);
    }

    Platform checkPlatform(String actor, String id) {
        identity.active(actor, false);
        return platform(id, true);
    }

    private ModelConnection connection(Platform platform) {
        if (!mode.unified()) return null;
        if (settings == null) throw new IllegalStateException("Unified model settings unavailable");
        return settings.modelConnection(platform.id(), platform.revision());
    }

    void authorize(String actor, long customerId, boolean write, boolean lock) {
        var user = identity.active(actor, lock);
        if (write && !CustomerScope.writeRole(user)) throw CustomerScope.forbidden();
        scope.authorize(user, customerId);
    }

    Outcome analyze(String actor, CustomerScope.Customer customer, Platform platform, String runId,
                    String analysisMode, String leads, String sessionContext, Consumer<String> delta,
                    Consumer<JsonNode> turn, Runnable guard, Consumer<List<String[]>> pin)
            throws IOException, InterruptedException {
        mode.requireWritable();
        guard.run();
        authorize(actor, customer.id(), true, false);
        var snapshot = evidence.read(customer, leads, sessionContext);
        guard.run();
        pin.accept(snapshot.sources());
        if (CustomerMode.isAgent(analysisMode)) {
            var messages = json.createArrayNode();
            message(messages, "system", CustomerTransport.agentInstructions());
            message(messages, "user", snapshot.prompt());
            var turns = json.createArrayNode();
            String answer = investigate(platform, runId, customer.members(), messages, turns, turn, guard, connection(platform));
            if (answer == null || answer.isBlank()) throw new IOException("Model did not supply a final report");
            answer = correct(answer, snapshot.prompt() + turns.toString(), platform.model(), runId, messages, guard,
                    connection(platform));
            guard.run();
            delta.accept(answer);
            return new Result(answer, platform.name(), platform.model(), platform.revision(), snapshot.sha256(),
                    snapshot.eventCount(), snapshot.storage(), snapshot.coverage(), turns, false);
        }
        String markdown;
        try {
            markdown = transport.runFusion(platform.model(), runId, snapshot.prompt(), delta, guard, connection(platform));
        } catch (IOException modelFailure) {
            guard.run();
            String fallback = "（LLM 研判失败：" + modelFailure.getMessage() + "——以下为本地融合证据摘要）\n\n" + snapshot.prompt();
            return new Result(fallback, platform.name(), platform.model(), platform.revision(), snapshot.sha256(),
                    snapshot.eventCount(), snapshot.storage(), snapshot.coverage(), json.createArrayNode(), true);
        }
        var messages = json.createArrayNode();
        message(messages, "user", snapshot.prompt());
        markdown = correct(markdown, snapshot.prompt(), platform.model(), runId, messages, guard, connection(platform));
        return new Result(markdown, platform.name(), platform.model(), platform.revision(), snapshot.sha256(),
                snapshot.eventCount(), snapshot.storage(), snapshot.coverage(), json.createArrayNode(), false);
    }

    private String investigate(Platform platform, String runId, Set<CustomerScope.Key> members,
                               ArrayNode messages, ArrayNode turns, Consumer<JsonNode> emit, Runnable guard,
                               ModelConnection connection)
            throws IOException, InterruptedException {
        boolean textProtocol = false;
        JsonNode specs = tools.specs();
        for (int round = 1; round <= MAX_ROUNDS + 1; round++) {
            boolean finalOnly = round > MAX_ROUNDS;
            if (finalOnly) message(messages, "user", "调查预算已用尽。直接输出最终报告，禁止再调用工具。");
            if (bytes(messages.toString()) > 800 * 1024) throw new IOException("Customer session context exceeds budget");
            guard.run();
            JsonNode reply;
            try {
                reply = transport.chat(platform.model(), runId, messages, textProtocol || finalOnly ? null : specs, guard, connection);
            } catch (CustomerTransport.ToolProtocolRejected unsupported) {
                if (textProtocol || finalOnly) throw unsupported;
                guard.run();
                textProtocol = true;
                message(messages, "user", TEXT_PROTOCOL);
                reply = transport.chat(platform.model(), runId, messages, null, guard, connection);
            }
            String answer = text(reply);
            JsonNode calls = reply.path("tool_calls");
            JsonNode parsed = textCall(answer);
            if (calls.isEmpty() && parsed == null) return answer;
            if (finalOnly || !calls.isEmpty() && (textProtocol || !calls.isArray() || calls.size() > 4)) {
                throw new IOException("Invalid customer session tool reply");
            }
            if (!calls.isEmpty()) {
                messages.addObject().put("role", "assistant").put("content", answer).set("tool_calls", calls);
                var ids = new java.util.HashSet<String>();
                for (JsonNode call : calls) {
                    String id = call.path("id").asText("");
                    if (!id.matches("[A-Za-z0-9_-]{1,100}") || !ids.add(id)
                            || !"function".equals(call.path("type").asText())) throw new IOException("Invalid tool call identifier");
                    JsonNode function = call.path("function");
                    String body = function.path("arguments").asText("");
                    JsonNode arguments = bytes(body) <= 4096 ? parse(body) : null;
                    String output = execute(function.path("name").asText(""), arguments, members, round, "native", id, turns, emit, guard);
                    messages.addObject().put("role", "tool").put("tool_call_id", id).put("content", output);
                }
            } else {
                if (!textProtocol) throw new IOException("Unexpected text tool protocol");
                message(messages, "assistant", answer);
                String output = execute(parsed.path("tool").asText(""), parsed.path("args"), members, round, "text", null, turns, emit, guard);
                message(messages, "user", "工具结果：\n" + output);
            }
        }
        throw new IOException("Customer session investigation did not finish");
    }

    private String execute(String name, JsonNode args, Set<CustomerScope.Key> members, int round, String protocol,
                           String id, ArrayNode turns, Consumer<JsonNode> emit, Runnable guard) throws IOException {
        guard.run();
        JsonNode data = tools.execute(name, args, members, guard);
        guard.run();
        String output = json.writeValueAsString(data);
        if (bytes(output) > TOOL_BYTES) {
            output = json.writeValueAsString(json.createObjectNode().put("truncated", true)
                    .put("preview", clip(output, TOOL_BYTES / 6)));
        }
        var event = json.createObjectNode().put("round", round).put("tool", name.matches("[a-z_]{1,64}") ? name : "rejected")
                .put("protocol", protocol).put("resultHead", clip(output, 400)).put("resultBytes", bytes(output));
        if (id != null) event.put("callId", id);
        var safe = event.putObject("args");
        if (args != null && args.isObject()) {
            args.properties().forEach(field -> {
                if (field.getKey().matches("[a-z_]{1,30}") && field.getValue().isIntegralNumber()) safe.set(field.getKey(), field.getValue());
                else if (field.getKey().matches("[a-z_]{1,30}") && field.getValue().isTextual()) safe.put(field.getKey(), "[已省略文本值]");
            });
        }
        guard.run();
        turns.add(event);
        emit.accept(event);
        return output;
    }

    private String correct(String answer, String corpus, String model, String runId, ArrayNode messages, Runnable guard,
                           ModelConnection connection)
            throws IOException, InterruptedException {
        var corrections = violations(answer, corpus);
        if (corrections.isEmpty()) return answer;
        message(messages, "assistant", answer);
        message(messages, "user", CORRECTION + String.join("\n", corrections));
        try {
            var corrected = transport.chat(model, runId, messages, null, guard, connection);
            var revised = text(corrected);
            if (!revised.isBlank() && corrected.path("tool_calls").isEmpty() && textCall(revised) == null) answer = revised;
        } catch (IOException failedCorrection) {
            guard.run();
        }
        corrections = violations(answer, corpus);
        if (!corrections.isEmpty()) answer += "\n\n## 待核查的证据引用\n" + String.join("\n", corrections);
        return answer;
    }

    private static List<String> violations(String answer, String corpus) {
        var result = new ArrayList<String>();
        CITATION.matcher(answer).results().map(match -> match.group()).distinct().limit(20)
                .filter(id -> !corpus.contains("[" + id + "]")).forEach(id -> result.add("- 未知证据编号 " + id));
        INDICATOR.matcher(answer).results().map(match -> match.group()).distinct().limit(20)
                .filter(id -> !corpus.toLowerCase(Locale.ROOT).contains(id.toLowerCase(Locale.ROOT)))
                .forEach(id -> result.add("- 缺少支持的指标 " + id));
        return result;
    }

    private JsonNode textCall(String body) {
        if (bytes(body) > 4096) return null;
        var match = TEXT_CALL.matcher(body);
        if (!match.matches()) return null;
        var parsed = parse(match.group(1));
        return parsed != null && parsed.isObject() && parsed.path("tool").isTextual() ? parsed : null;
    }

    private JsonNode parse(String body) {
        try { return json.readTree(body); } catch (IOException invalid) { return null; }
    }

    private static String text(JsonNode message) {
        return message.path("content").asText("");
    }

    private static int bytes(String value) {
        return value.getBytes(StandardCharsets.UTF_8).length;
    }

    private static String clip(String input, int cap) {
        if (input.codePointCount(0, input.length()) <= cap) return input;
        return input.substring(0, input.offsetByCodePoints(0, cap));
    }

    private static void message(ArrayNode messages, String role, String content) {
        messages.addObject().put("role", role).put("content", content);
    }

    @PreDestroy
    void close() {
        if (transport != null) transport.close();
    }
}