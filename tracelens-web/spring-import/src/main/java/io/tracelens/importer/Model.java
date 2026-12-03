package io.tracelens.importer;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import jakarta.annotation.PreDestroy;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.List;
import java.util.function.Consumer;
import java.util.function.Supplier;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;

/**
 * Factory-created per module by {@link Stacks}; no longer a container bean so each served
 * module keeps its own tables, evidence set and analysis mode set.
 */
class Model {
    private static final String FIELDS = "platform_id,name,model,enabled,revision";
    private static final List<String> MODELS = List.of("fast", "hold", "fail-before", "fail-after", "empty", "double-fail", "lost");
    private final PilotIdentity identity;
    private final Governance governance;
    private final GovernanceCustody custody;
    private final Evidence evidence;
    private final EdrEvidence edrEvidence;
    private final MiddlewareEvidence middlewareEvidence;
    private final DatabaseEvidence databaseEvidence;
    private final FusionEvidence fusionEvidence;
    private final Tiered tiered;
    private final Mode mode;
    private final JdbcTemplate pg;
    private final TransactionTemplate tx;
    private final ObjectMapper json;
    private final Settings settings;
    private final Path note;
    private final Transport transport;
    private final boolean hasKey;

    Model(PilotIdentity identity, Governance governance, GovernanceCustody custody,
                Evidence evidence, ObjectProvider<EdrEvidence> edrEvidence,
                ObjectProvider<MiddlewareEvidence> middlewareEvidence,
                ObjectProvider<DatabaseEvidence> databaseEvidence,
                ObjectProvider<FusionEvidence> fusionEvidence, ObjectProvider<Tiered> tiered, Mode mode,
                JdbcTemplate pg, TransactionTemplate tx,
                ObjectMapper json, Settings settings, @Value("${TL_PILOT_DATA}") Path root,
                @Value("${TL_ANALYSIS_MODEL_URL:}") String endpoint,
                @Value("${TL_ANALYSIS_MODEL_SECRET:}") String secret) {
        this.identity = identity;
        this.governance = governance;
        this.custody = custody;
        this.evidence = evidence;
        this.edrEvidence = mode.edr() ? edrEvidence.getObject() : null;
        this.middlewareEvidence = mode.middleware() ? middlewareEvidence.getObject() : null;
        this.databaseEvidence = mode.database() ? databaseEvidence.getObject() : null;
        this.fusionEvidence = mode.fusion() ? fusionEvidence.getObject() : null;
        this.tiered = mode.tiered() ? tiered.getObject() : null;
        this.mode = mode;
        this.pg = pg;
        this.tx = tx;
        this.json = json;
        this.settings = settings;
        this.note = root.toAbsolutePath().normalize().resolve("db/note.db");
        String modelEndpoint = endpoint.isBlank() && "windows".equals(mode.module()) && !mode.fusion()
                ? "http://127.0.0.1:26785/v1/chat/completions" : endpoint;
        this.transport = mode.writable() ? new Transport(json, modelEndpoint, secret, mode) : null;
        this.hasKey = !secret.isEmpty();
    }

    record Platform(String id, String name, String model, boolean enabled, long revision) {}
    sealed interface Outcome permits Result, LocalFallback {}
    record Result(String markdown, String platformName, String model, long modelRevision,
                  String inputSha256, long eventCount, String storage, JsonNode coverage, JsonNode turns) implements Outcome {
        Result(String markdown, String platformName, String model, long modelRevision,
               String inputSha256, long eventCount, String storage, JsonNode coverage) {
            this(markdown, platformName, model, modelRevision, inputSha256, eventCount, storage, coverage, null);
        }
    }
    record LocalFallback(String markdown) implements Outcome {}
    static final class EvidenceUnavailable extends IOException {
        EvidenceUnavailable(IOException cause) { super(cause); }
    }

    ObjectNode list(String actor, boolean admin) {
        var user = identity.active(actor, false);
        if (admin && !user.isAdmin()) throw new ResponseStatusException(HttpStatus.FORBIDDEN);
        var response = json.createObjectNode();
        var items = response.putArray("platforms");
        String defaultId = null;
        for (Platform platform : pg.query("SELECT " + FIELDS + " FROM analysis_models "
                + (admin ? "" : "WHERE enabled ") + "ORDER BY is_default DESC,(platform_id='fast') DESC,platform_id",
                (row, index) -> new Platform(row.getString(1), row.getString(2),
                        row.getString(3), row.getBoolean(4), row.getLong(5)))) {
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
                    """, actor, mode.module() + "_analysis_model_update", id, platform.revision());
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
        var results = pg.query("SELECT " + FIELDS + " FROM analysis_models WHERE platform_id=?"
                + (enabledOnly ? " AND enabled" : ""),
                (row, index) -> new Platform(row.getString(1), row.getString(2),
                        row.getString(3), row.getBoolean(4), row.getLong(5)), id);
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

    void authorize(String actor, String normalizedBatchId, boolean write, boolean lock) {
        var user = identity.active(actor, lock);
        if (write && !"admin".equals(user.role()) && !"responder".equals(user.role())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN);
        }
        if (!identity.scope(user, mode.module()).allows(normalizedBatchId)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN);
        }
        governance.requireVisible(mode.module(), normalizedBatchId);
        custody.target(mode.module(), normalizedBatchId);
    }

    void authorizeSources(String actor, String batch, List<FusionEvidence.Source> sources, boolean write,
                          String analysisMode) {
        mode.requireAnalysisMode(analysisMode);
        if (Mode.isTiered(analysisMode)) tiered.authorize(actor, batch, sources, write);
        else fusionEvidence.authorize(actor, batch, sources, write);
    }

    JsonNode coverage(String actor, String batch, String analysisMode) {
        if ("single".equals(analysisMode)) throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        authorize(actor, batch, false, false);
        try {
            var snapshot = Mode.isTiered(analysisMode) ? tiered.preview(actor, batch) : fusionEvidence.read(actor, batch, false);
            authorize(actor, batch, false, false);
            authorizeSources(actor, batch, snapshot.sources(), false, analysisMode);
            return snapshot.coverage();
        } catch (IOException unavailable) {
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Fusion evidence unavailable");
        }
    }

    ObjectNode legacyArchive(String actor, long id) {
        if (!identity.active(actor, false).isAdmin()) throw new ResponseStatusException(HttpStatus.FORBIDDEN);
        requireNote();
        try (var connection = DriverManager.getConnection("jdbc:sqlite:" + note.toUri().toASCIIString() + "?mode=ro");
             var query = connection.prepareStatement("""
                    SELECT id,batch_id,batch_name,model_type,created_at,substr(conclusion,1,800000)
                    FROM analysis_history WHERE module=? AND id=?
                    """)) {
            query.setString(1, mode.module());
            query.setLong(2, id);
            try (var row = query.executeQuery()) {
                if (!row.next()) throw new ResponseStatusException(HttpStatus.NOT_FOUND);
                var result = json.createObjectNode().put("id", row.getLong(1)).put("batchId", row.getString(2))
                        .put("batchName", row.getString(3)).put("model", row.getString(4))
                        .put("createdAt", row.getString(5)).put("markdown", row.getString(6))
                        .put("access", "admin-only legacy archive");
                if (!identity.active(actor, false).isAdmin()) throw new ResponseStatusException(HttpStatus.FORBIDDEN);
                return result;
            }
        } catch (SQLException error) {
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Legacy analysis archive unavailable");
        }
    }

    ObjectNode legacyDeepArchive(String actor, long id) {
        var account = identity.active(actor, false);
        requireNote();
        try (var connection = DriverManager.getConnection("jdbc:sqlite:" + note.toUri().toASCIIString() + "?mode=ro");
             var query = connection.prepareStatement("""
                    SELECT batch_id,batch_name,model_type,created_at,conclusion,customer_id,source_batches
                    FROM analysis_history WHERE module='deep' AND id=?
                    """)) {
            query.setLong(1, id);
            try (var row = query.executeQuery()) {
                if (!row.next()) throw new ResponseStatusException(HttpStatus.NOT_FOUND);
                long customer = row.getLong(6);
                String scope = row.getString(7);
                String batch = row.getString(1);
                boolean scoped = customer > 0 && scope != null;
                if (scoped) {
                    boolean granted = account.isAdmin() || Boolean.TRUE.equals(pg.queryForObject("""
                            SELECT EXISTS (SELECT 1 FROM user_customers WHERE username=? AND customer_id=?)
                            """, Boolean.class, actor, customer));
                    if (!granted || !Catalog.validId(batch)) throw legacyDenied();
                    var saved = json.readTree(scope);
                    if (saved == null || !saved.isArray() || saved.isEmpty() || saved.size() > 2) throw legacyDenied();
                    try (var ownership = connection.prepareStatement(
                            "SELECT batch_id FROM batch_ref WHERE module=? AND customer_id=?")) {
                        var sources = new java.util.ArrayList<FusionEvidence.Source>();
                        boolean sawAnchor = false;
                        for (var pair : saved) {
                            if (!pair.isArray() || pair.size() != 2 || !pair.path(0).isTextual() || !pair.path(1).isTextual()) {
                                throw legacyDenied();
                            }
                            String module = pair.path(0).asText(), key = pair.path(1).asText();
                            if (!("windows".equals(module) || "edr".equals(module)) || !Catalog.validId(key)) {
                                throw legacyDenied();
                            }
                            String canonical = Workbench.identity(key);
                            if ("windows".equals(module)) {
                                if (sawAnchor || !canonical.equals(Workbench.identity(batch))) throw legacyDenied();
                                sawAnchor = true;
                            } else {
                                if (!sources.isEmpty()) throw legacyDenied();
                                sources.add(new FusionEvidence.Source(module, canonical));
                            }
                            ownership.setString(1, module);
                            ownership.setLong(2, customer);
                            boolean matched = false;
                            try (var refs = ownership.executeQuery()) {
                                while (refs.next()) if (canonical.equals(Workbench.identity(refs.getString(1)))) matched = true;
                            }
                            if (!matched) throw legacyDenied();
                        }
                        if (!sawAnchor) throw legacyDenied();
                        authorizeSources(actor, batch, sources, false, "tier1");
                    }
                } else if (!identity.active(actor, false).isAdmin()) throw legacyDenied();
                String markdown = row.getString(5);
                if (markdown == null || markdown.getBytes(java.nio.charset.StandardCharsets.UTF_8).length > 1024 * 1024) {
                    throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Legacy deep report unavailable");
                }
                return json.createObjectNode().put("id", row.getLong(1)).put("batchId", batch)
                        .put("batchName", row.getString(2)).put("model", row.getString(3)).put("createdAt", row.getString(4))
                        .put("markdown", markdown).put("mode", "legacy-deep")
                        .put("access", scoped ? "customer-scoped legacy archive" : "admin-only legacy archive");
            }
        } catch (SQLException | IOException error) {
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Legacy deep archive unavailable");
        }
    }

    private static ResponseStatusException legacyDenied() {
        return new ResponseStatusException(HttpStatus.FORBIDDEN);
    }

    <T> T withBatchWriteReservation(Supplier<T> operation) {
        requireNote();
        try (var connection = DriverManager.getConnection("jdbc:sqlite:" + note.toUri().toASCIIString() + "?mode=rw");
             var command = connection.createStatement()) {
            command.execute("PRAGMA busy_timeout=3000");
            command.execute("BEGIN IMMEDIATE");
            try {
                return operation.get();
            } finally {
                command.execute("ROLLBACK");
            }
        } catch (SQLException error) {
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Customer access unavailable");
        }
    }

    private void requireNote() {
        if (!Files.isRegularFile(note, LinkOption.NOFOLLOW_LINKS) || Files.isSymbolicLink(note.getParent())
                || Files.isSymbolicLink(note.resolveSibling("note.db-wal"))
                || Files.isSymbolicLink(note.resolveSibling("note.db-shm"))
                || Files.isSymbolicLink(note.resolveSibling("note.db-journal"))) {
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Customer access unavailable");
        }
    }

    Outcome analyze(String actor, String batch, Platform platform, String runId, String analysisMode, String leads,
                    Consumer<String> delta, Consumer<JsonNode> turn, Runnable guard, Consumer<List<FusionEvidence.Source>> pin)
            throws IOException, InterruptedException {
        mode.requireWritable();
        guard.run();
        authorize(actor, batch, true, false);
        if (Mode.isTiered(analysisMode)) {
            return tiered.analyze(actor, batch, platform, runId, analysisMode, leads, transport, connection(platform),
                    delta, turn, guard, pin);
        }
        if ("fusion".equals(analysisMode)) return analyzeFusion(actor, batch, platform, runId, delta, guard, pin);
        var target = custody.target(mode.module(), batch);
        Evidence.Snapshot snapshot;
        try {
            snapshot = switch (mode.module()) {
                case "edr" -> edrEvidence.read(target);
                case "linux" -> evidence.readLinux(target);
                case "middleware" -> middlewareEvidence.read(target);
                case "database" -> databaseEvidence.read(target);
                default -> evidence.read(target);
            };
        } catch (IOException failure) {
            if (!mode.edr() && !mode.middleware() && !mode.database()) throw failure;
            throw new EvidenceUnavailable(failure);
        }
        guard.run();
        String markdown;
        try {
            markdown = transport.run(platform.model(), runId, snapshot.prompt(), delta, guard, connection(platform));
        } catch (IOException modelFailure) {
            if (!mode.edr()) throw modelFailure;
            guard.run();
            return new LocalFallback(snapshot.prompt());
        }
        return new Result(markdown, platform.name(), platform.model(), platform.revision(), snapshot.sha256(),
                snapshot.eventCount(), snapshot.storage(), null);
    }

    private Result analyzeFusion(String actor, String batch, Platform platform, String runId,
                                 Consumer<String> delta, Runnable guard, Consumer<List<FusionEvidence.Source>> pin)
            throws IOException, InterruptedException {
        mode.requireAnalysisMode("fusion");
        FusionEvidence.Snapshot snapshot;
        try {
            snapshot = fusionEvidence.read(actor, batch, true);
        } catch (IOException failure) {
            throw new EvidenceUnavailable(failure);
        }
        pin.accept(List.copyOf(snapshot.sources()));
        guard.run();
        String markdown = transport.runFusion(platform.model(), runId, snapshot.prompt(), delta, guard, connection(platform));
        return new Result(coverageMarkdown(snapshot.coverage()) + markdown, platform.name(), platform.model(),
                platform.revision(), snapshot.sha256(), snapshot.eventCount(), snapshot.storage(), snapshot.coverage());
    }

    private static String coverageMarkdown(JsonNode coverage) {
        var text = new StringBuilder("## 本次研判的取证覆盖\n\n");
        for (JsonNode source : coverage.path("sources")) {
            appendCoverage(text, source, "- ");
            for (JsonNode part : source.path("parts")) appendCoverage(text, part, "  - ");
        }
        return text.append('\n').toString();
    }

    private static void appendCoverage(StringBuilder text, JsonNode source, String prefix) {
        String status = switch (source.path("status").asText()) {
            case "available" -> "有样本";
            case "empty" -> "零条";
            case "not_linked" -> "未关联";
            default -> "不可用";
        };
        text.append(prefix).append(source.path("module").asText()).append(" · ").append(status)
                .append(" · 样本 ").append(source.path("sampledRows").asInt())
                .append('/').append(source.path("maxRows").asInt())
                .append(" · 证据总量 ").append(source.path("totalRows").asText("未知")).append('\n');
    }

    @PreDestroy
    void close() {
        if (transport != null) transport.close();
    }
}
