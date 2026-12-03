package io.tracelens.importer;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;

@Service
@ConditionalOnExpression("'${TL_GOVERNANCE:off}' != 'off'")
class Governance {
    private static final String REMARK = "batch_set_remark";
    private static final String RISK = "risk_rescan";
    private static final String RESTORE = "batch_governance_restore";
    private static final String HEALTH = "batch_health";
    private static final LinkOption NO_LINKS = LinkOption.NOFOLLOW_LINKS;
    private final JdbcTemplate pg;
    private final TransactionTemplate tx;
    private final ObjectMapper json;
    private final PilotIdentity identity;
    private final Workbench workbench;
    private final GovernanceCustody custody;
    private final Path config;
    private final boolean writable;
    private final boolean deletion;

    Governance(JdbcTemplate pg, TransactionTemplate tx, ObjectMapper json, PilotIdentity identity,
                     Workbench workbench, GovernanceCustody custody,
                     @Value("${TL_PILOT_DATA}") Path location,
                     @Value("${TL_GOVERNANCE:off}") String mode,
                     @Value("${TL_GOVERNANCE_DELETE_ENABLED:false}") boolean deletion) {
        if (!List.of("write", "read-only").contains(mode)) throw new IllegalArgumentException("Invalid governance mode");
        this.pg = pg;
        this.tx = tx;
        this.json = json;
        this.identity = identity;
        this.workbench = workbench;
        this.custody = custody;
        this.config = location.toAbsolutePath().normalize().resolve("db/config.db");
        this.writable = "write".equals(mode);
        this.deletion = writable && deletion;
    }

    private record State(long revision, String state, ObjectNode patch, JsonNode custody, boolean running) {
        boolean active() { return "active".equals(state); }
    }
    private record Request(String module, String key, String username, String action, UUID id, String fingerprint) {}
    private record Rules(Long revision, List<String> adopted) {}
    private record RiskRun(long revision, Rules rules, ObjectNode args, JsonNode replay, UUID fence) {}

    Map<String, Object> health() {
        return Map.of("status", "ok", "governance", writable ? "write" : "read-only", "deletionEnabled", deletion);
    }

    List<JsonNode> overlay(String module, List<? extends JsonNode> batches) {
        var states = pg.query("""
                SELECT batch_key,revision,state,patch::text,custody::text,false
                FROM batch_governance WHERE module=?
                """, rs -> {
            var found = new java.util.HashMap<String, State>();
            while (rs.next()) found.put(rs.getString(1), state(rs, 2));
            return found;
        }, module);
        var result = new ArrayList<JsonNode>();
        for (JsonNode batch : batches) {
            State row = states.get(Workbench.identity(batch.path("id").asText()));
            if (row != null && !row.active()) continue;
            ObjectNode out = ((ObjectNode) batch).deepCopy();
            if (row != null) {
                out.setAll(row.patch());
                out.put("governanceRevision", row.revision());
            }
            result.add(out);
        }
        return result;
    }

    boolean visible(String module, String id) {
        return state(module, Workbench.identity(id), false).active();
    }

    void requireVisible(String module, String id) {
        if (!visible(module, id)) throw status(HttpStatus.NOT_FOUND, "Batch unavailable");
    }

    Object command(String module, String username, String action, JsonNode args) {
        boolean delete = action.endsWith("_delete_batch");
        String id = PilotIdentity.requiredText(args, delete ? "file" : "batchId", 64);
        if (!id.matches("[A-Za-z0-9-]{1,64}")) throw status(HttpStatus.BAD_REQUEST, "Invalid batch ID");
        String key = Workbench.identity(id);
        if (HEALTH.equals(action)) return batchHealth(module, username, key);
        if (!writable || ((delete || RESTORE.equals(action)) && !deletion)) {
            throw status(HttpStatus.SERVICE_UNAVAILABLE, "Governance writes are paused");
        }
        UUID requestId = GovernanceCustody.uuid(PilotIdentity.requiredText(args, "requestId", 36));
        if (requestId == null) throw status(HttpStatus.BAD_REQUEST, "Invalid request ID");
        JsonNode value = args.path("remark");
        String remark = value.textValue();
        if (REMARK.equals(action) && (remark == null || remark.length() > 1000 || remark.indexOf(0) >= 0)) {
            throw status(HttpStatus.BAD_REQUEST, "Invalid remark");
        }
        String signature = REMARK.equals(action) ? hashText(remark) : action;
        Request request = new Request(module, key, username, action, requestId, signature);
        try {
            if (RISK.equals(action)) return rescan(request);
            if (delete) return delete(request);
            return tx.execute(transaction -> write(request, remark));
        } catch (RuntimeException error) {
            if (!(error instanceof ResponseStatusException known) || known.getStatusCode().is5xxServerError()) {
                LoggerFactory.getLogger(getClass()).warn("Governance operation {} failed for {}/{}: {}",
                        action, module, key, error.toString());
            }
            try {
                tx.executeWithoutResult(transaction -> {
                    if (pg.queryForObject("SELECT count(*) FROM audit_log WHERE username=? AND target=? AND action=? AND detail->>'requestId'=?",
                            Long.class, username, key, action + "_rejected", requestId.toString()) == 0) {
                        audit(request, action + "_rejected", state(module, key, false).revision(),
                                error instanceof ResponseStatusException known ? Integer.toString(known.getStatusCode().value()) : "500");
                    }
                });
            } catch (RuntimeException auditFailure) {
                error.addSuppressed(auditFailure);
            }
            throw error;
        }
    }

    private Object batchHealth(String module, String username, String key) {
        var actor = identity.active(username, false);
        if (!identity.scope(actor, module).allows(key)) throw forbidden();
        requireVisible(module, key);
        var target = custody.target(module, key);
        ObjectNode request = json.createObjectNode().put("batchId", key);
        request.set("meta", metadata(target.meta(), state(module, key, false).patch()));
        JsonNode calculated = calculate(module, key, "health", request);
        ObjectNode out = calculated.path("data").isObject()
                ? ((ObjectNode) calculated.path("data")).deepCopy() : json.createObjectNode();
        out.put("status", calculated.path("evidenceStatus").asText(calculated.path("status").asText("unavailable")));
        out.put("governance", writable ? "write" : "read-only");
        out.put("deletionEnabled", deletion);
        if (!out.has("signals")) out.putArray("signals");
        if (!identity.scope(identity.active(username, false), module).allows(key)) throw forbidden();
        requireVisible(module, key);
        return out;
    }

    private Object write(Request request, String remark) {
        State state = lock(request);
        boolean restore = RESTORE.equals(request.action());
        authorize(request, state, restore);
        JsonNode previous = receipt(request);
        if (previous != null) return previous;
        ObjectNode response;
        if (restore) {
            if (!"deleted".equals(state.state())) throw status(HttpStatus.CONFLICT, "Batch is not retained");
            try {
                custody.restore(request.module(), request.key(), state.custody());
            } catch (IOException error) {
                throw unavailable(error);
            }
            pg.update("""
                    UPDATE batch_governance SET state='active',custody='{}',revision=revision+1
                    WHERE module=? AND batch_key=?
                    """, request.module(), request.key());
            response = json.createObjectNode().put("state", "active").put("batchId", request.key())
                    .put("customerAssignment", "unassigned");
        } else {
            if (!state.active()) throw status(HttpStatus.NOT_FOUND, "Batch unavailable");
            custody.target(request.module(), request.key());
            state.patch().put("remark", remark);
            response = json.createObjectNode().put("remark", remark);
            savePatch(request, state);
        }
        return complete(request, state.revision() + 1, response);
    }

    private Object rescan(Request request) {
        RiskRun run = tx.execute(transaction -> {
            State state = lock(request);
            authorize(request, state, false);
            JsonNode prior = receipt(request);
            if (prior != null) return new RiskRun(0, null, null, prior, null);
            if (!state.active()) throw status(HttpStatus.NOT_FOUND, "Batch unavailable");
            if (state.running()) throw status(HttpStatus.CONFLICT, "Risk evaluation is active");
            var source = custody.target(request.module(), request.key());
            var args = json.createObjectNode().put("batchId", request.key());
            args.set("meta", metadata(source.meta(), state.patch()));
            Rules frozen = rules(request.module(), false);
            if ("middleware".equals(request.module())) args.set("adoptedPatterns", json.valueToTree(frozen.adopted()));
            UUID fence = UUID.randomUUID();
            pg.update("""
                    UPDATE batch_governance SET risk_request=?,risk_until=now()+interval '5 minutes'
                    WHERE module=? AND batch_key=?
                    """, fence, request.module(), request.key());
            return new RiskRun(state.revision(), frozen, args, null, fence);
        });
        if (run.replay() != null) return run.replay();
        Path scratch = null;
        try {
            scratch = Files.createTempDirectory("tracelens-risk-rules-");
            String digest = configurationDigest();
            if (digest != null) {
                Path snapshot = scratch.resolve("config.db");
                try (var db = DriverManager.getConnection("jdbc:sqlite:" + config.toUri().toASCIIString() + "?mode=ro");
                     var statement = db.prepareStatement("VACUUM INTO ?")) {
                    statement.setString(1, snapshot.toString());
                    statement.execute();
                }
                run.args().put("configDb", snapshot.toString());
            }
            JsonNode result = calculate(request.module(), request.key(), "risk", run.args());
            JsonNode calculated = result.path("data");
            if (!"ready".equals(result.path("evidenceStatus").asText(result.path("status").asText()))
                    || !calculated.path("risk").isObject() || !calculated.path("ruleSha256").isTextual()) {
                throw unavailable(null);
            }
            return tx.execute(transaction -> {
                State state = lock(request);
                authorize(request, state, false);
                if (!state.active() || state.revision() != run.revision() || !state.running()
                        || !run.fence().equals(pg.queryForObject("""
                        SELECT risk_request FROM batch_governance WHERE module=? AND batch_key=?
                        """, UUID.class, request.module(), request.key())) ||
                        !run.rules().equals(rules(request.module(), true))
                        || !Objects.equals(digest, configurationDigest())) {
                    throw status(HttpStatus.CONFLICT, "Batch or rules changed");
                }
                state.patch().set("risk", calculated.path("risk"));
                if (calculated.path("clearHeuristic").asBoolean()) {
                    state.patch().put("heuristic", false);
                    if (run.args().path("meta").path("files").isArray()) {
                        var files = run.args().path("meta").path("files").deepCopy();
                        for (JsonNode file : files) if (file instanceof ObjectNode object) object.put("heuristic", false);
                        state.patch().set("files", files);
                    }
                }
                savePatch(request, state);
                ObjectNode response = json.createObjectNode().put("ruleSha256", calculated.path("ruleSha256").asText());
                if (run.rules().revision() != null) response.put("middlewareRuleRevision", run.rules().revision());
                response.set("risk", calculated.path("risk"));
                return complete(request, state.revision() + 1, response);
            });
        } catch (IOException | SQLException error) {
            throw unavailable(error);
        } finally {
            if (scratch != null) {
                try {
                    Cache.cleanup(scratch);
                } catch (IOException error) {
                    LoggerFactory.getLogger(getClass()).warn("Temporary risk snapshot cleanup failed", error);
                }
            }
            pg.update("""
                    UPDATE batch_governance SET risk_request=NULL,risk_until=NULL
                    WHERE module=? AND batch_key=? AND risk_request=?
                    """, request.module(), request.key(), run.fence());
        }
    }

    private Object delete(Request request) {
        JsonNode early = tx.execute(transaction -> {
            State state = lock(request);
            authorize(request, state, false);
            JsonNode previous = receipt(request);
            if (previous != null) return previous;
            if ("deleted".equals(state.state())) throw status(HttpStatus.CONFLICT, "Batch already retained");
            if ("pending".equals(state.state())) return null;
            if (state.running()) throw status(HttpStatus.CONFLICT, "Risk evaluation is active");
            try {
                var proof = custody.prepare(request.module(), request.key(), custody.target(request.module(), request.key()));
                pg.update("""
                        UPDATE batch_governance SET state='pending',custody=?::jsonb,revision=revision+1
                        WHERE module=? AND batch_key=?
                        """, proof.toString(), request.module(), request.key());
                audit(request, request.action() + "_accepted", state.revision() + 1, "pending");
                return null;
            } catch (IOException error) {
                throw unavailable(error);
            }
        });
        if (early != null) return early;
        try {
            return tx.execute(transaction -> {
                State state = lock(request);
                authorize(request, state, false);
                JsonNode previous = receipt(request);
                if (previous != null) return previous;
                if (!"pending".equals(state.state())) throw status(HttpStatus.CONFLICT, "Batch cleanup state changed");
                try {
                    custody.remove(request.module(), request.key(), state.custody());
                } catch (IOException error) {
                    throw unavailable(error);
                }
                pg.update("""
                        UPDATE batch_governance SET state='deleted',revision=revision+1
                        WHERE module=? AND batch_key=?
                        """, request.module(), request.key());
                return complete(request, state.revision() + 1, json.createObjectNode().put("state", "deleted"));
            });
        } catch (RuntimeException error) {
            if (error instanceof ResponseStatusException known && known.getStatusCode().is4xxClientError()) throw error;
            LoggerFactory.getLogger(getClass()).warn("Batch cleanup pending for {}/{}", request.module(), request.key(), error);
            tx.executeWithoutResult(transaction -> audit(request, request.action() + "_cleanup_failed",
                    state(request.module(), request.key(), false).revision(), "pending"));
            return json.createObjectNode().put("state", "pending");
        }
    }

    private void authorize(Request request, State state, boolean adminOnly) {
        var actor = identity.active(request.username(), true);
        if (actor.isAdmin()) return;
        if (adminOnly || !"responder".equals(actor.role())) throw forbidden();
        if (state.active()) {
            if (!identity.scope(actor, request.module()).allows(request.key())) throw forbidden();
        } else {
            if (!request.action().endsWith("_delete_batch")) throw forbidden();
            boolean allowed = pg.queryForList("SELECT customer_id FROM user_customers WHERE username=?",
                    Long.class, actor.username()).stream().anyMatch(customer -> {
                for (JsonNode value : state.custody().path("customers")) if (value.longValue() == customer) return true;
                return false;
            });
            if (!allowed) throw forbidden();
        }
    }

    private State lock(Request request) {
        pg.update("""
                INSERT INTO batch_governance(module,batch_key) VALUES (?,?)
                ON CONFLICT (module,batch_key) DO NOTHING
                """, request.module(), request.key());
        return state(request.module(), request.key(), true);
    }

    private State state(String module, String key, boolean lock) {
        var results = pg.query("""
                SELECT revision,state,patch::text,custody::text,COALESCE(risk_until>now(),false)
                FROM batch_governance WHERE module=? AND batch_key=?
                """ + (lock ? " FOR UPDATE" : ""), (rs, index) -> state(rs, 1), module, key);
        return results.isEmpty() ? new State(0, "active", json.createObjectNode(), json.createObjectNode(), false) : results.get(0);
    }

    private State state(java.sql.ResultSet rs, int from) throws SQLException {
        return new State(rs.getLong(from), rs.getString(from + 1), (ObjectNode) parse(rs.getString(from + 2)),
                parse(rs.getString(from + 3)), rs.getBoolean(from + 4));
    }

    private JsonNode receipt(Request request) {
        pg.update("""
                INSERT INTO governance_request(module,batch_key,actor,request_id,action,fingerprint)
                VALUES (?,?,?,?,?,?) ON CONFLICT DO NOTHING
                """, request.module(), request.key(), request.username(), request.id(), request.action(), request.fingerprint());
        return pg.queryForObject("""
                SELECT action,fingerprint,response::text FROM governance_request
                WHERE module=? AND batch_key=? AND actor=? AND request_id=?
                """, (rs, index) -> {
            if (!request.action().equals(rs.getString(1)) || !request.fingerprint().equals(rs.getString(2))) {
                throw status(HttpStatus.CONFLICT, "Request ID already used");
            }
            return rs.getString(3) == null ? null : parse(rs.getString(3));
        }, request.module(), request.key(), request.username(), request.id());
    }

    private void savePatch(Request request, State state) {
        pg.update("""
                UPDATE batch_governance SET patch=?::jsonb,revision=revision+1
                WHERE module=? AND batch_key=?
                """, state.patch().toString(), request.module(), request.key());
    }

    private ObjectNode complete(Request request, long revision, ObjectNode response) {
        response.put("revision", revision);
        pg.update("""
                UPDATE governance_request SET response=?::jsonb WHERE module=? AND batch_key=?
                AND actor=? AND request_id=?
                """, response.toString(), request.module(), request.key(), request.username(), request.id());
        audit(request, request.action(), revision, "ok", response);
        return response;
    }

    private void audit(Request request, String action, long revision, String outcome) {
        audit(request, action, revision, outcome, json.createObjectNode());
    }

    private void audit(Request request, String action, long revision, String outcome, JsonNode response) {
        var detail = json.createObjectNode().put("module", request.module())
                .put("requestId", request.id().toString()).put("revision", revision).put("result", outcome);
        for (String key : List.of("ruleSha256", "middlewareRuleRevision", "customerAssignment")) {
            if (response.has(key)) detail.set(key, response.get(key));
        }
        pg.update("INSERT INTO audit_log(username,action,target,detail) VALUES (?,?,?,?::jsonb)",
                request.username(), action, request.key(), detail.toString());
    }

    private Rules rules(String module, boolean lock) {
        if (!"middleware".equals(module)) return new Rules(null, List.of());
        if (lock) pg.query("SELECT pg_advisory_xact_lock(73291033)", rows -> {});
        Long revision = pg.queryForObject("SELECT revision FROM middleware_rule_revision WHERE singleton", Long.class);
        return new Rules(revision, pg.queryForList("SELECT pattern FROM middleware_rules WHERE enabled ORDER BY id", String.class));
    }

    private JsonNode calculate(String module, String key, String operation, ObjectNode args) {
        try {
            return workbench.governanceRead(module, key, operation, args);
        } catch (IOException error) {
            throw unavailable(error);
        }
    }

    private JsonNode metadata(JsonNode base, ObjectNode patch) {
        return base instanceof ObjectNode object ? object.deepCopy().setAll(patch) : base;
    }

    private String configurationDigest() {
        if (!Files.exists(config, NO_LINKS)) return null;
        StringBuilder digest = new StringBuilder();
        for (Path path : List.of(config, config.resolveSibling("config.db-wal"))) {
            if (!Files.exists(path, NO_LINKS)) continue;
            if (!Files.isRegularFile(path, NO_LINKS)) throw unavailable(null);
            try (var source = Files.newInputStream(path)) {
                digest.append(Storage.copy(source, OutputStream.nullOutputStream(), Long.MAX_VALUE).sha());
            } catch (IOException error) {
                throw unavailable(error);
            }
        }
        return digest.toString();
    }

    private static String hashText(String value) {
        try (var source = new java.io.ByteArrayInputStream(value.getBytes(java.nio.charset.StandardCharsets.UTF_8))) {
            return Storage.copy(source, OutputStream.nullOutputStream(), 4096).sha();
        } catch (IOException error) {
            throw unavailable(error);
        }
    }

    private JsonNode parse(String value) {
        try {
            return json.readTree(value);
        } catch (IOException error) {
            throw unavailable(error);
        }
    }

    private static ResponseStatusException forbidden() {
        return status(HttpStatus.FORBIDDEN, "Batch access denied");
    }

    private static ResponseStatusException unavailable(Throwable error) {
        return new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Batch data unavailable", error);
    }

    private static ResponseStatusException status(HttpStatus code, String message) {
        return new ResponseStatusException(code, message);
    }
}
