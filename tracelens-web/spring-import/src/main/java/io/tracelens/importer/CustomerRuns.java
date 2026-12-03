package io.tracelens.importer;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import java.io.IOException;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.SynchronousQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.TransactionException;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;

/**
 * Customer-scoped run machinery for the multi-host session pilot. Mirrors the Analysis fenced
 * lease/admission/stream protocol but keys ownership by (username, customer_id, id), pins the
 * customer's explicit member batches as the evidence scope, and persists a shared session round.
 * A single in-flight run per customer mirrors the desktop global single-flight. LLM failure
 * yields a fenced local_fallback frame without writing history. All SQL is inline literal with
 * bound parameters; table names are written out in full.
 */
@Service
@ConditionalOnProperty(name = "TL_CUSTOMER_ANALYSIS_ENABLED", havingValue = "true")
class CustomerRuns {
    private static final Logger log = LoggerFactory.getLogger(CustomerRuns.class);
    private static final int REPLICA_MAX = 2;
    private static final int ACCOUNT_MAX = 2;
    private static final int CLUSTER_MAX = 4;
    private static final long LEASE_MS = 8000;
    private static final long PERIOD_MS = 250;
    private static final long KEEP_ALIVE_MS = 700;
    private static final long FUSION_MAX_RUN_MS = 110_000;
    private static final long AGENT_MAX_RUN_MS = 180_000;
    private static final int DELTA_UNITS = 8192;
    private static final int MAX_MARKDOWN_BYTES = 512 * 1024;
    private static final int MAX_TURN_BYTES = 8 * 1024;
    private static final int MAX_TURNS = 128;
    private static final byte[] HEARTBEAT = ": customer-analysis\n\n".getBytes(StandardCharsets.US_ASCII);

    private final JdbcTemplate pg;
    private final TransactionTemplate tx;
    private final ObjectMapper json;
    private final PilotIdentity identity;
    private final CustomerModel model;
    private final CustomerMode mode;
    private final CustomerScope scope;
    private final CustomerSession session;
    private final String replica;
    private final ExecutorService workers;
    private final ScheduledExecutorService expiry;

    record Run(String actor, long customerId, CustomerModel.Platform platform, UUID id, UUID fence,
               long expiresAtEpochSec, String analysisMode, String leads, CustomerScope.Customer customer) {
        boolean agent() { return CustomerMode.isAgent(analysisMode); }
    }
    private record Frame(String event, ObjectNode value) {}
    record Live(String status, String reason, String replica, UUID fence, long createdAt, Long startedAt,
                Long finishedAt, boolean fresh, long modelRevision, long leaseUntil, String analysisMode,
                String sourceBatches, String leads) {}
    record Historical(ObjectNode response, String sources) {}
    private static final class Stop extends RuntimeException {
        final String status;
        final String reason;
        Stop(String status, String reason) {
            super(reason, null, false, false);
            this.status = status;
            this.reason = reason;
        }
    }

    CustomerRuns(JdbcTemplate pg, TransactionTemplate tx, ObjectMapper json, PilotIdentity identity,
                       CustomerModel model, CustomerMode mode, CustomerScope scope,
                       CustomerSession session) {
        this.pg = pg;
        this.tx = tx;
        this.json = json;
        this.identity = identity;
        this.model = model;
        this.mode = mode;
        this.scope = scope;
        this.session = session;
        this.replica = mode.replica();
        this.workers = new ThreadPoolExecutor(REPLICA_MAX, REPLICA_MAX, 0, TimeUnit.SECONDS,
                new SynchronousQueue<>(), task -> daemon(task, "customer-analysis-model-" + replica));
        this.expiry = Executors.newSingleThreadScheduledExecutor(task -> daemon(task, "customer-analysis-lease-" + replica));
    }

    private static Thread daemon(Runnable task, String name) {
        var thread = new Thread(task, name);
        thread.setDaemon(true);
        return thread;
    }

    @PostConstruct void beginExpiry() {
        if (!mode.writable()) return;
        expiry.scheduleWithFixedDelay(() -> {
            try { reap(); }
            catch (DataAccessException unavailable) { log.debug("Analysis customer run lease cleanup pending"); }
        }, 2, 1, TimeUnit.SECONDS);
    }

    @PreDestroy void stopWorkers() {
        expiry.shutdownNow();
        workers.shutdownNow();
    }

    String replica() { return replica; }
    boolean writable() { return mode.writable(); }

    Run start(String actor, long customerId, String platform, UUID id, long expiresAtEpochSec, String analysisMode,
              String leads) {
        mode.requireWritable();
        mode.requireAnalysisMode(analysisMode);
        if (customerId <= 0 || id == null || platform == null || platform.isBlank() || platform.length() > 128
                || platform.indexOf(0) >= 0) {
            throw status(HttpStatus.BAD_REQUEST);
        }
        requireFresh(expiresAtEpochSec);
        model.authorize(actor, customerId, true, false);
        CustomerScope.Customer customer = scope.snapshot(actor, customerId);
        if (customer.members().isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "客户没有可研判的日志批次");
        }
        return tx.execute(transaction -> {
            // Cross-replica admission, including run limits, is one PostgreSQL operation.
            pg.query("SELECT pg_advisory_xact_lock(73291506)", row -> {});
            model.authorize(actor, customerId, true, true);
            scope.recheck(actor, customer);
            requireFresh(expiresAtEpochSec);
            reap();
            if (read(actor, customerId, id, false) != null || historicalId(actor, customerId, id)) {
                throw status(HttpStatus.CONFLICT);
            }
            Boolean busy = pg.queryForObject("""
                    SELECT count(*)>=? OR count(*) FILTER (WHERE username=?)>=?
                        OR count(*) FILTER (WHERE replica=?)>=?
                    FROM customer_analysis_runs WHERE status='running'
                    """, Boolean.class, CLUSTER_MAX, actor, ACCOUNT_MAX, replica, REPLICA_MAX);
            if (Boolean.TRUE.equals(busy)) throw status(HttpStatus.TOO_MANY_REQUESTS);
            Boolean customerBusy = pg.queryForObject("""
                    SELECT count(*)>=1 FROM customer_analysis_runs WHERE status='running' AND customer_id=?
                    """, Boolean.class, customerId);
            if (Boolean.TRUE.equals(customerBusy)) throw status(HttpStatus.TOO_MANY_REQUESTS);
            CustomerModel.Platform snapshot = model.checkPlatform(actor, platform);
            UUID fence = UUID.randomUUID();
            pg.update("""
                    INSERT INTO customer_analysis_runs(username,customer_id,id,platform_id,model_revision,
                        replica,fence,status,lease_until,mode,leads)
                    VALUES(?,?,?,?,?,?,?,'running',clock_timestamp()+?*interval '1 millisecond',?,?)
                    """, actor, customerId, id, snapshot.id(), snapshot.revision(), replica, fence, LEASE_MS, analysisMode, leads);
            return new Run(actor, customerId, snapshot, id, fence, expiresAtEpochSec, analysisMode, leads, customer);
        });
    }

    ObjectNode state(String actor, long customerId, UUID id, String analysisMode) {
        model.authorize(actor, customerId, false, false);
        if (mode.writable()) reap();
        Live state = read(actor, customerId, id, false);
        if (state == null || !analysisMode.equals(state.analysisMode())) throw status(HttpStatus.NOT_FOUND);
        boolean expired = "running".equals(state.status()) && !state.fresh();
        ObjectNode result = json.createObjectNode().put("runId", id.toString()).put("customerId", customerId)
                .put("state", expired ? "lost" : state.status()).put("replica", state.replica())
                .put("createdAt", state.createdAt()).put("modelRevision", state.modelRevision()).put("mode", analysisMode);
        if (expired) result.put("reason", "replica_lease_expired").put("finishedAt", state.leaseUntil());
        else if (state.reason() != null) result.put("reason", state.reason());
        if (state.startedAt() != null) result.put("startedAt", state.startedAt());
        if (state.finishedAt() != null) result.put("finishedAt", state.finishedAt());
        model.authorize(actor, customerId, false, false);
        if (state.sourceBatches() != null) authorizePinned(actor, customerId, state.sourceBatches(), false);
        return result;
    }

    void cancel(String actor, long customerId, UUID id, String analysisMode) {
        mode.requireWritable();
        tx.execute(transaction -> {
            model.authorize(actor, customerId, true, true);
            Live state = read(actor, customerId, id, true);
            if (state == null || !analysisMode.equals(state.analysisMode())) throw status(HttpStatus.NOT_FOUND);
            if (state.sourceBatches() != null) authorizePinned(actor, customerId, state.sourceBatches(), true);
            int changed = pg.update("""
                    UPDATE customer_analysis_runs SET status='cancelled',reason='requested',finished_at=clock_timestamp()
                    WHERE username=? AND customer_id=? AND id=? AND status='running' AND lease_until>clock_timestamp()
                    """, actor, customerId, id);
            if (changed != 1) throw status(HttpStatus.NOT_FOUND);
            return null;
        });
    }

    void stream(Run run, OutputStream client) throws IOException {
        var frames = new ArrayBlockingQueue<Frame>(32);
        var closed = new AtomicBoolean(false);
        var bytes = new AtomicLong();
        var turns = json.createArrayNode();
        String sessionContext = session.carryForward(run.customerId(), run.customer().members());
        Future<CustomerModel.Outcome> result = null;
        try {
            requireLive(run);
            // The start is fenced before calling the upstream. An expired or duplicate
            // identity can never be retried by another process as a new provider call.
            int started = pg.update("""
                    UPDATE customer_analysis_runs SET started_at=clock_timestamp()
                    WHERE username=? AND customer_id=? AND id=? AND fence=? AND started_at IS NULL
                        AND status='running' AND lease_until>clock_timestamp()
                    """, run.actor(), run.customerId(), run.id(), run.fence());
            if (started != 1) {
                checkState(run, read(run.actor(), run.customerId(), run.id(), false));
                try {
                    event(client, "error", json.createObjectNode().put("message", "研判任务已在运行"));
                } catch (IOException ignored) {
                    // This response does not own the already-started stream.
                }
                return;
            }
            heartbeat(client);
            result = workers.submit(() -> model.analyze(run.actor(), run.customer(), run.platform(), run.id().toString(),
                    run.analysisMode(), run.leads(), sessionContext, text -> enqueue(run, frames, closed, bytes, text),
                    turn -> enqueueTurn(run, frames, closed, turn), () -> producerGuard(run, closed),
                    sources -> pin(run, sources)));
            long began = System.nanoTime();
            long runBudget = nanos(run.agent() ? AGENT_MAX_RUN_MS : FUSION_MAX_RUN_MS);
            long nextRenewal = began, nextPulse = began + nanos(KEEP_ALIVE_MS);
            while (true) {
                long now = System.nanoTime();
                if (now - began >= runBudget) throw new Stop("failed", "timeout");
                if (now >= nextRenewal) {
                    renew(run);
                    nextRenewal = now + nanos(PERIOD_MS);
                }
                if (now >= nextPulse) {
                    heartbeat(client);
                    nextPulse = now + nanos(KEEP_ALIVE_MS);
                }
                Frame frame = frames.poll(80, TimeUnit.MILLISECONDS);
                if (frame != null) {
                    if ("turn".equals(frame.event())) {
                        if (turns.size() >= MAX_TURNS) throw new Stop("failed", "turn_limit");
                        turns.add(frame.value());
                    }
                    deliver(run, client, frame.event(), frame.value(), true);
                    nextPulse = System.nanoTime() + nanos(KEEP_ALIVE_MS);
                    continue;
                }
                if (result.isDone() && frames.isEmpty()) {
                    CustomerModel.Outcome value = result.get();
                    // A final comment flush detects ordinary client disconnects before the
                    // publication transaction without releasing protected information.
                    heartbeat(client);
                    if (value instanceof CustomerModel.LocalFallback fallback) {
                        publishFallback(run, client, fallback.markdown());
                    } else {
                        CustomerModel.Result report = (CustomerModel.Result) value;
                        if (report.llmError()) {
                            publishFallback(run, client, report.markdown());
                        } else {
                            ObjectNode saved = save(run, report, turns);
                            deliver(run, client, "done", saved, false);
                        }
                    }
                    return;
                }
            }
        } catch (Stop failure) {
            terminate(run, failure, client);
        } catch (ExecutionException failure) {
            if (failure.getCause() instanceof Stop stopped) terminate(run, stopped, client);
            else if (failure.getCause() instanceof ResponseStatusException denied && accessLost(denied)) {
                terminate(run, new Stop("revoked", "access_changed"), client);
            } else terminate(run, new Stop("failed", "upstream_failed"), client);
        } catch (ResponseStatusException rejected) {
            terminate(run, accessLost(rejected) ? new Stop("revoked", "access_changed")
                    : new Stop("failed", "service_unavailable"), client);
        } catch (RejectedExecutionException busy) {
            terminate(run, new Stop("failed", "replica_busy"), client);
        } catch (DataAccessException unavailable) {
            log.warn("Analysis customer run registry temporarily unavailable on {}", replica);
            terminate(run, new Stop("failed", "registry_unavailable"), client);
        } catch (UncheckedIOException disconnected) {
            finish(run, "disconnected", "client_disconnected");
            throw disconnected.getCause();
        } catch (IOException disconnected) {
            finish(run, "disconnected", "client_disconnected");
            throw disconnected;
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            finish(run, "disconnected", "worker_stopped");
        } finally {
            closed.set(true);
            if (result != null && !result.isDone()) result.cancel(true);
        }
    }

    private void producerGuard(Run run, AtomicBoolean stopped) {
        if (stopped.get() || Thread.currentThread().isInterrupted()) throw new Stop("disconnected", "client_disconnected");
        requireLive(run);
    }

    private void enqueue(Run run, ArrayBlockingQueue<Frame> frames, AtomicBoolean closed, AtomicLong bytes, String text) {
        if (text == null || text.isEmpty()) return;
        int size = text.getBytes(StandardCharsets.UTF_8).length;
        if (bytes.addAndGet(size) > MAX_MARKDOWN_BYTES) throw new Stop("failed", "output_limit");
        try {
            int start = 0;
            while (start < text.length()) {
                int end = Math.min(start + DELTA_UNITS, text.length());
                if (end < text.length() && Character.isHighSurrogate(text.charAt(end - 1))) end--;
                String piece = text.substring(start, end);
                queue(run, frames, closed, new Frame("delta", json.createObjectNode().put("text", piece)));
                start = end;
            }
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new Stop("disconnected", "client_disconnected");
        }
    }

    private void enqueueTurn(Run run, ArrayBlockingQueue<Frame> frames, AtomicBoolean closed, JsonNode value) {
        if (!run.agent() || !(value instanceof ObjectNode turn)
                || turn.toString().getBytes(StandardCharsets.UTF_8).length > MAX_TURN_BYTES
                || !turn.path("round").isIntegralNumber() || turn.path("round").asInt() < 1 || turn.path("round").asInt() > 24
                || !turn.path("tool").isTextual()) throw new Stop("failed", "invalid_turn");
        try {
            queue(run, frames, closed, new Frame("turn", turn.deepCopy()));
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new Stop("disconnected", "client_disconnected");
        }
    }

    private void queue(Run run, ArrayBlockingQueue<Frame> frames, AtomicBoolean closed, Frame value)
            throws InterruptedException {
        do {
            producerGuard(run, closed);
        } while (!frames.offer(value, 80, TimeUnit.MILLISECONDS));
    }

    private void requireLive(Run run) {
        requireRunning(run, false);
    }

    private Live requireRunning(Run run, boolean lock) {
        requireAccess(run, lock);
        Live state = read(run.actor(), run.customerId(), run.id(), lock);
        checkState(run, state);
        checkPinned(run, state);
        return state;
    }

    void checkPinned(Run run, Live state) {
        // Before the first pin there is no evidence scope to re-authorize; pin() itself
        // authorizes the sources it writes.
        if (state.sourceBatches() != null) {
            try {
                authorizePinned(run.actor(), run.customerId(), state.sourceBatches(), true);
            } catch (ResponseStatusException denied) {
                if (accessLost(denied)) throw new Stop("revoked", "access_changed");
                throw denied;
            }
        }
        if (run.expiresAtEpochSec() <= Instant.now().getEpochSecond()) throw new Stop("revoked", "session_expired");
    }

    private void authorizePinned(String actor, long customerId, String saved, boolean write) {
        // History, sessions and pinned terminals must carry a valid non-empty member snapshot.
        if (saved == null) throw status(HttpStatus.FORBIDDEN);
        List<CustomerScope.Key> keys = pinnedKeys(saved);
        CustomerScope.Customer current = scope.snapshot(actor, customerId);
        for (CustomerScope.Key key : keys) {
            if (!current.members().contains(key)) throw status(HttpStatus.FORBIDDEN);
        }
    }

    void authorizeSavedMembers(String actor, long customerId, JsonNode members) {
        // A saved session must still map onto the customer's current explicit members; otherwise
        // the conclusion and investigation turns of a moved batch would stay readable.
        authorizePinned(actor, customerId, members == null ? null : members.toString(), false);
    }

    private List<CustomerScope.Key> pinnedKeys(String saved) {
        try {
            JsonNode values = json.readTree(saved);
            if (values == null || !values.isArray() || values.isEmpty() || values.size() > CustomerEvidence.MAX_MEMBERS) {
                throw status(HttpStatus.FORBIDDEN);
            }
            var list = new ArrayList<CustomerScope.Key>();
            for (JsonNode value : values) {
                if (!value.isArray() || value.size() != 2 || !value.path(0).isTextual() || !value.path(1).isTextual()) {
                    throw status(HttpStatus.FORBIDDEN);
                }
                String module = value.path(0).asText(), id = value.path(1).asText();
                if (!Catalog.MODULES.contains(module) || !Catalog.validId(id)) throw status(HttpStatus.FORBIDDEN);
                list.add(new CustomerScope.Key(module, Workbench.identity(id)));
            }
            return List.copyOf(list);
        } catch (IOException malformed) {
            throw status(HttpStatus.FORBIDDEN);
        }
    }

    private void pin(Run run, List<String[]> sources) {
        tx.execute(transaction -> {
            requireRunning(run, true);
            authorizeSources(run.actor(), run.customerId(), sources);
            int pinned = pg.update("""
                    UPDATE customer_analysis_runs SET source_batches=?::jsonb
                    WHERE username=? AND customer_id=? AND id=? AND fence=? AND status='running'
                        AND lease_until>clock_timestamp() AND source_batches IS NULL
                    """, json.valueToTree(sources).toString(), run.actor(), run.customerId(), run.id(), run.fence());
            if (pinned != 1) throw new Stop("lost", "fusion_source_pin_failed");
            return null;
        });
    }

    private void authorizeSources(String actor, long customerId, List<String[]> sources) {
        CustomerScope.Customer current = scope.snapshot(actor, customerId);
        for (String[] source : sources) {
            if (source.length != 2 || !Catalog.MODULES.contains(source[0]) || !Catalog.validId(source[1])) {
                throw status(HttpStatus.FORBIDDEN);
            }
            var key = new CustomerScope.Key(source[0], Workbench.identity(source[1]));
            if (!current.members().contains(key)) throw status(HttpStatus.FORBIDDEN);
        }
    }

    void requireAccess(Run run, boolean lock) {
        if (run.expiresAtEpochSec() <= Instant.now().getEpochSecond()) throw new Stop("revoked", "session_expired");
        try {
            model.authorize(run.actor(), run.customerId(), true, lock);
            // In-flight runs re-read the complete customer snapshot taken at start, so a member
            // added or transferred mid-run invalidates the investigation scope.
            scope.recheck(run.actor(), run.customer());
        } catch (ResponseStatusException denied) {
            if (accessLost(denied)) throw new Stop("revoked", "access_changed");
            throw denied;
        }
        if (run.expiresAtEpochSec() <= Instant.now().getEpochSecond()) throw new Stop("revoked", "session_expired");
    }

    private static void checkState(Run run, Live state) {
        if (state == null || !run.fence().equals(state.fence()) || !run.analysisMode().equals(state.analysisMode())) {
            throw new Stop("lost", "replica_lease_expired");
        }
        if (!"running".equals(state.status())) throw new Stop(state.status(), state.reason());
        if (!state.fresh()) throw new Stop("lost", "replica_lease_expired");
    }

    private void renew(Run run) {
        requireRunning(run, false);
        int changed = pg.update("""
                UPDATE customer_analysis_runs SET lease_until=clock_timestamp()+?*interval '1 millisecond'
                WHERE username=? AND customer_id=? AND id=? AND fence=? AND status='running' AND lease_until>clock_timestamp()
                """, LEASE_MS, run.actor(), run.customerId(), run.id(), run.fence());
        if (changed != 1) checkState(run, read(run.actor(), run.customerId(), run.id(), false));
    }

    private void deliver(Run run, OutputStream output, String name, ObjectNode body, boolean delta) {
        tx.execute(transaction -> {
            if (delta) requireRunning(run, true);
            else {
                requireAccess(run, true);
                Live state = read(run.actor(), run.customerId(), run.id(), true);
                if (state == null || !run.fence().equals(state.fence()) || !"succeeded".equals(state.status())
                        || state.sourceBatches() == null) throw new Stop("lost", "missing_fusion_terminal");
                checkPinned(run, state);
            }
            try {
                event(output, name, body);
            } catch (IOException disconnected) {
                throw new UncheckedIOException(disconnected);
            }
            return null;
        });
    }

    private void publishFallback(Run run, OutputStream output, String markdown) {
        if (markdown == null || markdown.isBlank() || markdown.getBytes(StandardCharsets.UTF_8).length > MAX_MARKDOWN_BYTES) {
            throw new Stop("failed", "invalid_local_evidence");
        }
        var delivered = new AtomicBoolean(false);
        try {
            tx.executeWithoutResult(transaction -> {
                var current = requireRunning(run, true);
                if (current.sourceBatches() == null) throw new Stop("failed", "missing_fusion_sources");
                int updated = pg.update("""
                        UPDATE customer_analysis_runs SET status='local_fallback',reason='model_failed',finished_at=clock_timestamp()
                        WHERE username=? AND customer_id=? AND id=? AND fence=? AND status='running' AND lease_until>clock_timestamp()
                        """, run.actor(), run.customerId(), run.id(), run.fence());
                if (updated != 1) throw new Stop("lost", "replica_lease_expired");
            });
            // The client may see this outcome only after the fenced transition commits.
            tx.executeWithoutResult(transaction -> {
                requireAccess(run, true);
                var state = read(run.actor(), run.customerId(), run.id(), true);
                if (state == null || !run.fence().equals(state.fence()) || !"local_fallback".equals(state.status())) {
                    throw new Stop("lost", "fallback_state_changed");
                }
                checkPinned(run, state);
                try {
                    event(output, "local_fallback", json.createObjectNode().put("markdown", markdown)
                            .put("message", "模型研判失败，已显示本地证据结论"));
                    delivered.set(true);
                } catch (IOException disconnected) {
                    throw new UncheckedIOException(disconnected);
                }
            });
        } catch (TransactionException failure) {
            if (!delivered.get()) throw new Stop("failed", "registry_unavailable");
            log.debug("Analysis customer fallback frame was delivered before releasing its locks");
        } catch (DataAccessException | ResponseStatusException failure) {
            if (!delivered.get()) throw failure;
            log.debug("Analysis customer fallback frame was delivered before releasing its locks");
        }
    }

    private ObjectNode save(Run run, CustomerModel.Result value, JsonNode observedTurns) {
        if (value == null) throw new Stop("failed", "invalid_result");
        String markdown = value.markdown();
        if (markdown == null || markdown.isBlank() || markdown.getBytes(StandardCharsets.UTF_8).length > MAX_MARKDOWN_BYTES
                || value.modelRevision() != run.platform().revision() || !run.platform().name().equals(value.platformName())
                || !run.platform().model().equals(value.model()) || value.inputSha256() == null
                || !value.inputSha256().matches("[a-f0-9]{64}") || value.eventCount() < 0
                || !("pg".equals(value.storage()) || "sqlite".equals(value.storage()) || "mixed".equals(value.storage()))
                || value.coverage() == null || !value.coverage().path("sources").isArray()
                || (run.agent() && (!observedTurns.equals(value.turns())
                    || observedTurns.toString().getBytes(StandardCharsets.UTF_8).length > 256 * 1024))) {
            throw new Stop("failed", "invalid_result");
        }
        return tx.execute(transaction -> {
            Live live = requireRunning(run, true);
            if (live.sourceBatches() == null) throw new Stop("failed", "missing_fusion_sources");
            long now = Instant.now().getEpochSecond();
            long round = session.nextRound(run.customerId());
            pg.update("""
                    INSERT INTO customer_analysis_history
                    (username,customer_id,id,platform_name,model,created_at,markdown,mode,coverage,source_batches,turns,session_round)
                    VALUES(?,?,?,?,?,?,?,?,?::jsonb,?::jsonb,?::jsonb,?)
                    """, run.actor(), run.customerId(), run.id(), value.platformName(), value.model(), now,
                    markdown, run.analysisMode(), value.coverage().toString(), live.sourceBatches(), observedTurns.toString(), round);
            ObjectNode audit = json.createObjectNode().put("runId", run.id().toString())
                    .put("platformName", value.platformName()).put("mode", run.analysisMode()).put("replica", replica)
                    .put("modelRevision", value.modelRevision()).put("inputSha256", value.inputSha256())
                    .put("eventCount", value.eventCount()).put("storage", value.storage()).put("sessionRound", round);
            if (run.agent()) audit.put("turnCount", observedTurns.size());
            pg.update("""
                    INSERT INTO audit_log(username,action,target,detail) VALUES (?,?,?,?::jsonb)
                    """, run.actor(), "customer_analysis_run", String.valueOf(run.customerId()), audit.toString());
            JsonNode members = parseMembers(live.sourceBatches());
            session.save(run.customerId(), markdown, observedTurns, members, round, run.leads(), run.analysisMode(),
                    false, value.coverage(), json.createArrayNode());
            requireAccess(run, true);
            checkPinned(run, live);
            int ended = pg.update("""
                    UPDATE customer_analysis_runs SET status='succeeded',finished_at=clock_timestamp()
                    WHERE username=? AND customer_id=? AND id=? AND fence=? AND status='running' AND lease_until>clock_timestamp()
                    """, run.actor(), run.customerId(), run.id(), run.fence());
            if (ended != 1) throw new Stop("lost", "replica_lease_expired");
            var report = json.createObjectNode().put("runId", run.id().toString()).put("customerId", run.customerId())
                    .put("mode", run.analysisMode()).put("platformName", value.platformName()).put("model", value.model())
                    .put("createdAt", now).put("sessionRound", round).put("markdown", markdown);
            report.set("coverage", value.coverage());
            report.set("turns", observedTurns);
            return report;
        });
    }

    private JsonNode parseMembers(String saved) {
        try {
            JsonNode value = json.readTree(saved);
            return value == null ? json.createArrayNode() : value;
        } catch (IOException malformed) {
            return json.createArrayNode();
        }
    }

    private void terminate(Run run, Stop failure, OutputStream output) throws IOException {
        finish(run, failure.status, failure.reason);
        String finalState = failure.status;
        try {
            Live actual = read(run.actor(), run.customerId(), run.id(), false);
            if (actual != null && !"running".equals(actual.status())) finalState = actual.status();
        } catch (DataAccessException ignored) {
            // A surviving replica will expire an unreachable lease.
        }
        if ("cancelled".equals(finalState)) {
            event(output, "cancelled", json.createObjectNode());
        } else {
            String message = switch (finalState) {
                case "revoked" -> "账号或客户授权已变更，研判已停止";
                case "lost" -> "研判执行副本已失联，请刷新历史";
                default -> "模型研判失败，请刷新历史核对结果";
            };
            event(output, "error", json.createObjectNode().put("message", message));
        }
    }

    private void finish(Run run, String terminal, String reason) {
        if ("succeeded".equals(terminal) || "running".equals(terminal)) return;
        try {
            pg.update("""
                    UPDATE customer_analysis_runs SET
                        status=CASE WHEN lease_until<=clock_timestamp() THEN 'lost' ELSE ? END,
                        reason=CASE WHEN lease_until<=clock_timestamp() THEN 'replica_lease_expired' ELSE ? END,
                        finished_at=clock_timestamp()
                    WHERE username=? AND customer_id=? AND id=? AND fence=? AND status='running'
                    """, terminal, reason, run.actor(), run.customerId(), run.id(), run.fence());
        } catch (DataAccessException unavailable) {
            log.debug("Analysis customer run terminal state will be recovered by lease expiry");
        }
    }

    private void reap() {
        pg.update("""
                UPDATE customer_analysis_runs SET status='lost',reason='replica_lease_expired',finished_at=clock_timestamp()
                WHERE status='running' AND lease_until<=clock_timestamp()
                """);
    }

    private Live read(String actor, long customerId, UUID id, boolean lock) {
        List<Live> rows;
        if (lock) {
            rows = pg.query("""
                    SELECT status,reason,replica,fence,extract(epoch from created_at)::bigint,
                        extract(epoch from started_at)::bigint,extract(epoch from finished_at)::bigint,
                        lease_until>clock_timestamp(),model_revision,extract(epoch from lease_until)::bigint,
                        mode,source_batches::text,leads
                    FROM customer_analysis_runs WHERE username=? AND customer_id=? AND id=? FOR UPDATE
                    """, (row, position) -> new Live(row.getString(1), row.getString(2), row.getString(3),
                            row.getObject(4, UUID.class), row.getLong(5), nullable(row, 6), nullable(row, 7),
                            row.getBoolean(8), row.getLong(9), row.getLong(10), row.getString(11), row.getString(12),
                            row.getString(13)), actor, customerId, id);
        } else {
            rows = pg.query("""
                    SELECT status,reason,replica,fence,extract(epoch from created_at)::bigint,
                        extract(epoch from started_at)::bigint,extract(epoch from finished_at)::bigint,
                        lease_until>clock_timestamp(),model_revision,extract(epoch from lease_until)::bigint,
                        mode,source_batches::text,leads
                    FROM customer_analysis_runs WHERE username=? AND customer_id=? AND id=?
                    """, (row, position) -> new Live(row.getString(1), row.getString(2), row.getString(3),
                            row.getObject(4, UUID.class), row.getLong(5), nullable(row, 6), nullable(row, 7),
                            row.getBoolean(8), row.getLong(9), row.getLong(10), row.getString(11), row.getString(12),
                            row.getString(13)), actor, customerId, id);
        }
        return rows.isEmpty() ? null : rows.get(0);
    }

    ObjectNode history(String actor, long customerId, String analysisMode) {
        model.authorize(actor, customerId, false, false);
        var result = json.createObjectNode();
        var items = result.putArray("items");
        var saved = pg.query("""
                SELECT id,platform_name,model,created_at,session_round,source_batches::text
                FROM customer_analysis_history WHERE username=? AND customer_id=? AND mode=?
                ORDER BY created_at DESC,id DESC LIMIT 100
                """, (row, position) -> new Historical(entry(row.getString(1), customerId, row.getString(2),
                        row.getString(3), row.getLong(4), analysisMode).put("sessionRound", row.getLong(5)),
                        row.getString(6)), actor, customerId, analysisMode);
        for (Historical row : saved) {
            String revoked = revokedReason(actor, customerId, row.sources());
            ObjectNode item = row.response();
            if (revoked == null) {
                item.put("readable", true);
            } else {
                item.put("readable", false).put("revokedReason", revoked);
            }
            items.add(item);
        }
        model.authorize(actor, customerId, false, false);
        return result;
    }

    /**
     * Revoked history must stay visible as metadata: the run still exists in the table and an
     * operator has to see that it does, but the detail endpoint re-authorizes the saved members
     * and answers 403, so the row is never readable and never carries its markdown here.
     */
    private String revokedReason(String actor, long customerId, String sources) {
        try {
            authorizePinned(actor, customerId, sources, false);
            return null;
        } catch (ResponseStatusException denied) {
            if (!accessLost(denied)) throw denied;
            return "members_changed";
        }
    }

    ObjectNode historyDetail(String actor, long customerId, UUID id, String analysisMode) {
        model.authorize(actor, customerId, false, false);
        var items = pg.query("""
                SELECT id,platform_name,model,created_at,markdown,coverage::text,source_batches::text,turns::text,session_round
                FROM customer_analysis_history WHERE username=? AND customer_id=? AND id=? AND mode=?
                ORDER BY created_at DESC LIMIT 1
                """, (row, position) -> {
            var response = entry(row.getString(1), customerId, row.getString(2), row.getString(3), row.getLong(4), analysisMode)
                    .put("markdown", row.getString(5)).put("sessionRound", row.getLong(9));
            try {
                String coverage = row.getString(6);
                if (coverage == null) throw status(HttpStatus.FORBIDDEN);
                JsonNode value = json.readTree(coverage);
                if (value == null || !value.path("sources").isArray()) throw status(HttpStatus.FORBIDDEN);
                response.set("coverage", value);
                String savedTurns = row.getString(8);
                if (savedTurns == null) throw status(HttpStatus.FORBIDDEN);
                var turns = json.readTree(savedTurns);
                if (turns == null || !turns.isArray() || turns.size() > MAX_TURNS) throw status(HttpStatus.FORBIDDEN);
                response.set("turns", turns);
            } catch (IOException malformed) {
                throw status(HttpStatus.FORBIDDEN);
            }
            return new Historical(response, row.getString(7));
        }, actor, customerId, id, analysisMode);
        if (items.isEmpty()) throw status(HttpStatus.NOT_FOUND);
        model.authorize(actor, customerId, false, false);
        Historical report = items.get(0);
        authorizePinned(actor, customerId, report.sources(), false);
        return report.response();
    }

    private boolean historicalId(String actor, long customerId, UUID id) {
        return Boolean.TRUE.equals(pg.queryForObject("""
                SELECT EXISTS (SELECT 1 FROM customer_analysis_history WHERE username=? AND customer_id=? AND id=?)
                """, Boolean.class, actor, customerId, id));
    }

    private ObjectNode entry(String id, long customerId, String platform, String model, long time, String analysisMode) {
        return json.createObjectNode().put("id", id).put("customerId", customerId).put("platformName", platform)
                .put("model", model).put("createdAt", time).put("mode", analysisMode);
    }

    private void event(OutputStream output, String name, ObjectNode body) throws IOException {
        output.write(("event: " + name + "\ndata: " + json.writeValueAsString(body) + "\n\n").getBytes(StandardCharsets.UTF_8));
        output.flush();
    }

    private static void heartbeat(OutputStream output) throws IOException {
        output.write(HEARTBEAT);
        output.flush();
    }

    private static boolean accessLost(ResponseStatusException failure) {
        int status = failure.getStatusCode().value();
        return status == 401 || status == 403 || status == 404;
    }

    private static void requireFresh(long expiresAt) {
        if (expiresAt <= Instant.now().getEpochSecond()) throw status(HttpStatus.UNAUTHORIZED);
    }

    private static Long nullable(ResultSet row, int column) throws SQLException {
        long value = row.getLong(column);
        return row.wasNull() ? null : value;
    }

    private static long nanos(long ms) { return TimeUnit.MILLISECONDS.toNanos(ms); }
    private static ResponseStatusException status(HttpStatus code) { return new ResponseStatusException(code); }
}