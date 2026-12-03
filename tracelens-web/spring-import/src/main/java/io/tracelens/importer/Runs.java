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
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.TransactionException;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;

/** Factory-created per module by {@link Stacks}; no longer a container bean. */
class Runs {
    private static final Logger log = LoggerFactory.getLogger(Runs.class);
    private static final int REPLICA_MAX = 2;
    private static final int ACCOUNT_MAX = 2;
    private static final int CLUSTER_MAX = 4;
    private static final long LEASE_MS = 8000;
    private static final long PERIOD_MS = 250;
    private static final long KEEP_ALIVE_MS = 700;
    private static final long MAX_RUN_MS = 80_000;
    private static final long EDR_MAX_RUN_MS = 110_000;
    private static final long TIERED_MAX_RUN_MS = 180_000;
    private static final int DELTA_UNITS = 8192;
    private static final int MAX_MARKDOWN_BYTES = 512 * 1024;
    private static final int MAX_TURN_BYTES = 8 * 1024;
    private static final int MAX_TURNS = 128;
    private static final String OWNED = "username=? AND batch_id=? AND id=?";
    private static final byte[] HEARTBEAT = ": analysis\n\n".getBytes(StandardCharsets.US_ASCII);

    private final JdbcTemplate pg;
    private final TransactionTemplate tx;
    private final ObjectMapper json;
    private final PilotIdentity identity;
    private final Model model;
    private final Mode mode;
    private final String replica;
    private final String runsTable;
    private final String historyTable;
    private final ExecutorService workers;
    private final ScheduledExecutorService expiry;

    record Run(String actor, String batchId, Model.Platform platform, UUID id, UUID fence,
               long expiresAtEpochSec, String analysisMode, String leads) {
        boolean scoped() { return !"single".equals(analysisMode); }
        boolean tiered() { return Mode.isTiered(analysisMode); }
    }
    private record Frame(String event, ObjectNode value) {}
    private record Live(String status, String reason, String replica, UUID fence,
                        long createdAt, Long startedAt, Long finishedAt, boolean fresh, long modelRevision, long leaseUntil,
                        String analysisMode, String sourceBatches) {}
    private static final class Stop extends RuntimeException {
        final String status;
        final String reason;
        Stop(String status, String reason) {
            super(reason, null, false, false);
            this.status = status;
            this.reason = reason;
        }
    }

    Runs(JdbcTemplate pg, TransactionTemplate tx, ObjectMapper json, PilotIdentity identity,
               Model model, Mode mode) {
        this.pg = pg;
        this.tx = tx;
        this.json = json;
        this.identity = identity;
        this.model = model;
        this.mode = mode;
        this.replica = mode.replica();
        this.runsTable = mode.module() + "_analysis_runs";
        this.historyTable = mode.module() + "_analysis_history";
        this.workers = new ThreadPoolExecutor(REPLICA_MAX, REPLICA_MAX, 0, TimeUnit.SECONDS,
                new SynchronousQueue<>(), task -> daemon(task, "analysis-model-" + replica));
        this.expiry = Executors.newSingleThreadScheduledExecutor(task -> daemon(task, "analysis-lease-" + replica));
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
            catch (DataAccessException unavailable) { log.debug("Analysis {} run lease cleanup pending", mode.module()); }
        }, 2, 1, TimeUnit.SECONDS);
    }

    @PreDestroy void stopWorkers() {
        expiry.shutdownNow();
        workers.shutdownNow();
    }

    String replica() { return replica; }
    boolean writable() { return mode.writable(); }

    Run start(String actor, String submitted, String platform, UUID id, long expiresAtEpochSec, String analysisMode,
              String leads) {
        mode.requireWritable();
        mode.requireAnalysisMode(analysisMode);
        String batch = batch(submitted);
        if (id == null || platform == null || platform.isBlank() || platform.length() > 128 || platform.indexOf(0) >= 0) {
            throw status(HttpStatus.BAD_REQUEST);
        }
        requireFresh(expiresAtEpochSec);
        model.authorize(actor, batch, true, false);
        return tx.execute(transaction -> {
            // Cross-replica admission, including run limits, is one PostgreSQL operation.
            pg.query("SELECT pg_advisory_xact_lock(73291505)", row -> {});
            model.authorize(actor, batch, true, true);
            requireFresh(expiresAtEpochSec);
            reap();
            if (read(actor, batch, id, false) != null || historicalId(actor, batch, id)) {
                throw status(HttpStatus.CONFLICT);
            }
            Boolean busy = pg.queryForObject("""
                    SELECT count(*)>=? OR count(*) FILTER (WHERE username=?)>=?
                        OR count(*) FILTER (WHERE replica=?)>=?
                    FROM %s WHERE status='running'
                    """.formatted(runsTable), Boolean.class, CLUSTER_MAX, actor, ACCOUNT_MAX, replica, REPLICA_MAX);
            if (Boolean.TRUE.equals(busy)) throw status(HttpStatus.TOO_MANY_REQUESTS);
            if (Mode.isTiered(analysisMode) && Boolean.TRUE.equals(pg.queryForObject("""
                    SELECT EXISTS (SELECT 1 FROM windows_analysis_runs
                                   WHERE status='running' AND replica=? AND mode IN ('tier1','tier2'))
                    """, Boolean.class, replica))) throw status(HttpStatus.TOO_MANY_REQUESTS);
            Model.Platform snapshot = model.checkPlatform(actor, platform);
            UUID fence = UUID.randomUUID();
            if (!"single".equals(analysisMode)) {
                pg.update("""
                        INSERT INTO %s(username,batch_id,id,platform_id,model_revision,
                            replica,fence,status,lease_until,mode)
                        VALUES(?,?,?,?,?,?,?,'running',clock_timestamp()+?*interval '1 millisecond',?)
                        """.formatted(runsTable), actor, batch, id, snapshot.id(), snapshot.revision(), replica, fence, LEASE_MS, analysisMode);
            } else {
                pg.update("""
                        INSERT INTO %s(username,batch_id,id,platform_id,model_revision,
                            replica,fence,status,lease_until)
                        VALUES(?,?,?,?,?,?,?,'running',clock_timestamp()+?*interval '1 millisecond')
                        """.formatted(runsTable), actor, batch, id, snapshot.id(), snapshot.revision(), replica, fence, LEASE_MS);
            }
            return new Run(actor, batch, snapshot, id, fence, expiresAtEpochSec, analysisMode, leads);
        });
    }

    ObjectNode state(String actor, String submitted, UUID id, String analysisMode) {
        String batch = batch(submitted);
        model.authorize(actor, batch, false, false);
        if (mode.writable()) reap();
        Live state = read(actor, batch, id, false);
        if (state == null || !analysisMode.equals(state.analysisMode())) throw status(HttpStatus.NOT_FOUND);
        boolean expired = "running".equals(state.status()) && !state.fresh();
        ObjectNode result = json.createObjectNode().put("runId", id.toString()).put("batchId", batch)
                .put("state", expired ? "lost" : state.status()).put("replica", state.replica()).put("createdAt", state.createdAt())
                .put("modelRevision", state.modelRevision());
        if (expired) result.put("reason", "replica_lease_expired").put("finishedAt", state.leaseUntil());
        else if (state.reason() != null) result.put("reason", state.reason());
        if (state.startedAt() != null) result.put("startedAt", state.startedAt());
        if (state.finishedAt() != null) result.put("finishedAt", state.finishedAt());
        model.authorize(actor, batch, false, false);
        if (!"single".equals(analysisMode)) {
            authorizePinned(actor, batch, state.sourceBatches(), false, analysisMode);
            result.put("mode", analysisMode);
        }
        return result;
    }

    void cancel(String actor, String submitted, UUID id, String analysisMode) {
        mode.requireWritable();
        String batch = batch(submitted);
        java.util.function.Supplier<Void> cancel = () -> tx.execute(transaction -> {
            model.authorize(actor, batch, true, true);
            if (mode.fusion()) {
                Live state = read(actor, batch, id, true);
                if (state == null || !analysisMode.equals(state.analysisMode())) throw status(HttpStatus.NOT_FOUND);
                if (!"single".equals(analysisMode)) authorizePinned(actor, batch, state.sourceBatches(), true, analysisMode);
            }
            int changed = pg.update("""
                    UPDATE %s SET status='cancelled',reason='requested',finished_at=clock_timestamp()
                    WHERE
                    """.formatted(runsTable) + OWNED + " AND status='running' AND lease_until>clock_timestamp()", actor, batch, id);
            if (changed != 1) throw status(HttpStatus.NOT_FOUND);
            return null;
        });
        if (!"single".equals(analysisMode)) model.withBatchWriteReservation(cancel);
        else cancel.get();
    }

    void stream(Run run, OutputStream client) throws IOException {
        var frames = new ArrayBlockingQueue<Frame>(32);
        var closed = new AtomicBoolean(false);
        var bytes = new AtomicLong();
        var turns = json.createArrayNode();
        Future<Model.Outcome> result = null;
        try {
            requireLive(run);
            // The start is fenced before calling the upstream. An expired or duplicate
            // identity can never be retried by another process as a new provider call.
            int started = pg.update("""
                    UPDATE %s SET started_at=clock_timestamp()
                    WHERE
                    """.formatted(runsTable) + OWNED + " AND fence=? AND started_at IS NULL AND status='running'"
                    + " AND lease_until>clock_timestamp()", run.actor(), run.batchId(), run.id(), run.fence());
            if (started != 1) {
                checkState(run, read(run.actor(), run.batchId(), run.id(), false));
                try {
                    event(client, "error", json.createObjectNode().put("message", "研判任务已在运行"));
                } catch (IOException ignored) {
                    // This response does not own the already-started stream.
                }
                return;
            }
            heartbeat(client);
            result = workers.submit(() -> model.analyze(run.actor(), run.batchId(), run.platform(), run.id().toString(),
                    run.analysisMode(), run.leads(), text -> enqueue(run, frames, closed, bytes, text),
                    turn -> enqueueTurn(run, frames, closed, turn), () -> producerGuard(run, closed),
                    sources -> pin(run, sources)));
            long began = System.nanoTime();
            long runBudget = nanos(run.tiered() ? TIERED_MAX_RUN_MS : mode.edr() ? EDR_MAX_RUN_MS : MAX_RUN_MS);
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
                    Model.Outcome value = result.get();
                    // A final comment flush detects ordinary client disconnects before the
                    // publication transaction without releasing protected information.
                    heartbeat(client);
                    if (value instanceof Model.LocalFallback fallback) {
                        publishFallback(run, client, fallback);
                    } else {
                        ObjectNode report = save(run, (Model.Result) value, turns);
                        deliver(run, client, "done", report, false);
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
            } else if (failure.getCause() instanceof Model.EvidenceUnavailable) {
                terminate(run, new Stop("failed", "evidence_unavailable"), client);
            } else terminate(run, new Stop("failed", "upstream_failed"), client);
        } catch (ResponseStatusException rejected) {
            terminate(run, accessLost(rejected) ? new Stop("revoked", "access_changed")
                    : new Stop("failed", "service_unavailable"), client);
        } catch (RejectedExecutionException busy) {
            terminate(run, new Stop("failed", "replica_busy"), client);
        } catch (DataAccessException unavailable) {
            log.warn("Analysis {} run registry temporarily unavailable on {}", mode.module(), replica);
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
        if (!"tier2".equals(run.analysisMode()) || !(value instanceof ObjectNode turn)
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
        Live state = read(run.actor(), run.batchId(), run.id(), lock);
        checkState(run, state);
        checkPinned(run, state);
        return state;
    }

    private void checkPinned(Run run, Live state) {
        if (!run.scoped()) return;
        try {
            authorizePinned(run.actor(), run.batchId(), state.sourceBatches(), true, run.analysisMode());
        } catch (ResponseStatusException denied) {
            if (accessLost(denied)) throw new Stop("revoked", "access_changed");
            throw denied;
        }
        if (run.expiresAtEpochSec() <= Instant.now().getEpochSecond()) throw new Stop("revoked", "session_expired");
    }

    private void authorizePinned(String actor, String batch, String saved, boolean write, String analysisMode) {
        if (saved != null) model.authorizeSources(actor, batch, fusionSources(saved), write, analysisMode);
    }

    private List<FusionEvidence.Source> fusionSources(String saved) {
        if (saved == null) throw status(HttpStatus.FORBIDDEN);
        try {
            JsonNode values = json.readTree(saved);
            if (values == null || !values.isArray() || values.size() > 3) throw status(HttpStatus.FORBIDDEN);
            var list = new ArrayList<FusionEvidence.Source>();
            for (JsonNode value : values) {
                if (!value.path("module").isTextual() || !value.path("id").isTextual()) throw status(HttpStatus.FORBIDDEN);
                list.add(new FusionEvidence.Source(value.path("module").asText(), value.path("id").asText()));
            }
            return List.copyOf(list);
        } catch (IOException malformed) {
            throw status(HttpStatus.FORBIDDEN);
        }
    }

    private void pin(Run run, List<FusionEvidence.Source> sources) {
        if (!run.scoped()) throw new Stop("failed", "invalid_evidence");
        model.withBatchWriteReservation(() -> tx.execute(transaction -> {
            requireRunning(run, true);
            model.authorizeSources(run.actor(), run.batchId(), sources, true, run.analysisMode());
            int pinned = pg.update("""
                    UPDATE %s SET source_batches=?::jsonb
                    WHERE
                    """.formatted(runsTable) + OWNED
                    + " AND fence=? AND status='running' AND lease_until>clock_timestamp() AND source_batches IS NULL",
                    json.valueToTree(sources).toString(), run.actor(), run.batchId(), run.id(), run.fence());
            if (pinned != 1) throw new Stop("lost", "fusion_source_pin_failed");
            return null;
        }));
    }

    private void requireAccess(Run run, boolean lock) {
        if (run.expiresAtEpochSec() <= Instant.now().getEpochSecond()) throw new Stop("revoked", "session_expired");
        try {
            model.authorize(run.actor(), run.batchId(), true, lock);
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
        if (run.scoped()) requireRunning(run, false);
        else requireAccess(run, false);
        int changed = pg.update("""
                UPDATE %s SET lease_until=clock_timestamp()+?*interval '1 millisecond'
                WHERE
                """.formatted(runsTable) + OWNED + " AND fence=? AND status='running' AND lease_until>clock_timestamp()",
                LEASE_MS, run.actor(), run.batchId(), run.id(), run.fence());
        if (changed != 1) checkState(run, read(run.actor(), run.batchId(), run.id(), false));
    }

    private void deliver(Run run, OutputStream output, String name, ObjectNode body, boolean delta) {
        model.withBatchWriteReservation(() -> tx.execute(transaction -> {
            if (delta) requireRunning(run, true);
            else {
                requireAccess(run, true);
                if (run.scoped()) {
                    Live state = read(run.actor(), run.batchId(), run.id(), true);
                    if (state == null || !run.fence().equals(state.fence()) || !"succeeded".equals(state.status())
                            || state.sourceBatches() == null) throw new Stop("lost", "missing_fusion_terminal");
                    checkPinned(run, state);
                }
            }
            try {
                event(output, name, body);
            } catch (IOException disconnected) {
                throw new UncheckedIOException(disconnected);
            }
            return null;
        }));
    }

    private void publishFallback(Run run, OutputStream output, Model.LocalFallback fallback) {
        String markdown = fallback.markdown();
        if (!(mode.edr() || "tier1".equals(run.analysisMode())) || markdown == null || markdown.isBlank()
                || markdown.getBytes(StandardCharsets.UTF_8).length > Evidence.LIMIT) {
            throw new Stop("failed", "invalid_local_evidence");
        }
        var delivered = new AtomicBoolean(false);
        try {
            model.withBatchWriteReservation(() -> {
                tx.executeWithoutResult(transaction -> {
                    var current = requireRunning(run, true);
                    if (run.scoped() && current.sourceBatches() == null) throw new Stop("failed", "missing_fusion_sources");
                    int updated = pg.update("""
                            UPDATE %s SET status='local_fallback',reason='model_failed',finished_at=clock_timestamp()
                            WHERE
                            """.formatted(runsTable) + OWNED + " AND fence=? AND status='running' AND lease_until>clock_timestamp()",
                            run.actor(), run.batchId(), run.id(), run.fence());
                    if (updated != 1) throw new Stop("lost", "replica_lease_expired");
                });
                // The client may see this outcome only after the fenced transition commits.
                // Hold the ownership reservation and take fresh PG authorization locks for the protected frame.
                tx.executeWithoutResult(transaction -> {
                    requireAccess(run, true);
                    var state = read(run.actor(), run.batchId(), run.id(), true);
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
                return null;
            });
        } catch (TransactionException failure) {
            if (!delivered.get()) throw new Stop("failed", "registry_unavailable");
            log.debug("Analysis fallback frame was delivered before releasing its locks");
        } catch (DataAccessException | ResponseStatusException failure) {
            if (!delivered.get()) throw failure;
            log.debug("Analysis fallback frame was delivered before releasing its locks");
        }
    }

    private ObjectNode save(Run run, Model.Result value, JsonNode observedTurns) {
        if (value == null) throw new Stop("failed", "invalid_result");
        String markdown = value.markdown();
        if (markdown == null || markdown.isBlank() || markdown.getBytes(StandardCharsets.UTF_8).length > MAX_MARKDOWN_BYTES
                || value.modelRevision() != run.platform().revision() || !run.platform().name().equals(value.platformName())
                || !run.platform().model().equals(value.model()) || value.inputSha256() == null
                || !value.inputSha256().matches("[a-f0-9]{64}") || value.eventCount() < 0
                || !("pg".equals(value.storage()) || "sqlite".equals(value.storage()))
                || (run.scoped() && (value.coverage() == null || !value.coverage().path("sources").isArray()))
                || (run.tiered() && (!observedTurns.equals(value.turns())
                    || observedTurns.toString().getBytes(StandardCharsets.UTF_8).length > 256 * 1024))) {
            throw new Stop("failed", "invalid_result");
        }
        return model.withBatchWriteReservation(() -> tx.execute(transaction -> {
            Live live = requireRunning(run, true);
            long now = Instant.now().getEpochSecond();
            if (run.tiered()) {
                if (live.sourceBatches() == null) throw new Stop("failed", "missing_fusion_sources");
                pg.update("""
                        INSERT INTO %s
                        (username,batch_id,id,platform_name,model,created_at,markdown,mode,coverage,source_batches,turns)
                        VALUES(?,?,?,?,?,?,?,?,?::jsonb,?::jsonb,?::jsonb)
                        """.formatted(historyTable), run.actor(), run.batchId(), run.id().toString(),
                        value.platformName(), value.model(), now, markdown, run.analysisMode(), value.coverage().toString(),
                        live.sourceBatches(), observedTurns.toString());
            } else if (run.scoped()) {
                if (live.sourceBatches() == null) throw new Stop("failed", "missing_fusion_sources");
                pg.update("""
                        INSERT INTO %s
                        (username,batch_id,id,platform_name,model,created_at,markdown,mode,coverage,source_batches)
                        VALUES(?,?,?,?,?,?,?,'fusion',?::jsonb,?::jsonb)
                        """.formatted(historyTable), run.actor(), run.batchId(), run.id().toString(),
                        value.platformName(), value.model(), now, markdown, value.coverage().toString(), live.sourceBatches());
            } else {
                pg.update("""
                        INSERT INTO %s
                        (username,batch_id,id,platform_name,model,created_at,markdown,mode)
                        VALUES(?,?,?,?,?,?,?,'single')
                        """.formatted(historyTable), run.actor(), run.batchId(), run.id().toString(),
                        value.platformName(), value.model(), now, markdown);
            }
            ObjectNode audit = json.createObjectNode().put("runId", run.id().toString())
                    .put("platformName", value.platformName()).put("mode", run.analysisMode()).put("replica", replica)
                    .put("modelRevision", value.modelRevision()).put("inputSha256", value.inputSha256())
                    .put("eventCount", value.eventCount()).put("storage", value.storage());
            if (run.tiered()) audit.put("turnCount", observedTurns.size());
            pg.update("""
                    INSERT INTO audit_log(username,action,target,detail) VALUES (?,?,?,?::jsonb)
                    """, run.actor(), mode.module() + "_analysis_run", run.batchId(), audit.toString());
            requireAccess(run, true);
            checkPinned(run, live);
            int ended = pg.update("""
                    UPDATE %s SET status='succeeded',finished_at=clock_timestamp()
                    WHERE
                    """.formatted(runsTable) + OWNED + " AND fence=? AND status='running' AND lease_until>clock_timestamp()",
                    run.actor(), run.batchId(), run.id(), run.fence());
            if (ended != 1) throw new Stop("lost", "replica_lease_expired");
            var report = entry(run.id().toString(), run.batchId(), value.platformName(), value.model(), now, run.analysisMode())
                    .put("markdown", markdown);
            if (run.scoped()) report.set("coverage", value.coverage());
            if (run.tiered()) report.set("turns", observedTurns);
            return report;
        }));
    }

    private void terminate(Run run, Stop failure, OutputStream output) throws IOException {
        finish(run, failure.status, failure.reason);
        String finalState = failure.status;
        try {
            Live actual = read(run.actor(), run.batchId(), run.id(), false);
            if (actual != null && !"running".equals(actual.status())) finalState = actual.status();
        } catch (DataAccessException ignored) {
            // A surviving replica will expire an unreachable lease.
        }
        if ("cancelled".equals(finalState)) {
            event(output, "cancelled", json.createObjectNode());
        } else {
            String message = switch (finalState) {
                case "revoked" -> "账号或证据授权已变更，研判已停止";
                case "lost" -> "研判执行副本已失联，请刷新历史";
                default -> "evidence_unavailable".equals(failure.reason)
                        ? switch (mode.module()) {
                            case "windows" -> "无法读取此批次的 Windows 融合证据";
                            case "middleware" -> "无法读取此批次的中间件日志证据";
                            case "database" -> "无法读取此批次的数据库日志证据";
                            default -> "无法读取此批次的 EDR 本地证据，或该批次超过本地研判资源上限";
                        }
                        : "模型研判失败，请刷新历史核对结果";
            };
            event(output, "error", json.createObjectNode().put("message", message));
        }
    }

    private void finish(Run run, String terminal, String reason) {
        if ("succeeded".equals(terminal) || "running".equals(terminal)) return;
        try {
            pg.update("""
                    UPDATE %s SET
                        status=CASE WHEN lease_until<=clock_timestamp() THEN 'lost' ELSE ? END,
                        reason=CASE WHEN lease_until<=clock_timestamp() THEN 'replica_lease_expired' ELSE ? END,
                        finished_at=clock_timestamp()
                    WHERE
                    """.formatted(runsTable) + OWNED + " AND fence=? AND status='running'", terminal, reason,
                    run.actor(), run.batchId(), run.id(), run.fence());
        } catch (DataAccessException unavailable) {
            log.debug("Analysis {} run terminal state will be recovered by lease expiry", mode.module());
        }
    }

    private void reap() {
        pg.update("""
                UPDATE %s SET status='lost',reason='replica_lease_expired',finished_at=clock_timestamp()
                WHERE status='running' AND lease_until<=clock_timestamp()
                """.formatted(runsTable));
    }

    private Live read(String actor, String batch, UUID id, boolean lock) {
        String fusionColumns = mode.fusion() ? "mode,source_batches::text" : "'single',NULL::text";
        var rows = pg.query("""
                SELECT status,reason,replica,fence,extract(epoch from created_at)::bigint,
                    extract(epoch from started_at)::bigint,extract(epoch from finished_at)::bigint,
                    lease_until>clock_timestamp(),model_revision,extract(epoch from lease_until)::bigint,%s
                FROM %s WHERE
                """.formatted(fusionColumns, runsTable) + OWNED + (lock ? " FOR UPDATE" : ""),
                (row, position) -> new Live(row.getString(1), row.getString(2), row.getString(3),
                        row.getObject(4, UUID.class), row.getLong(5), nullable(row, 6),
                        nullable(row, 7), row.getBoolean(8), row.getLong(9), row.getLong(10),
                        row.getString(11), row.getString(12)), actor, batch, id);
        return rows.isEmpty() ? null : rows.get(0);
    }

    JsonNode coverage(String actor, String submitted, String analysisMode) {
        return model.coverage(actor, batch(submitted), analysisMode);
    }

    private record Historical(ObjectNode response, String sources) {}

    ObjectNode history(String actor, String submitted, String analysisMode) {
        String batch = batch(submitted);
        model.authorize(actor, batch, false, false);
        var result = json.createObjectNode();
        var items = result.putArray("items");
        boolean scoped = !"single".equals(analysisMode);
        String sourceColumn = scoped ? "source_batches::text" : "NULL::text";
        var saved = pg.query("""
                SELECT id,platform_name,model,created_at,%s FROM %s
                WHERE username=? AND batch_id IN (?,?) AND mode=?
                ORDER BY created_at DESC,id DESC LIMIT 100
                """.formatted(sourceColumn, historyTable),
                (row, position) -> new Historical(entry(row.getString(1), batch, row.getString(2), row.getString(3),
                        row.getLong(4), analysisMode), row.getString(5)), actor, batch, alias(batch), analysisMode);
        for (Historical row : saved) {
            if (!scoped || canReadScopedHistory(actor, batch, row.sources(), analysisMode)) items.add(row.response());
        }
        model.authorize(actor, batch, false, false);
        return result;
    }

    private boolean canReadScopedHistory(String actor, String batch, String sources, String analysisMode) {
        try {
            model.authorizeSources(actor, batch, fusionSources(sources), false, analysisMode);
            return true;
        } catch (ResponseStatusException denied) {
            if (!accessLost(denied)) throw denied;
            return false;
        }
    }

    ObjectNode historyDetail(String actor, String submitted, UUID id, String analysisMode) {
        if (submitted == null) {
            identity.active(actor, false);
            var batches = pg.queryForList("""
                    SELECT DISTINCT batch_id FROM %s WHERE username=? AND id=? AND mode=?
                    ORDER BY batch_id LIMIT 3
                    """.formatted(historyTable), String.class, actor, id.toString(), analysisMode)
                    .stream().map(Workbench::identity).distinct().toList();
            if (batches.isEmpty()) throw status(HttpStatus.NOT_FOUND);
            if (batches.size() > 1) throw status(HttpStatus.BAD_REQUEST);
            submitted = batches.get(0);
        }
        String batch = batch(submitted);
        model.authorize(actor, batch, false, false);
        boolean scoped = !"single".equals(analysisMode);
        boolean tiered = Mode.isTiered(analysisMode);
        String columns = (scoped ? "coverage::text,source_batches::text" : "NULL::text,NULL::text")
                + (tiered ? ",turns::text" : ",NULL::text");
        var items = pg.query("""
                SELECT id,platform_name,model,created_at,markdown,%s FROM %s
                WHERE username=? AND batch_id IN (?,?) AND id=? AND mode=?
                ORDER BY created_at DESC LIMIT 1
                """.formatted(columns, historyTable), (row, position) -> {
            var response = entry(row.getString(1), batch, row.getString(2), row.getString(3),
                    row.getLong(4), analysisMode).put("markdown", row.getString(5));
            if (scoped) {
                try {
                    String coverage = row.getString(6);
                    if (coverage == null) throw status(HttpStatus.FORBIDDEN);
                    JsonNode value = json.readTree(coverage);
                    if (value == null || !value.path("sources").isArray()) throw status(HttpStatus.FORBIDDEN);
                    response.set("coverage", value);
                    if (tiered) {
                        String savedTurns = row.getString(8);
                        if (savedTurns == null) throw status(HttpStatus.FORBIDDEN);
                        var turns = json.readTree(savedTurns);
                        if (turns == null || !turns.isArray() || turns.size() > MAX_TURNS) throw status(HttpStatus.FORBIDDEN);
                        response.set("turns", turns);
                    }
                } catch (IOException malformed) {
                    throw status(HttpStatus.FORBIDDEN);
                }
            }
            return new Historical(response, row.getString(7));
        }, actor, batch, alias(batch), id.toString(), analysisMode);
        if (items.isEmpty()) throw status(HttpStatus.NOT_FOUND);
        model.authorize(actor, batch, false, false);
        Historical report = items.get(0);
        if (scoped) model.authorizeSources(actor, batch, fusionSources(report.sources()), false, analysisMode);
        return report.response();
    }

    private boolean historicalId(String actor, String batch, UUID id) {
        return Boolean.TRUE.equals(pg.queryForObject("""
                SELECT EXISTS (SELECT 1 FROM %s WHERE username=? AND batch_id IN (?,?) AND id=?)
                """.formatted(historyTable), Boolean.class, actor, batch, alias(batch), id.toString()));
    }

    private ObjectNode entry(String id, String batch, String platform, String model, long time, String analysisMode) {
        return json.createObjectNode().put("id", id).put("batchId", batch).put("platformName", platform)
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

    private static String batch(String raw) {
        if (!Catalog.validId(raw)) throw status(HttpStatus.BAD_REQUEST);
        return Workbench.identity(raw);
    }

    private static String alias(String batch) {
        return GovernanceCustody.uuid(batch) == null ? batch : batch.replace("-", "");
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
