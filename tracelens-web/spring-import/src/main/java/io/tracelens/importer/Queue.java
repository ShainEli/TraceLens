package io.tracelens.importer;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.DisposableBean;
import org.springframework.beans.factory.InitializingBean;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.core.io.ClassPathResource;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.ConnectionCallback;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.init.ScriptUtils;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;

@Service
@ConditionalOnProperty(name = "TL_UPLOAD_ENABLED", havingValue = "true")
class Queue implements InitializingBean, DisposableBean {
    record Job(UUID id, String module, String owner, String status, String filename, long size, String sha,
               String srcKey, int progress, String message, JsonNode result, String error, UUID batchId) {}

    record Reservation(Job job, boolean created) {}

    record Claim(Job job, UUID attempt) {}

    private static final Logger LOG = LoggerFactory.getLogger(Queue.class);
    private static final String JOB_COLUMNS = "id,module,created_by,status,src_path,spring2_size,spring2_sha256,"
            + "src_key,progress,message,result::text,error,batch_id";
    private static final String MODULE_JOB = "kind='spring2' AND module = ANY(?)";
    private static final String LIVE_ATTEMPT = MODULE_JOB + " AND status='running' AND claimed_by=?"
            + " AND spring2_lease_until > clock_timestamp()";

    private final JdbcTemplate jdbc;
    private final TransactionTemplate transaction;
    private final ObjectMapper json;
    private final BatchImportService importer;
    private final Storage storage;
    private final BatchImportService.Module module;
    private final java.util.Set<BatchImportService.Module> served;
    private final String[] servedKeys;
    private final boolean workerEnabled;
    private final String replica;
    private final int leaseSeconds;
    private final int userLimit;
    private final int receiveSeconds;
    private final Semaphore slots;
    private final ScheduledExecutorService poller;
    private final ScheduledExecutorService heartbeats;
    private final ExecutorService workers;
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private Rules middlewareRules;
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private RiskAutomation riskAutomation;

    Queue(JdbcTemplate jdbc, TransactionTemplate transaction, ObjectMapper json,
                BatchImportService importer, Storage storage,
                @Value("${TL_IMPORT_WORKER_ENABLED:true}") boolean workerEnabled,
                @Value("${TL_IMPORT_REPLICA:spring}") String replica,
                @Value("${TL_IMPORT_LEASE_SECONDS:90}") int leaseSeconds,
                @Value("${TL_IMPORT_USER_LIMIT:2}") int userLimit,
                @Value("${TL_IMPORT_RECEIVING_SECONDS:1800}") int receiveSeconds,
                @Value("${TL_IMPORT_WORKERS:2}") int workers,
                @Value("${TL_IMPORT_MODULE:windows}") String module,
                @Value("${TL_UNIFIED:false}") boolean unified,
                @Value("${TL_UNIFIED_MODULES:}") String unifiedModules) {
        if (leaseSeconds < 3 || userLimit < 1 || receiveSeconds < 1 || workers < 1) {
            throw new IllegalArgumentException("Invalid Import queue limits");
        }
        this.jdbc = jdbc;
        this.transaction = transaction;
        this.json = json;
        this.importer = importer;
        this.storage = storage;
        this.module = parseModule(module);
        this.served = new java.util.LinkedHashSet<>();
        if (unified) {
            for (String entry : (unifiedModules.isBlank() ? module : unifiedModules).split(",")) {
                if (!entry.isBlank()) served.add(parseModule(entry));
            }
            if (served.isEmpty()) throw new IllegalArgumentException("TL_UNIFIED_MODULES must list served modules");
        } else {
            served.add(this.module);
        }
        this.servedKeys = served.stream().map(candidate -> candidate.key).toArray(String[]::new);
        this.workerEnabled = workerEnabled;
        this.replica = replica + ":" + UUID.randomUUID();
        this.leaseSeconds = leaseSeconds;
        this.userLimit = userLimit;
        this.receiveSeconds = receiveSeconds;
        this.slots = new Semaphore(workers);
        this.poller = Executors.newSingleThreadScheduledExecutor();
        this.heartbeats = Executors.newScheduledThreadPool(workers);
        this.workers = Executors.newFixedThreadPool(workers);
    }

    BatchImportService.Module module() {
        return module;
    }

    private static BatchImportService.Module parseModule(String module) {
        return switch (module) {
            case "windows" -> BatchImportService.Module.WINDOWS;
            case "linux" -> BatchImportService.Module.LINUX;
            case "middleware" -> BatchImportService.Module.MIDDLEWARE;
            case "database" -> BatchImportService.Module.DATABASE;
            case "edr" -> BatchImportService.Module.EDR;
            default -> throw new IllegalArgumentException("TL_IMPORT_MODULE must be windows, linux, middleware, database or edr");
        };
    }

    boolean serves(String moduleKey) {
        return served.stream().anyMatch(candidate -> candidate.key.equals(moduleKey));
    }

    String[] servedKeys() {
        return servedKeys.clone();
    }

    @Override
    public void afterPropertiesSet() {
        transaction.executeWithoutResult(status -> jdbc.execute((ConnectionCallback<Void>) connection -> {
            try (var lock = connection.createStatement()) {
                lock.execute("SELECT pg_advisory_xact_lock(73291002)");
                ScriptUtils.executeSqlScript(connection, new ClassPathResource("import-schema.sql"));
            }
            return null;
        }));
        if (workerEnabled) poller.scheduleWithFixedDelay(this::poll, 0, 1, TimeUnit.SECONDS);
    }

    @Override
    public void destroy() {
        poller.shutdownNow();
        workers.shutdownNow();
        heartbeats.shutdownNow();
    }

    Reservation reserve(String moduleKey, String owner, String key, String filename, long size, String sha) {
        BatchImportService.Module uploadModule = parseModule(moduleKey);
        if (!served.contains(uploadModule)) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Upload module not served by this deployment");
        }
        return transaction.execute(status -> {
            UUID id = UUID.randomUUID();
            var inserted = jdbc.query("""
                    INSERT INTO tasks(id,kind,module,status,message,created_by,src_path,src_key,
                                      spring2_request_key,spring2_size,spring2_sha256)
                    VALUES (?,'spring2',?,'receiving','正在接收上传原件',?,?,?,?,?,?)
                    ON CONFLICT (module,created_by,spring2_request_key) WHERE kind='spring2' DO NOTHING
                    RETURNING """ + " " + JOB_COLUMNS, this::readJob,
                    id, uploadModule.key, owner, filename, Storage.rawKey(id), key, size, sha);
            if (!inserted.isEmpty()) {
                if (middlewareRules != null && uploadModule == BatchImportService.Module.MIDDLEWARE) {
                    jdbc.update("UPDATE tasks SET spring2_rule_snapshot=? WHERE id=?", middlewareRules.snapshot(), id);
                }
                return new Reservation(inserted.get(0), true);
            }
            Job existing = jdbc.queryForObject("SELECT " + JOB_COLUMNS + " FROM tasks WHERE kind='spring2' AND module=?"
                    + " AND created_by=? AND spring2_request_key=?", this::readJob, uploadModule.key, owner, key);
            if (!existing.filename().equals(filename) || existing.size() != size || !existing.sha().equals(sha)) {
                throw new ResponseStatusException(HttpStatus.CONFLICT, "Idempotency key already in use");
            }
            return new Reservation(existing, false);
        });
    }

    Job ready(UUID id) {
        return jdbc.query("""
                UPDATE tasks SET status='pending', message='上传完成，等待处理'
                WHERE id=? AND status='receiving' AND """ + " " + MODULE_JOB + " RETURNING " + JOB_COLUMNS,
                this::readJob, id, (Object) servedKeys).stream().findFirst()
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.CONFLICT, "Upload reservation closed"));
    }

    void rejectReceiving(UUID id) {
        rejectReceiving(id, "UPLOAD_STORAGE_FAILED");
    }

    void rejectReceiving(UUID id, String reason) {
        String message = switch (reason) {
            case "UPLOAD_STORAGE_FAILED" -> "上传原件保存失败";
            case "UPLOAD_AUTH_REVOKED" -> "上传权限已撤销";
            default -> throw new IllegalArgumentException("Invalid upload failure reason");
        };
        jdbc.update("""
                UPDATE tasks SET status='failed', message=?, error=?,
                  finished_at=clock_timestamp() WHERE id=? AND status='receiving' AND """ + " " + MODULE_JOB,
                message, reason, id, (Object) servedKeys);
    }

    Optional<Job> status(UUID id) {
        return jdbc.query("SELECT " + JOB_COLUMNS + " FROM tasks WHERE id=? AND " + MODULE_JOB,
                this::readJob, id, (Object) servedKeys).stream().findFirst();
    }

    Optional<Claim> claim() {
        return transaction.execute(status -> {
            // A short DB-wide lock makes the per-owner running count atomic across replicas.
            jdbc.query("SELECT pg_advisory_xact_lock(73291003)", rs -> {});
            UUID attempt = UUID.randomUUID();
            return jdbc.query("""
                    UPDATE tasks SET status='running', progress=0, message='排队完成，开始处理',
                      claimed_by=?, claimed_at=clock_timestamp(), spring2_replica=?,
                      spring2_attempt_count=spring2_attempt_count + 1,
                      spring2_lease_until=clock_timestamp() + (? * interval '1 second')
                    WHERE id=(
                      SELECT pending.id FROM tasks pending
                      WHERE pending.kind='spring2' AND pending.module = ANY(?) AND pending.status='pending'
                       AND (SELECT count(*) FROM tasks running WHERE running.kind='spring2'
                            AND running.module=pending.module AND running.status='running'
                            AND running.created_by=pending.created_by) < ?
                      ORDER BY pending.created_at, pending.id LIMIT 1 FOR UPDATE SKIP LOCKED
                    ) RETURNING """ + " " + JOB_COLUMNS, this::readJob,
                    attempt.toString(), replica, leaseSeconds, servedKeys, userLimit).stream().findFirst()
                    .map(job -> new Claim(job, attempt));
        });
    }

    boolean renew(Claim claim) {
        return jdbc.update("""
                UPDATE tasks SET claimed_at=clock_timestamp(),
                  spring2_lease_until=clock_timestamp() + (? * interval '1 second')
                WHERE id=? AND """ + " " + LIVE_ATTEMPT,
                leaseSeconds, claim.job().id(), servedKeys, claim.attempt().toString()) > 0;
    }

    void reap() {
        jdbc.update("""
                WITH expired AS (
                    SELECT id FROM tasks WHERE kind='spring2' AND module = ANY(?) AND status='running'
                      AND spring2_lease_until <= clock_timestamp() FOR UPDATE SKIP LOCKED
                ) UPDATE tasks SET status='pending',progress=0,claimed_by=NULL,claimed_at=NULL,
                    spring2_lease_until=NULL,spring2_replica=NULL,message='执行副本失联，重新排队'
                  WHERE id IN (SELECT id FROM expired)
                """, (Object) servedKeys);
        jdbc.update("""
                UPDATE tasks SET status='failed', message='接收上传超时', error='UPLOAD_RECEIVE_TIMEOUT',
                  finished_at=clock_timestamp()
                WHERE kind='spring2' AND module = ANY(?) AND status='receiving'
                  AND created_at <= clock_timestamp() - (? * interval '1 second')
                """, servedKeys, receiveSeconds);
    }

    private Job readJob(ResultSet row, int index) throws SQLException {
        String result = row.getString(11);
        try {
            return new Job(row.getObject(1, UUID.class), row.getString(2), row.getString(3), row.getString(4),
                    row.getString(5), row.getLong(6), row.getString(7), row.getString(8), row.getInt(9),
                    row.getString(10), result == null ? null : json.readTree(result), row.getString(12),
                    row.getObject(13, UUID.class));
        } catch (com.fasterxml.jackson.core.JsonProcessingException error) {
            throw new SQLException("Invalid task result", error);
        }
    }

    private void poll() {
        try {
            reap();
            while (slots.tryAcquire()) {
                boolean submitted = false;
                try {
                    var next = claim();
                    if (next.isEmpty()) return;
                    workers.submit(() -> work(next.get()));
                    submitted = true;
                } finally {
                    if (!submitted) slots.release();
                }
            }
        } catch (RuntimeException error) {
            LOG.warn("Import queue poll failed ({})", error.getClass().getSimpleName());
        }
    }

    private void work(Claim claim) {
        UUID id = claim.job().id();
        Thread worker = Thread.currentThread();
        try {
            long heartbeatEvery = leaseSeconds / 3L;
            var active = new AtomicBoolean(true);
            var heartbeat = heartbeats.scheduleWithFixedDelay(() -> {
                try {
                    if (!renew(claim)) {
                        synchronized (active) {
                            if (active.get()) worker.interrupt();
                        }
                    }
                } catch (RuntimeException error) {
                    LOG.warn("Import heartbeat failed for {} ({})", id, error.getClass().getSimpleName());
                }
            }, heartbeatEvery, heartbeatEvery, TimeUnit.SECONDS);
            try (var input = storage.materialize(claim.job(), claim.attempt())) {
                var jobModule = parseModule(claim.job().module());
                if (!served.contains(jobModule)) throw new IllegalStateException("Claimed module is no longer served");
                importer.runImport(jobModule, id, claim.attempt(), input.path(), storage);
                if (riskAutomation != null) riskAutomation.afterUpload(jobModule.key, id, claim.job().owner());
            } catch (InterruptedException error) {
                worker.interrupt();
            } catch (Exception error) {
                String reason = error instanceof ParserRunner.Failure ? error.getMessage() : "IMPORT_FAILED";
                fail(claim, reason);
                LOG.warn("Import import {} ended with {} ({})", id, reason, error.getClass().getSimpleName());
            } finally {
                synchronized (active) {
                    active.set(false);
                }
                heartbeat.cancel(false);
            }
        } finally {
            slots.release();
        }
    }

    void fail(Claim claim, String reason) {
        UUID id = claim.job().id();
        String label = parseModule(claim.job().module()).label;
        try {
            transaction.executeWithoutResult(status -> {
                boolean ownsUnpublished = jdbc.query("SELECT id FROM tasks WHERE id=? AND " + LIVE_ATTEMPT
                                + " AND NOT EXISTS (SELECT 1 FROM batches WHERE batches.id=tasks.id) FOR UPDATE",
                        (row, index) -> row.getObject(1, UUID.class), id, servedKeys, claim.attempt().toString()).size() == 1;
                if (!ownsUnpublished) return;
                try {
                    storage.removeArchive(id);
                } catch (java.io.IOException error) {
                    throw new java.io.UncheckedIOException(error);
                }
                jdbc.update("""
                        UPDATE tasks SET status='failed', message=?, error=?,
                          finished_at=clock_timestamp(), spring2_lease_until=NULL WHERE id=?
                        """, label + " 导入失败", reason, id);
            });
        } catch (RuntimeException error) {
            LOG.warn("Import failure state could not be written for {} ({})", id, error.getClass().getSimpleName());
        }
    }
}
