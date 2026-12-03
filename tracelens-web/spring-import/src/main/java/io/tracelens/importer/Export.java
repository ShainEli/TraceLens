package io.tracelens.importer;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Semaphore;
import javax.sql.DataSource;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;

@Service
@ConditionalOnExpression("'${TL_EXPORTS:off}' != 'off'")
class Export {
    private static final LinkOption NO_LINKS = LinkOption.NOFOLLOW_LINKS;
    private static final org.slf4j.Logger LOG = LoggerFactory.getLogger(Export.class);
    private static final List<String> MODULES = List.of("windows", "linux", "middleware", "database", "edr");
    private final JdbcTemplate pg;
    private final DataSource connectionPool;
    private final TransactionTemplate tx;
    private final ObjectMapper json;
    private final PilotIdentity identity;
    private final Governance governance;
    private final GovernanceCustody custody;
    private final ExcelExport excel;
    private final BatchPackage bundle;
    private final PackageDatabase data;
    private final Storage storage;
    private final Path artifacts;
    private final Path work;
    private final String module;
    private final String mode;
    private final Semaphore operations = new Semaphore(2, true);

    Export(JdbcTemplate pg, TransactionTemplate tx, ObjectMapper json, PilotIdentity identity,
                 Governance governance, GovernanceCustody custody, ExcelExport excel,
                 BatchPackage bundle, PackageDatabase data, Storage storage,
                 @Value("${TL_PILOT_DATA}") Path work,
                 @Value("${TL_EXPORT_DATA}") Path artifacts,
                 @Value("${TL_IMPORT_MODULE:windows}") String module,
                 @Value("${TL_EXPORTS:off}") String mode) throws IOException {
        if (!MODULES.contains(module) || !List.of("write", "read-only").contains(mode)) {
            throw new IllegalArgumentException("Invalid export pilot");
        }
        this.pg = pg;
        this.connectionPool = java.util.Objects.requireNonNull(pg.getDataSource());
        this.tx = tx;
        this.json = json;
        this.identity = identity;
        this.governance = governance;
        this.custody = custody;
        this.excel = excel;
        this.bundle = bundle;
        this.data = data;
        this.storage = storage;
        this.mode = mode;
        this.module = module;
        this.artifacts = Files.createDirectories(artifacts).toRealPath();
        this.work = work.toAbsolutePath().normalize();
    }

    String mode() { return mode; }

    record Download(UUID id, String batch, Path file, ObjectNode metadata) {}
    private record Request(UUID id, String batch, String kind, String query) {
        String fingerprint() { return batch + "\n" + kind + "\n" + query; }
    }

    ObjectNode create(String username, JsonNode args) {
        requireModule(PilotIdentity.requiredText(args, "module", 20));
        requireWrite();
        String id = batchKey(PilotIdentity.requiredText(args, "batchId", 64));
        String kind = PilotIdentity.requiredText(args, "kind", 12);
        if (!List.of("excel", "package").contains(kind)) throw error(HttpStatus.BAD_REQUEST);
        JsonNode rawQuery = args.path("q");
        if (!rawQuery.isMissingNode() && !rawQuery.isNull() && !rawQuery.isTextual()) throw error(HttpStatus.BAD_REQUEST);
        String q = rawQuery.asText("");
        if (q.length() > 1000 || q.indexOf(0) >= 0 || ("package".equals(kind) && !q.isEmpty())) {
            throw error(HttpStatus.BAD_REQUEST);
        }
        UUID clientId = GovernanceCustody.uuid(PilotIdentity.requiredText(args, "requestId", 36));
        if (clientId == null) throw error(HttpStatus.BAD_REQUEST);
        Request request = new Request(clientId, id, kind, q);
        assertAccess(username, id, true, false);
        cleanupExpired();
        ObjectNode previous = receipt(username, request);
        if (previous != null) return previous;
        reserve();
        Path scratch = null;
        try {
            scratch = Files.createTempDirectory(artifacts, ".build-");
            Path output = scratch.resolve("artifact");
            var source = custody.target(module, id);
            UUID artifactId = UUID.randomUUID();
            ObjectNode response = json.createObjectNode().put("artifactId", artifactId.toString())
                    .put("filename", module + "-" + id + ("excel".equals(kind) ? ".xlsx" : ".zip"))
                    .put("kind", kind).put("module", module).put("batchId", id);
            if ("excel".equals(kind)) {
                Path legacy = source.pg() ? null : source.local().resolve(BatchPackage.database(module));
                var result = excel.write(module, source.pg() ? source.uuid() : null, legacy, q, output);
                if (result.matching() != result.exported()) throw new IOException("Workbook row inventory mismatch");
                response.put("matchedRows", result.matching()).put("exportedRows", result.exported());
                response.set("sheets", json.valueToTree(result.sheets()));
            } else {
                response.set("counts", bundle.write(module, id, source, scratch, output));
            }
            var digest = BatchPackage.digest(output);
            response.put("bytes", digest.size()).put("sha256", digest.sha());
            return tx.execute(status -> {
                lock("export-request:" + username + ":" + request.id());
                assertAccess(username, id, true, true);
                var prior = receipt(username, request);
                if (prior != null) return prior;
                Path destination = artifact(artifactId);
                try {
                    Files.move(output, destination, StandardCopyOption.ATOMIC_MOVE);
                } catch (IOException failure) {
                    throw new UncheckedIOException(failure);
                }
                rollback(() -> Files.deleteIfExists(destination));
                pg.update("""
                        INSERT INTO export_artifacts(artifact_id,request_id,module,batch_key,created_by,fingerprint,metadata)
                        VALUES (?,?,?,?,?,?,?::jsonb)
                        """, artifactId, request.id(), module, id, username, request.fingerprint(), response.toString());
                audit(username, "batch_export_create", id, response.deepCopy().remove(List.of("sheets", "counts"))
                        .put("requestId", request.id().toString()));
                return response;
            });
        } catch (IOException | UncheckedIOException failure) {
            LOG.warn("Could not create {} export for {}/{}", kind, module, id, failure);
            throw error(HttpStatus.UNPROCESSABLE_ENTITY);
        } finally {
            removeScratch(scratch);
            operations.release();
        }
    }

    Download prepareDownload(String username, UUID id) {
        identity.active(username, false);
        cleanupExpired();
        var rows = pg.query("""
                SELECT batch_key, metadata::text FROM export_artifacts
                WHERE artifact_id=? AND module=? AND expires_at>now()
                """, (row, index) -> new Download(id, row.getString(1), artifact(id), parse(row.getString(2))), id, module);
        if (rows.isEmpty()) throw error(HttpStatus.NOT_FOUND);
        var download = rows.get(0);
        assertAccess(username, download.batch(), false, false);
        if (!Files.isRegularFile(download.file(), NO_LINKS)) throw error(HttpStatus.NOT_FOUND);
        try {
            var digest = BatchPackage.digest(download.file());
            if (digest.size() != download.metadata().path("bytes").longValue()
                    || !digest.sha().equals(download.metadata().path("sha256").asText())) {
                throw error(HttpStatus.SERVICE_UNAVAILABLE);
            }
        } catch (IOException failure) {
            throw error(HttpStatus.SERVICE_UNAVAILABLE);
        }
        assertAccess(username, download.batch(), false, false);
        return download;
    }

    void stream(String username, Download download, OutputStream body) throws IOException {
        long sent = 0;
        boolean complete = false;
        try (var input = Files.newInputStream(download.file())) {
            byte[] buffer = new byte[256 * 1024];
            for (int size; (size = input.read(buffer)) != -1;) {
                assertAccess(username, download.batch(), false, false);
                body.write(buffer, 0, size);
                sent += size;
            }
            assertAccess(username, download.batch(), false, false);
            body.flush();
            complete = sent == download.metadata().path("bytes").longValue();
        } finally {
            audit(username, complete ? "batch_export_download" : "batch_export_download_interrupted",
                    download.batch(), json.createObjectNode().put("artifactId", download.id().toString()).put("bytes", sent));
        }
    }

    ObjectNode restore(String username, String requested, InputStream supplied) {
        requireModule(requested);
        requireWrite();
        requireWriter(username, false);
        reserve();
        Path scratch = null;
        try {
            Path temporary = work.resolve(".restore-staging");
            Files.createDirectories(temporary);
            if (!Files.isDirectory(temporary, NO_LINKS)) throw new IOException("Invalid restore directory");
            scratch = Files.createTempDirectory(temporary, "receive-");
            Path received = scratch.resolve("package.zip");
            Storage.Digest archive;
            try (var out = Files.newOutputStream(received, StandardOpenOption.CREATE_NEW)) {
                archive = Storage.copy(supplied, out, BatchPackage.MAX_FILE);
            }
            final BatchPackage.Package restored;
            try {
                restored = bundle.read(module, received, scratch);
            } catch (IOException | IllegalArgumentException failure) {
                LOG.warn("Rejected invalid {} batch package", module, failure);
                throw error(HttpStatus.BAD_REQUEST);
            }
            String pendingKey = Workbench.identity(restored.id());
            return withCustodyLock("restore-custody:" + pendingKey, () -> tx.execute(status -> {
                String key = Workbench.identity(restored.id());
                lock("restore-batch:" + key);
                ensureFree(key, restored.uuid());
                try {
                    if (restored.published()) {
                        data.restore(module, restored.uuid(), restored.directory().resolve("events"), restored.counts());
                        var sourceArchive = restored.directory().resolve("archive.zip");
                        if (storage.restoreArchive(restored.uuid(), restored.archiveKey(), sourceArchive,
                                BatchPackage.digest(sourceArchive))) {
                            rollback(() -> storage.discardRestoreObject(restored.uuid(), restored.archiveKey(), true));
                        }
                        if (restored.originalKey() != null) {
                            var original = restored.directory().resolve("original.upload");
                            if (storage.restoreOriginal(restored.uuid(), restored.originalKey(), original,
                                    BatchPackage.digest(original))) {
                                rollback(() -> storage.discardRestoreObject(restored.uuid(), restored.originalKey(), false));
                            }
                        }
                        restored.metadata().put("importer", "spring");
                    } else {
                        restored.metadata().remove("importer");
                    }
                    requireWriter(username, true);
                    custody.clearReferences(module, key);
                    if (restored.uuid() != null) {
                        pg.update("""
                                INSERT INTO batches(id,module,name,hostname,uploaded_by,status,meta,object_key)
                                VALUES (?,?,?,?,?,?,?::jsonb,?)
                                """, restored.uuid(), module, restored.metadata().path("name").asText(""),
                                restored.metadata().path("hostname").textValue(), username,
                                restored.published() ? "archived" : "ready", restored.metadata().toString(), restored.archiveKey());
                    }
                    if (!restored.published()) {
                        Path destination = moduleRoot(module).resolve(restored.id());
                        Files.createDirectories(destination.getParent());
                        if (!Files.isDirectory(destination.getParent(), NO_LINKS)) throw new IOException("Invalid batch root");
                        ObjectNode metadata = parse(Files.readString(restored.tree().resolve("meta.json")));
                        if (!restored.metadata().equals(metadata)) {
                            json.writeValue(restored.tree().resolve("meta.json").toFile(), restored.metadata());
                        }
                        Files.move(restored.tree(), destination, StandardCopyOption.ATOMIC_MOVE);
                        rollback(() -> Cache.cleanup(destination));
                    }
                } catch (IOException failure) {
                    throw new UncheckedIOException(failure);
                }
                ObjectNode receipt = json.createObjectNode().put("id", restored.id())
                        .put("customerAssignment", "unassigned").put("sha256", archive.sha())
                        .put("storage", restored.published() ? "pg" : "sqlite");
                receipt.set("counts", restored.counts());
                audit(username, "restore_batch_package", key, receipt.deepCopy().remove(List.of("counts")));
                return receipt;
            }));
        } catch (IOException | UncheckedIOException failure) {
            LOG.warn("Could not restore {} batch package", module, failure);
            throw error(HttpStatus.SERVICE_UNAVAILABLE);
        } finally {
            removeScratch(scratch);
            operations.release();
        }
    }

    ObjectNode assignRestored(String username, JsonNode args) {
        requireModule(PilotIdentity.requiredText(args, "module", 20));
        requireWrite();
        String key = batchKey(PilotIdentity.requiredText(args, "batchId", 64));
        JsonNode customer = args.path("customerId");
        if (!customer.isIntegralNumber() || !customer.canConvertToLong() || customer.longValue() <= 0) {
            throw error(HttpStatus.BAD_REQUEST);
        }
        return tx.execute(status -> {
            lock("restore-batch:" + key);
            if (!identity.active(username, true).isAdmin()) throw error(HttpStatus.FORBIDDEN);
            governance.requireVisible(module, key);
            boolean restored = Boolean.TRUE.equals(pg.queryForObject("""
                    SELECT EXISTS(SELECT 1 FROM audit_log WHERE action='restore_batch_package' AND target=? AND detail->>'module'=?)
                    """, Boolean.class, key, module));
            if (!restored) throw error(HttpStatus.NOT_FOUND);
            custody.target(module, key);
            try {
                custody.assignUnclaimed(module, key, customer.longValue());
            } catch (IOException failure) {
                throw new UncheckedIOException(failure);
            }
            rollback(() -> custody.undoNewAssignment(module, key, customer.longValue()));
            var response = json.createObjectNode().put("batchId", key).put("customerId", customer.longValue());
            audit(username, "batch_assign_customer", key, response.deepCopy());
            return response;
        });
    }

    private void ensureFree(String key, UUID id) {
        if (id != null && Boolean.TRUE.equals(pg.queryForObject("""
                SELECT EXISTS(SELECT 1 FROM batches WHERE id=?) OR EXISTS(SELECT 1 FROM batch_events WHERE batch_id=?)
                """, Boolean.class, id, id))) throw error(HttpStatus.CONFLICT);
        if (id != null && Boolean.TRUE.equals(pg.queryForObject("SELECT to_regclass('public.tasks') IS NOT NULL", Boolean.class))
                && Boolean.TRUE.equals(pg.queryForObject("SELECT EXISTS(SELECT 1 FROM tasks WHERE id=? OR batch_id=?)",
                Boolean.class, id, id))) throw error(HttpStatus.CONFLICT);
        if (Boolean.TRUE.equals(pg.queryForObject("""
                SELECT EXISTS(SELECT 1 FROM batch_governance WHERE batch_key=? AND state<>'active')
                """, Boolean.class, key))) throw error(HttpStatus.CONFLICT);
        for (String candidate : MODULES) {
            Path directory = moduleRoot(candidate);
            if (!Files.isDirectory(directory, NO_LINKS)) continue;
            try (var paths = Files.list(directory)) {
                if (paths.anyMatch(path -> key.equals(Workbench.identity(path.getFileName().toString())))) {
                    throw error(HttpStatus.CONFLICT);
                }
            } catch (IOException failure) {
                throw new UncheckedIOException(failure);
            }
        }
    }

    private Path moduleRoot(String value) {
        return work.resolve("data").resolve(switch (value) {
            case "middleware" -> "web";
            case "database" -> "db";
            default -> value;
        });
    }

    private void assertAccess(String username, String batch, boolean write, boolean lock) {
        var actor = write ? requireWriter(username, lock) : identity.active(username, lock);
        if (!identity.scope(actor, module).allows(batch)) throw error(HttpStatus.FORBIDDEN);
        governance.requireVisible(module, batch);
    }

    private PilotIdentity.Actor requireWriter(String username, boolean lock) {
        var actor = identity.active(username, lock);
        if (!actor.isAdmin() && !"responder".equals(actor.role())) throw error(HttpStatus.FORBIDDEN);
        return actor;
    }

    private void requireModule(String requested) {
        if (!module.equals(requested)) throw error(HttpStatus.NOT_FOUND);
    }

    private void requireWrite() {
        if (!"write".equals(mode)) throw error(HttpStatus.SERVICE_UNAVAILABLE);
    }

    private void reserve() {
        if (!operations.tryAcquire()) throw error(HttpStatus.TOO_MANY_REQUESTS);
    }

    private ObjectNode receipt(String actor, Request request) {
        var values = pg.query("""
                SELECT fingerprint,metadata::text FROM export_artifacts WHERE created_by=? AND request_id=? AND expires_at>now()
                """, (row, index) -> {
            if (!request.fingerprint().equals(row.getString(1))) throw error(HttpStatus.CONFLICT);
            ObjectNode artifact = parse(row.getString(2));
            UUID id = UUID.fromString(artifact.path("artifactId").asText());
            if (!Files.isRegularFile(artifact(id), NO_LINKS)) throw error(HttpStatus.SERVICE_UNAVAILABLE);
            return artifact;
        }, actor, request.id());
        return values.isEmpty() ? null : values.get(0);
    }

    private void cleanupExpired() {
        tx.executeWithoutResult(status -> {
            var expired = pg.queryForList("""
                    SELECT artifact_id FROM export_artifacts WHERE expires_at<=now()
                    ORDER BY expires_at LIMIT 64 FOR UPDATE SKIP LOCKED
                    """, UUID.class);
            for (UUID id : expired) {
                try {
                    Files.deleteIfExists(artifact(id));
                    pg.update("DELETE FROM export_artifacts WHERE artifact_id=?", id);
                } catch (IOException error) {
                    LOG.warn("Could not clean expired export {}", id, error);
                }
            }
        });
    }

    private <T> T withCustodyLock(String key, java.util.function.Supplier<T> operation) throws IOException {
        // Hold the session lock across the transaction and its object-store compensation.
        try (var guard = connectionPool.getConnection()) {
            try (var acquire = guard.prepareStatement("SELECT pg_advisory_lock(hashtextextended(?,0))")) {
                acquire.setQueryTimeout(180);
                acquire.setString(1, key);
                acquire.execute();
            }
            try {
                return operation.get();
            } finally {
                try (var release = guard.prepareStatement("SELECT pg_advisory_unlock(hashtextextended(?,0))")) {
                    release.setString(1, key);
                    release.execute();
                } catch (java.sql.SQLException unlockFailure) {
                    guard.abort(Runnable::run);
                    throw unlockFailure;
                }
            }
        } catch (java.sql.SQLException failure) {
            throw new IOException("Restore serialization unavailable", failure);
        }
    }

    private void lock(String key) {
        pg.query("SELECT pg_advisory_xact_lock(hashtextextended(?,0))", rows -> {}, key);
    }

    private Path artifact(UUID id) { return artifacts.resolve(id.toString()); }

    private void audit(String actor, String action, String key, ObjectNode detail) {
        pg.update("INSERT INTO audit_log(username,action,target,detail) VALUES (?,?,?,?::jsonb)",
                actor, action, key, detail.put("module", module).toString());
    }

    private ObjectNode parse(String value) {
        try {
            return (ObjectNode) json.readTree(value);
        } catch (IOException error) {
            throw new UncheckedIOException(error);
        }
    }

    private static String batchKey(String id) {
        if (!id.matches("[A-Za-z0-9-]{1,64}")) throw error(HttpStatus.BAD_REQUEST);
        return Workbench.identity(id);
    }

    private static ResponseStatusException error(HttpStatus status) { return new ResponseStatusException(status); }

    private static void removeScratch(Path path) {
        if (path == null) return;
        try {
            Cache.cleanup(path);
        } catch (IOException error) {
            LOG.warn("Could not clean export scratch directory", error);
        }
    }

    private static void rollback(IoAction action) {
        TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
            @Override
            public void afterCompletion(int result) {
                if (result != STATUS_ROLLED_BACK) return;
                try {
                    action.run();
                } catch (IOException failure) {
                    LOG.error("Export rollback cleanup failed", failure);
                }
            }
        });
    }

    private interface IoAction { void run() throws IOException; }
}
