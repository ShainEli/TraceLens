package io.tracelens.importer;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.Executors;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;

import static io.tracelens.importer.BatchImportService.Module.DATABASE;
import static io.tracelens.importer.BatchImportService.Module.EDR;
import static io.tracelens.importer.BatchImportService.Module.LINUX;
import static io.tracelens.importer.BatchImportService.Module.MIDDLEWARE;
import static io.tracelens.importer.BatchImportService.Module.WINDOWS;
import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

@EnabledIfEnvironmentVariable(named = "TL_IMPORT_TEST_JDBC", matches = ".+")
class QueueDatabaseTest {
    @TempDir Path root;
    private final ObjectMapper json = new ObjectMapper();
    private final String schema = "spring2_test_" + UUID.randomUUID().toString().replace("-", "");
    private JdbcTemplate admin;
    private JdbcTemplate db;
    private TransactionTemplate tx;
    private BatchImportService importer;
    private Storage storage;
    private Queue replicaA;
    private Queue replicaB;
    private Queue linux;
    private Queue middleware;
    private Queue database;
    private Queue edr;

    @BeforeEach void start() throws Exception {
        var adminSource = dataSource();
        admin = new JdbcTemplate(adminSource);
        admin.execute("CREATE SCHEMA " + schema);
        var isolated = dataSource();
        isolated.setSchema(schema);
        new PilotSchema(isolated).afterPropertiesSet();
        db = new JdbcTemplate(isolated);
        tx = new TransactionTemplate(new DataSourceTransactionManager(isolated));
        importer = new BatchImportService(db, tx, json, root, System.getenv("TL_IMPORT_TEST_PARSER"));
        storage = mock(Storage.class);
        replicaA = replica("replica-a", "windows");
        replicaB = replica("replica-b", "windows");
    }

    @AfterEach void clean() {
        if (replicaA != null) replicaA.destroy();
        if (replicaB != null) replicaB.destroy();
        if (linux != null) linux.destroy();
        if (middleware != null) middleware.destroy();
        if (database != null) database.destroy();
        if (edr != null) edr.destroy();
        if (admin != null) admin.execute("DROP SCHEMA IF EXISTS " + schema + " CASCADE");
    }

    private DriverManagerDataSource dataSource() {
        return new DriverManagerDataSource(System.getenv("TL_IMPORT_TEST_JDBC"),
                System.getenv("SPRING_DATASOURCE_USERNAME"), System.getenv("SPRING_DATASOURCE_PASSWORD"));
    }

    private Queue replica(String name, String module) {
        var queue = new Queue(db, tx, json, importer, storage, false, name, 90, 1, 1800, 2, module, false, "");
        queue.afterPropertiesSet();
        return queue;
    }

    @Test void reservationAndOwnerCapAreAtomicAcrossReplicas() throws Exception {
        var reservations = concurrently(() -> replicaA.reserve("windows", "alice", "retry", "RDP.json", 30, "hash"),
                () -> replicaB.reserve("windows", "alice", "retry", "RDP.json", 30, "hash"));
        UUID id = reservations.get(0).job().id();
        assertEquals(id, reservations.get(1).job().id());
        assertNotEquals(reservations.get(0).created(), reservations.get(1).created());
        assertTrue(replicaA.claim().isEmpty());
        assertEquals(409, assertThrows(ResponseStatusException.class,
                () -> replicaB.reserve("windows", "alice", "retry", "RDP.json", 31, "other")).getStatusCode().value());
        replicaA.ready(id);
        replicaA.rejectReceiving(id, "UPLOAD_AUTH_REVOKED");
        assertEquals("pending", replicaA.status(id).orElseThrow().status());
        var second = replicaA.reserve("windows", "alice", "another", "RDP.json", 30, "hash").job();
        replicaA.ready(second.id());
        var claims = concurrently(replicaA::claim, replicaB::claim).stream().flatMap(Optional::stream).toList();
        assertEquals(1, claims.size());
        var third = replicaB.reserve("windows", "bob", "retry", "RDP.json", 30, "hash").job();
        replicaB.ready(third.id());
        assertEquals(third.id(), replicaA.claim().orElseThrow().job().id());
        assertEquals("pending", replicaA.status(second.id()).orElseThrow().status());
    }

    @Test void expiredClaimCannotFailPublishOrRenewAfterTakeover() throws Exception {
        var item = replicaA.reserve("windows", "alice", "retry", "RDP.json", 30, "hash").job();
        replicaA.ready(item.id());
        var previous = replicaA.claim().orElseThrow();
        assertTrue(replicaB.renew(previous));
        expire(item.id());
        assertFalse(replicaA.renew(previous));
        replicaB.reap();
        var current = replicaB.claim().orElseThrow();
        assertNotEquals(previous.attempt(), current.attempt());
        replicaA.fail(previous, "IMPORT_FAILED");
        verifyNoInteractions(storage);
        assertThrows(ResponseStatusException.class,
                () -> importer.runImport(WINDOWS, item.id(), previous.attempt(), root.resolve("unused"), storage));
        assertEquals("running", replicaA.status(item.id()).orElseThrow().status());
        replicaB.fail(current, "TEST_ERROR");
        verify(storage).removeArchive(item.id());
        assertEquals("failed", replicaA.status(item.id()).orElseThrow().status());
        assertEquals("TEST_ERROR", replicaA.status(item.id()).orElseThrow().error());
    }

    @Test void takeoverReconcilesArchiveAndPublishesOnce() throws Exception {
        String parser = System.getenv("TL_IMPORT_TEST_PARSER");
        assumeTrue(parser != null && Files.isRegularFile(Path.of(parser)));
        Path source = root.resolve("RDP.json");
        Files.writeString(source, "{\"RDP\":[{\"IP\":\"192.0.2.4\"}]}");
        var item = replicaA.reserve("windows", "alice", "retry", "RDP.json", Files.size(source), "hash").job();
        var id = item.id();
        replicaA.ready(id);
        var previous = replicaA.claim().orElseThrow();
        expire(id);
        replicaB.reap();
        var current = replicaB.claim().orElseThrow();
        doAnswer(call -> {
            Path artifacts = call.getArgument(1);
            assertEquals(id.toString(), Files.readString(artifacts.resolve(".import-task")));
            assertEquals(1, json.readTree(artifacts.resolve("meta.json").toFile()).path("totalEvents").asInt());
            return null;
        }).when(storage).archive(eq(id), any());
        importer.runImport(WINDOWS, id, current.attempt(), source, storage);
        replicaA.fail(previous, "IMPORT_FAILED");
        var ordered = inOrder(storage);
        ordered.verify(storage).removeArchive(id);
        ordered.verify(storage).archive(eq(id), any());
        ordered.verifyNoMoreInteractions();
        assertEquals("done", replicaA.status(id).orElseThrow().status());
        assertEquals(Storage.batchKey(id), db.queryForObject("SELECT object_key FROM batches WHERE id=?", String.class, id));
        assertEquals(1L, db.queryForObject("SELECT count(*) FROM ev_windows WHERE batch_id=?", Long.class, id));
        assertEquals(1L, db.queryForObject("SELECT count(*) FROM audit_log WHERE username='alice'", Long.class));
        assertEquals(id.toString(), db.queryForObject("SELECT detail->>'taskId' FROM audit_log", String.class));
        assertFalse(Files.exists(root.resolve("data/windows").resolve(id.toString())));
        assertThrows(ResponseStatusException.class, () -> importer.runImport(WINDOWS, id, current.attempt(), source, storage));
    }

    @Test void separatesModuleReservationsAndClaimsOnSharedDatabase() throws Exception {
        db.execute("CREATE UNIQUE INDEX idx_tasks_spring2_request ON tasks (created_by,spring2_request_key) "
                + "WHERE kind='spring2'");
        UUID windowsId = replicaA.reserve("windows", "alice", "retry", "RDP.json", 30, "hash").job().id();
        linux = replica("linux", "linux");
        UUID linuxId = linux.reserve("linux", "alice", "retry", "result.linux", 40, "other").job().id();
        assertNotEquals(windowsId, linuxId);
        assertEquals(windowsId, replicaB.reserve("windows", "alice", "retry", "RDP.json", 30, "hash").job().id());
        assertEquals(linuxId, linux.reserve("linux", "alice", "retry", "result.linux", 40, "other").job().id());
        assertTrue(linux.status(windowsId).isEmpty());
        assertTrue(replicaA.status(linuxId).isEmpty());
        linux.rejectReceiving(windowsId);
        assertThrows(ResponseStatusException.class, () -> linux.ready(windowsId));
        replicaA.ready(windowsId);
        assertTrue(linux.claim().isEmpty());
        linux.ready(linuxId);
        var windowsClaim = replicaB.claim().orElseThrow();
        var linuxClaim = linux.claim().orElseThrow();
        assertEquals(windowsId, windowsClaim.job().id());
        assertEquals(linuxId, linuxClaim.job().id());
        assertFalse(linux.renew(windowsClaim));
        linux.fail(windowsClaim, "TEST_ERROR");
        verifyNoInteractions(storage);
        assertThrows(ResponseStatusException.class,
                () -> importer.runImport(LINUX, windowsId, windowsClaim.attempt(), root.resolve("unused"), storage));
        expire(windowsId);
        linux.reap();
        assertEquals("running", replicaA.status(windowsId).orElseThrow().status());
        replicaA.reap();
        assertEquals("pending", replicaA.status(windowsId).orElseThrow().status());
        assertEquals("running", linux.status(linuxId).orElseThrow().status());
    }

    @Test void linuxPublishesThroughItsOwnParserAndPartition() throws Exception {
        String parser = System.getenv("TL_IMPORT_TEST_PARSER");
        assumeTrue(parser != null && Files.isRegularFile(Path.of(parser)));
        linux = replica("linux", "linux");
        Path source = root.resolve("result.linux");
        Files.writeString(source, """
                {"HostInfo":[{"type":"Hostname","content":"lab-linux"}],
                 "UserLoginInfo":[{"hostname":"lab-linux","type":"publickey","user":"analyst",
                 "path":"192.0.2.1","time":"2026-10-13T02:00:00Z","content":"SSH Login: Accepted"}]}
                """);
        var id = linux.reserve("linux", "alice", "retry", "result.linux", Files.size(source), "hash").job().id();
        linux.ready(id);
        var claim = linux.claim().orElseThrow();
        doAnswer(call -> {
            Path artifacts = call.getArgument(1);
            assertTrue(Files.isRegularFile(artifacts.resolve("linux.ndjson")));
            assertEquals("linux", json.readTree(artifacts.resolve("meta.json").toFile()).path("module").asText());
            return null;
        }).when(storage).archive(eq(id), any());
        importer.runImport(LINUX, id, claim.attempt(), source, storage);
        assertEquals("done", linux.status(id).orElseThrow().status());
        assertEquals(Storage.batchKey(id), db.queryForObject(
                "SELECT object_key FROM batches WHERE id=? AND module='linux'", String.class, id));
        assertEquals(2L, db.queryForObject("SELECT count(*) FROM ev_linux WHERE batch_id=?", Long.class, id));
        assertEquals(0L, db.queryForObject("SELECT count(*) FROM ev_windows WHERE batch_id=?", Long.class, id));
        assertEquals("linux", db.queryForObject("SELECT target FROM audit_log WHERE detail->>'taskId'=?",
                String.class, id.toString()));
        verify(storage).archive(eq(id), any());
    }

    @Test void middlewarePublishesBothStreamsAndTheirSummedReadiness() throws Exception {
        Path source = middlewarePackage();
        var claim = middlewareClaim(source);
        UUID id = claim.job().id();
        doAnswer(call -> {
            Path artifacts = call.getArgument(1);
            assertTrue(Files.isRegularFile(artifacts.resolve("access.ndjson")));
            assertTrue(Files.isRegularFile(artifacts.resolve("errors.ndjson")));
            assertEquals("builtin-v1", json.readTree(artifacts.resolve("meta.json").toFile()).path("ruleset").asText());
            return null;
        }).when(storage).archive(eq(id), any());
        importer.runImport(MIDDLEWARE, id, claim.attempt(), source, storage);

        var job = middleware.status(id).orElseThrow();
        assertEquals("done", job.status());
        assertEquals(1, job.result().path("totalLogs").asInt());
        assertEquals(1, job.result().path("totalErrors").asInt());
        assertEquals(2L, db.queryForObject("""
                SELECT rows FROM batch_events WHERE batch_id=? AND module='middleware' AND status='ready'
                """, Long.class, id));
        assertEquals(Storage.batchKey(id), db.queryForObject("SELECT object_key FROM batches WHERE id=?",
                String.class, id));
        assertEquals("evidence/site/access.log", db.queryForObject("SELECT source_path FROM ev_middleware WHERE batch_id=?",
                String.class, id));
        assertEquals("evidence/site/error.log", db.queryForObject("SELECT source_path FROM ev_middleware_errors WHERE batch_id=?",
                String.class, id));
        verify(storage).archive(eq(id), any());
    }

    @Test void middlewareErrorStreamFailureRollsBackBothPartitionsBeforeArchive() throws Exception {
        Path source = middlewarePackage();
        var claim = middlewareClaim(source);
        UUID id = claim.job().id();
        db.execute("ALTER TABLE ev_middleware_errors ADD CONSTRAINT reject_test_error_stream CHECK (false)");

        assertThrows(RuntimeException.class, () -> importer.runImport(MIDDLEWARE, id, claim.attempt(), source, storage));
        verifyNoInteractions(storage);
        middleware.fail(claim, "IMPORT_FAILED");
        verify(storage).removeArchive(id);
        assertUnpublished(middleware, id, "ev_middleware", "ev_middleware_errors");
    }

    @Test void middlewareDeferredCommitFailureReconcilesAlreadyWrittenArchive() throws Exception {
        Path source = middlewarePackage();
        var claim = middlewareClaim(source);
        UUID id = claim.job().id();
        db.execute("""
                CREATE FUNCTION reject_test_middleware_commit() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN RAISE EXCEPTION 'test middleware commit rejection'; END;
                $$
                """);
        db.execute("""
                CREATE CONSTRAINT TRIGGER reject_test_middleware_commit AFTER INSERT ON batch_events
                DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION reject_test_middleware_commit()
                """);

        assertThrows(RuntimeException.class, () -> importer.runImport(MIDDLEWARE, id, claim.attempt(), source, storage));
        verify(storage, never()).removeArchive(id);
        middleware.fail(claim, "IMPORT_FAILED");
        var ordered = inOrder(storage);
        ordered.verify(storage).archive(eq(id), any());
        ordered.verify(storage).removeArchive(id);
        assertUnpublished(middleware, id, "ev_middleware", "ev_middleware_errors");
    }

    @Test void databasePublishesReportAndRowEvidenceInOneArchive() throws Exception {
        String parser = System.getenv("TL_IMPORT_TEST_PARSER");
        assumeTrue(parser != null && Files.isRegularFile(Path.of(parser)));
        Path source = root.resolve("database.zip");
        try (var zip = new ZipOutputStream(Files.newOutputStream(source))) {
            zip.putNextEntry(new ZipEntry("oracle/listener.log"));
            zip.write(("24-OCT-2026 19:00:00 * (CONNECT_DATA=(SERVICE_NAME=inventory)"
                    + "(CID=(PROGRAM=inventory-client)(HOST=workstation)(USER=analyst))) * "
                    + "(ADDRESS=(PROTOCOL=tcp)(HOST=192.0.2.10)(PORT=44312)) * establish * inventory * 0\r\n")
                    .getBytes(StandardCharsets.UTF_8));
            zip.closeEntry();
        }
        var claim = databaseClaim(source);
        UUID id = claim.job().id();
        doAnswer(call -> {
            Path artifacts = call.getArgument(1);
            var report = json.readTree(artifacts.resolve("meta.json").toFile()).path("files");
            assertEquals("evidence/oracle/listener.log", report.get(0).path("source_path").asText());
            assertTrue(Files.isRegularFile(artifacts.resolve("evidence/oracle/listener.log")));
            return null;
        }).when(storage).archive(eq(id), any());

        importer.runImport(DATABASE, id, claim.attempt(), source, storage);
        assertEquals("done", database.status(id).orElseThrow().status());
        assertEquals(1L, db.queryForObject("SELECT rows FROM batch_events WHERE batch_id=? AND module='database' AND status='ready'",
                Long.class, id));
        assertEquals("evidence/oracle/listener.log", db.queryForObject("SELECT source_path FROM ev_database WHERE batch_id=?",
                String.class, id));
        assertEquals(Storage.batchKey(id), db.queryForObject("SELECT object_key FROM batches WHERE id=?",
                String.class, id));
        verify(storage).archive(eq(id), any());
    }

    @Test void databaseRejectsFileReportOutsideListedEvidence() throws Exception {
        Path source = Files.writeString(root.resolve("database.zip"), "synthetic parser fixture");
        var claim = databaseClaim(source);
        UUID id = claim.job().id();
        try (var parser = mockStatic(ParserRunner.class)) {
            parser.when(() -> ParserRunner.run(any(), eq(DATABASE), eq(source), any(), eq(json), any(), anyInt()))
                    .thenAnswer(call -> {
                        Path artifacts = call.getArgument(3);
                        Files.createDirectories(artifacts);
                        Files.createFile(artifacts.resolve("database.ndjson"));
                        Files.writeString(artifacts.resolve("manifest.json"), """
                                {"schemaVersion":1,"module":"database","eventsFile":"database.ndjson","totalEvents":0,
                                 "evidenceFiles":[],"files":[{"source_path":"evidence/absent.txt"}]}
                                """);
                        return null;
                    });
            var error = assertThrows(UncheckedIOException.class,
                    () -> importer.runImport(DATABASE, id, claim.attempt(), source, storage));
            assertEquals("Unlisted database file report evidence", error.getCause().getMessage());
        }
        verifyNoInteractions(storage);
        database.fail(claim, "IMPORT_FAILED");
        verify(storage).removeArchive(id);
        assertUnpublished(database, id, "ev_database");
    }

    @Test void edrPublishesDefinitionsAndRowEvidenceTogether() throws Exception {
        String parser = System.getenv("TL_IMPORT_TEST_PARSER");
        assumeTrue(parser != null && Files.isRegularFile(Path.of(parser)));
        Path source = Files.writeString(root.resolve("inventory.json"), """
                {"commands":[{"hash":"cmd-a","cmd_line":"inventory --list"},{"hash":"cmd-b","cmd_line":null}],
                 "inventory":[{"owner":"分析员","active":true,"score":1.5}]}
                """);
        var claim = edrClaim(source);
        UUID id = claim.job().id();
        doAnswer(call -> {
            Path artifacts = call.getArgument(1);
            var manifest = json.readTree(artifacts.resolve("meta.json").toFile());
            assertEquals(2, manifest.path("tables").size());
            assertArrayEquals(Files.readAllBytes(source), Files.readAllBytes(artifacts.resolve("evidence/inventory.json")));
            return null;
        }).when(storage).archive(eq(id), any());

        importer.runImport(EDR, id, claim.attempt(), source, storage);
        assertEquals("done", edr.status(id).orElseThrow().status());
        assertEquals(3L, db.queryForObject("SELECT rows FROM batch_events WHERE batch_id=? AND module='edr' AND status='ready'",
                Long.class, id));
        assertEquals(2L, db.queryForObject("SELECT count(*) FROM ev_edr_tables WHERE batch_id=?", Long.class, id));
        assertEquals(3L, db.queryForObject("SELECT count(*) FROM ev_edr_rows WHERE batch_id=? AND source_path='evidence/inventory.json'",
                Long.class, id));
        assertEquals(Storage.batchKey(id), db.queryForObject("SELECT object_key FROM batches WHERE id=?",
                String.class, id));
        verify(storage).archive(eq(id), any());
    }

    @Test void edrRejectsUnlistedRowEvidenceAndRollsBackDefinitions() throws Exception {
        Path source = Files.writeString(root.resolve("inventory.json"), "synthetic parser fixture");
        var claim = edrClaim(source);
        UUID id = claim.job().id();
        try (var parser = mockStatic(ParserRunner.class)) {
            parser.when(() -> ParserRunner.run(any(), eq(EDR), eq(source), any(), eq(json), any(), anyInt()))
                    .thenAnswer(call -> {
                        Path artifacts = call.getArgument(3);
                        Files.createDirectories(artifacts.resolve("evidence"));
                        Files.copy(source, artifacts.resolve("evidence/inventory.json"));
                        Files.writeString(artifacts.resolve("edr.ndjson"), """
                                {"table":"inventory","source_path":"evidence/absent.json","values":[1]}
                                """);
                        Files.writeString(artifacts.resolve("manifest.json"), """
                                {"schemaVersion":1,"module":"edr","eventsFile":"edr.ndjson","totalRows":1,
                                 "name":"inventory.json","timeRange":[0,0],"evidenceFiles":["evidence/inventory.json"],
                                 "files":[{"source_path":"evidence/inventory.json"}],
                                 "tables":[{"table":"inventory","rows":1,"columns":[{"name":"id","type":"INTEGER"}]}]}
                                """);
                        return null;
                    });
            var error = assertThrows(UncheckedIOException.class,
                    () -> importer.runImport(EDR, id, claim.attempt(), source, storage));
            assertEquals("Invalid EDR table, source, or row width", error.getCause().getMessage());
        }
        verifyNoInteractions(storage);
        edr.fail(claim, "IMPORT_FAILED");
        verify(storage).removeArchive(id);
        assertUnpublished(edr, id, "ev_edr_rows");
        assertEquals(0L, db.queryForObject("SELECT count(*) FROM ev_edr_tables WHERE batch_id=?", Long.class, id));
    }

    private Path middlewarePackage() throws IOException {
        String parser = System.getenv("TL_IMPORT_TEST_PARSER");
        assumeTrue(parser != null && Files.isRegularFile(Path.of(parser)));
        Path source = root.resolve("sites.zip");
        try (var zip = new ZipOutputStream(Files.newOutputStream(source))) {
            zip.putNextEntry(new ZipEntry("site/access.log"));
            zip.write(("192.0.2.10 - - [13/Oct/2026:02:00:00 +0000] "
                    + "\"GET /目录 HTTP/1.1\" 200 12 \"-\" \"example agent\"\n").getBytes(StandardCharsets.UTF_8));
            zip.closeEntry();
            zip.putNextEntry(new ZipEntry("site/error.log"));
            zip.write("startup\n[client 198.51.100.2:443] file unavailable\n".getBytes(StandardCharsets.UTF_8));
            zip.closeEntry();
        }
        return source;
    }

    private Queue.Claim middlewareClaim(Path source) throws IOException {
        middleware = replica("middleware", "middleware");
        UUID id = middleware.reserve("middleware", "alice", "retry", "sites.zip", Files.size(source), "hash").job().id();
        middleware.ready(id);
        return middleware.claim().orElseThrow();
    }

    private Queue.Claim databaseClaim(Path source) throws IOException {
        database = replica("database", "database");
        UUID id = database.reserve("database", "alice", "retry", "database.zip", Files.size(source), "hash").job().id();
        database.ready(id);
        return database.claim().orElseThrow();
    }

    private Queue.Claim edrClaim(Path source) throws IOException {
        edr = replica("edr", "edr");
        UUID id = edr.reserve("edr", "alice", "retry", "inventory.json", Files.size(source), "hash").job().id();
        edr.ready(id);
        return edr.claim().orElseThrow();
    }

    private void assertUnpublished(Queue queue, UUID id, String... tables) throws IOException {
        assertEquals("failed", queue.status(id).orElseThrow().status());
        assertEquals(0L, db.queryForObject("SELECT count(*) FROM batches WHERE id=?", Long.class, id));
        assertEquals(0L, db.queryForObject("SELECT count(*) FROM batch_events WHERE batch_id=?", Long.class, id));
        assertEquals(0L, db.queryForObject("SELECT count(*) FROM audit_log WHERE detail->>'taskId'=?", Long.class, id.toString()));
        String suffix = id.toString().replace('-', '_');
        for (String table : tables) {
            assertNull(db.queryForObject("SELECT to_regclass(?)::text", String.class, table + "_" + suffix));
        }
        try (var paths = Files.list(root)) {
            assertFalse(paths.anyMatch(path -> path.getFileName().toString().startsWith("parse-")));
        }
    }

    private void expire(UUID id) {
        db.update("UPDATE tasks SET spring2_lease_until=now() - interval '1 second' WHERE id=?", id);
    }

    private static <T> List<T> concurrently(Callable<T> first, Callable<T> second) throws Exception {
        var executor = Executors.newFixedThreadPool(2);
        try {
            var barrier = new java.util.concurrent.CyclicBarrier(2);
            var a = executor.submit(() -> { barrier.await(); return first.call(); });
            var b = executor.submit(() -> { barrier.await(); return second.call(); });
            return List.of(a.get(), b.get());
        } finally {
            executor.shutdownNow();
        }
    }
}
