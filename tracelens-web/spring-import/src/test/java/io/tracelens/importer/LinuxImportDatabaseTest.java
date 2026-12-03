package io.tracelens.importer;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.UUID;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;
import static io.tracelens.importer.BatchImportService.Module.LINUX;
import static io.tracelens.importer.BatchImportService.Module.WINDOWS;
import static org.junit.jupiter.api.Assertions.*;

@EnabledIfEnvironmentVariable(named="TL_IMPORT_TEST_JDBC", matches=".+")
class LinuxImportDatabaseTest {
    @TempDir Path root;
    final ObjectMapper json = new ObjectMapper();
    final UUID id = UUID.randomUUID();
    final String owner = "spring-test-" + id;
    final ImportController.Request request = new ImportController.Request(id + "/result.linux", "test-replica");
    JdbcTemplate db;
    BatchImportService service;
    Path file;

    @BeforeEach void prepare() throws Exception {
        var ds = new DriverManagerDataSource(System.getenv("TL_IMPORT_TEST_JDBC"),
                System.getenv("SPRING_DATASOURCE_USERNAME"), System.getenv("SPRING_DATASOURCE_PASSWORD"));
        db = new JdbcTemplate(ds);
        service = new BatchImportService(db, new TransactionTemplate(new DataSourceTransactionManager(ds)),
                json, root, System.getenv("TL_IMPORT_TEST_PARSER"));
        file = Files.createDirectories(root.resolve("inbox").resolve(id.toString())).resolve("result.linux");
        Files.writeString(file, """
                {"HostInfo":[{"type":"Hostname","content":"lab-linux"}],
                 "UserLoginInfo":[{"hostname":"lab-linux","type":"publickey","user":"analyst",
                 "path":"192.0.2.1","time":"2026-10-13T02:00:00Z","content":"SSH Login: Accepted"}]}
                """);
        db.update("""
                INSERT INTO tasks(id,kind,module,status,created_by,claimed_by,src_path,claimed_at)
                VALUES (?,'upload','linux','running',?,'test-replica',?,now())
                """, id, owner, file.toString());
    }

    @AfterEach void clean() {
        db.execute("DROP TABLE IF EXISTS " + partition());
        db.update("DELETE FROM batch_events WHERE batch_id=?", id);
        db.update("DELETE FROM batches WHERE id=?", id);
        db.update("DELETE FROM tasks WHERE id=?", id);
        db.update("DELETE FROM audit_log WHERE username=?", owner);
    }

    @Test void commitsOnceAndPreservesLinuxFieldsAndEvidence() throws Exception {
        var result = service.run(LINUX, id, request);
        assertEquals(2, result.path("totalEvents").intValue());
        assertEquals("lab-linux", result.path("hostname").asText());
        assertEquals("result.linux", result.path("name").asText());
        assertEquals("spring", result.path("importer").asText());
        assertEquals(result, service.run(LINUX, id, request));
        assertEquals("done", db.queryForObject("SELECT status FROM tasks WHERE id=? AND batch_id=?", String.class, id, id));
        assertEquals(owner, db.queryForObject("SELECT uploaded_by FROM batches WHERE id=? AND module='linux'", String.class, id));
        assertEquals(2, db.queryForObject("SELECT rows FROM batch_events WHERE batch_id=? AND module='linux' AND status='ready'", Long.class, id));
        assertEquals(1, db.queryForObject("SELECT count(*) FROM audit_log WHERE username=? AND action='upload' AND target='linux'", Long.class, owner));

        var login = db.queryForMap("""
                SELECT source, kind, time, hostname, username, ip, path, content, summary, source_path
                FROM ev_linux WHERE batch_id=? AND source='UserLoginInfo'
                """, id);
        assertEquals("publickey", login.get("kind"));
        assertEquals("lab-linux", login.get("hostname"));
        assertEquals("analyst", login.get("username"));
        assertEquals("192.0.2.1", login.get("ip"));
        assertEquals("192.0.2.1", login.get("path"));
        assertEquals("SSH Login: Accepted", login.get("content"));
        assertEquals(Instant.parse("2026-10-13T02:00:00Z").getEpochSecond(), login.get("time"));
        assertTrue(((String) login.get("summary")).contains("analyst"));
        String source = (String) login.get("source_path");
        assertEquals("evidence/result.linux", source);
        assertArrayEquals(Files.readAllBytes(file), Files.readAllBytes(batchDir().resolve(source)));
        assertEquals(1, db.queryForObject("SELECT count(*) FROM ev_linux WHERE batch_id=? AND time=0 AND username IS NULL AND ip IS NULL", Long.class, id));
    }

    @Test void staleClaimAndWrongModuleCannotPublish() {
        assertEquals(409, assertThrows(ResponseStatusException.class, () -> service.run(LINUX, id,
                new ImportController.Request(request.source(), "old-replica"))).getStatusCode().value());
        assertEquals(404, assertThrows(ResponseStatusException.class, () -> service.run(WINDOWS, id, request))
                .getStatusCode().value());
        assertUnpublished();
        assertFalse(Files.exists(batchDir()));
    }

    @Test void renamedArtifactRecoveryRollsBackAfterCountMismatch() throws Exception {
        Files.createDirectories(batchDir().getParent());
        ParserRunner.run(System.getenv("TL_IMPORT_TEST_PARSER"), LINUX, file, batchDir(), json, (s,p) -> {});
        Files.writeString(batchDir().resolve(".import-task"), id.toString());
        Path manifest = batchDir().resolve("manifest.json");
        var summary = (ObjectNode) json.readTree(manifest.toFile());
        summary.put("totalEvents", 3);
        json.writeValue(manifest.toFile(), summary);

        var failure = assertThrows(java.io.UncheckedIOException.class, () -> service.run(LINUX, id, request));
        assertEquals("Parser event count mismatch", failure.getCause().getMessage());
        assertUnpublished();
        try (var attempts = Files.list(root.resolve("import-staging"))) { assertEquals(0, attempts.count()); }
    }

    private void assertUnpublished() {
        assertEquals(0, db.queryForObject("SELECT count(*) FROM ev_linux WHERE batch_id=?", Long.class, id));
        assertEquals(0, db.queryForObject("SELECT count(*) FROM batch_events WHERE batch_id=?", Long.class, id));
        assertEquals(0, db.queryForObject("SELECT count(*) FROM batches WHERE id=?", Long.class, id));
        assertEquals(0, db.queryForObject("SELECT count(*) FROM audit_log WHERE username=?", Long.class, owner));
        assertEquals("running", db.queryForObject("SELECT status FROM tasks WHERE id=?", String.class, id));
        assertTrue(db.queryForObject("SELECT to_regclass(?) IS NULL", Boolean.class, partition()));
    }

    private Path batchDir() { return root.resolve("data/linux").resolve(id.toString()); }

    private String partition() { return "ev_linux_" + id.toString().replace('-', '_'); }
}
