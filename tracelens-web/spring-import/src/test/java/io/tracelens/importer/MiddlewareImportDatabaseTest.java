package io.tracelens.importer;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.UUID;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;
import static io.tracelens.importer.BatchImportService.Module.LINUX;
import static io.tracelens.importer.BatchImportService.Module.MIDDLEWARE;
import static org.junit.jupiter.api.Assertions.*;

@EnabledIfEnvironmentVariable(named="TL_IMPORT_TEST_JDBC", matches=".+")
class MiddlewareImportDatabaseTest {
    private static final String ACCESS = "192.0.2.10 - - [13/Oct/2026:02:00:00 +0000] "
            + "\"GET /目录 HTTP/1.1\" 200 12 \"-\" \"example agent\"\n";
    private static final String ERROR = "startup\n[client 198.51.100.2:443] file unavailable\n";
    private static final List<String> TABLES = List.of("ev_middleware", "ev_middleware_errors");

    @TempDir Path root;
    final ObjectMapper json = new ObjectMapper();
    final UUID id = UUID.randomUUID();
    final String owner = "spring-test-" + id;
    final ImportController.Request request = new ImportController.Request(id + "/sites.zip", "test-replica");
    final String parser = System.getenv("TL_IMPORT_TEST_PARSER");
    JdbcTemplate db;
    BatchImportService service;
    Path source;

    @BeforeEach void prepare() throws Exception {
        var ds = new DriverManagerDataSource(System.getenv("TL_IMPORT_TEST_JDBC"),
                System.getenv("SPRING_DATASOURCE_USERNAME"), System.getenv("SPRING_DATASOURCE_PASSWORD"));
        db = new JdbcTemplate(ds);
        service = new BatchImportService(db, new TransactionTemplate(new DataSourceTransactionManager(ds)),
                json, root, parser);
        source = Files.createDirectories(root.resolve("inbox").resolve(id.toString())).resolve("sites.zip");
        writePackage(true);
        db.update("""
                INSERT INTO tasks(id,kind,module,status,created_by,claimed_by,src_path,claimed_at)
                VALUES (?,'upload','middleware','running',?,'test-replica',?,now())
                """, id, owner, source.toString());
    }

    @AfterEach void clean() {
        for (String table : TABLES) db.execute("DROP TABLE IF EXISTS " + partition(table));
        db.update("DELETE FROM batch_events WHERE batch_id=?", id);
        db.update("DELETE FROM batches WHERE id=?", id);
        db.update("DELETE FROM tasks WHERE id=?", id);
        db.update("DELETE FROM audit_log WHERE username=?", owner);
    }

    @Test void publishesBothStreamsAndEvidenceOnce() throws Exception {
        var result = service.run(MIDDLEWARE, id, request);
        assertEquals("sites.zip", result.path("name").asText());
        assertEquals("spring", result.path("importer").asText());
        assertEquals("builtin-v1", result.path("ruleset").asText());
        assertEquals(1, result.path("totalLogs").intValue());
        assertEquals(1, result.path("totalErrors").intValue());
        assertEquals(result, json.readTree(batchDir().resolve("meta.json").toFile()));
        assertEquals(id.toString(), Files.readString(batchDir().resolve(".import-task")));

        var access = db.queryForMap("""
                SELECT source_ip, source_port, method, uri, status, response_size, user_agent, source_path
                FROM ev_middleware WHERE batch_id=? AND id=1
                """, id);
        assertEquals("192.0.2.10", access.get("source_ip"));
        assertNull(access.get("source_port"));
        assertEquals("GET", access.get("method"));
        assertEquals("/目录", access.get("uri"));
        assertEquals(200L, access.get("status"));
        assertEquals(12L, access.get("response_size"));
        assertEquals("example agent", access.get("user_agent"));
        assertEquals("evidence/site/access.log", access.get("source_path"));
        assertEquals(ACCESS, Files.readString(batchDir().resolve((String) access.get("source_path"))));

        var error = db.queryForMap("""
                SELECT file, line_no, kind, ip, content, source_path FROM ev_middleware_errors WHERE batch_id=? AND id=1
                """, id);
        assertEquals("error.log", error.get("file"));
        assertEquals(2L, error.get("line_no"));
        assertEquals("client_error", error.get("kind"));
        assertEquals("198.51.100.2", error.get("ip"));
        assertEquals("[client 198.51.100.2:443] file unavailable", error.get("content"));
        assertEquals("evidence/site/error.log", error.get("source_path"));
        assertEquals(ERROR, Files.readString(batchDir().resolve((String) error.get("source_path"))));

        assertEquals(result, service.run(MIDDLEWARE, id, request));
        assertEquals(2L, readyRows());
        assertEquals("done", db.queryForObject("SELECT status FROM tasks WHERE id=? AND batch_id=?", String.class, id, id));
        assertEquals(owner, db.queryForObject("SELECT uploaded_by FROM batches WHERE id=? AND module='middleware'", String.class, id));
        assertEquals(1L, db.queryForObject("SELECT count(*) FROM audit_log WHERE username=? AND action='upload' AND target='middleware'", Long.class, owner));
    }

    @Test void errorOnlyInputIsReady() throws Exception {
        writePackage(false);
        var result = service.run(MIDDLEWARE, id, request);
        assertEquals(0, result.path("totalLogs").intValue());
        assertEquals(1, result.path("totalErrors").intValue());
        assertEquals(1L, readyRows());
        assertEquals(0L, db.queryForObject("SELECT count(*) FROM ev_middleware WHERE batch_id=?", Long.class, id));
    }

    @Test void wrongClaimModuleOrFilenameCannotPublish() {
        assertEquals(409, assertThrows(ResponseStatusException.class, () -> service.run(MIDDLEWARE, id,
                new ImportController.Request(request.source(), "stale"))).getStatusCode().value());
        assertEquals(404, assertThrows(ResponseStatusException.class, () -> service.run(LINUX, id, request))
                .getStatusCode().value());
        assertThrows(IOException.class, () -> service.run(MIDDLEWARE, id,
                new ImportController.Request(id + "/wrong.zip", request.claim())));
        assertFalse(Files.exists(batchDir()));
        assertUnpublished();
    }

    @ParameterizedTest
    @CsvSource({
            "schemaVersion, Unsupported 中间件 parser manifest",
            "ruleset, Unsupported middleware parser manifest",
            "accessFile, Unsupported middleware parser manifest",
            "errorsFile, Unsupported middleware parser manifest",
            "totalLogs, Parser event count mismatch",
            "totalErrors, Parser error count mismatch",
            "access.ndjson, Invalid ev_middleware event at row 1",
            "errors.ndjson, Invalid ev_middleware_errors event at row 1"
    })
    void invalidArtifactsRollBackBothStreams(String invalid, String message) throws Exception {
        Files.createDirectories(batchDir().getParent());
        ParserRunner.run(parser, MIDDLEWARE, source, batchDir(), json, (s,p) -> {});
        Files.writeString(batchDir().resolve(".import-task"), id.toString());

        Path file = batchDir().resolve(invalid.endsWith(".ndjson") ? invalid : "manifest.json");
        var artifact = (ObjectNode) json.readTree(file.toFile());
        switch (invalid) {
            case "schemaVersion", "totalLogs", "totalErrors" -> artifact.put(invalid, 2);
            case "ruleset" -> artifact.put(invalid, "custom");
            case "accessFile", "errorsFile" -> artifact.put(invalid, "../unexpected.ndjson");
            default -> artifact.put("source_path", "evidence/site/unlisted.log");
        }
        json.writeValue(file.toFile(), artifact);
        var failure = assertThrows(UncheckedIOException.class, () -> service.run(MIDDLEWARE, id, request));
        assertEquals(message, failure.getCause().getMessage());
        assertUnpublished();
        try (var attempts = Files.list(root.resolve("import-staging"))) { assertEquals(0L, attempts.count()); }
    }

    private void writePackage(boolean withAccess) throws IOException {
        try (var zip = new ZipOutputStream(Files.newOutputStream(source))) {
            if (withAccess) writeLog(zip, "site/access.log", ACCESS);
            writeLog(zip, "site/error.log", ERROR);
        }
    }

    private static void writeLog(ZipOutputStream zip, String path, String log) throws IOException {
        zip.putNextEntry(new ZipEntry(path));
        zip.write(log.getBytes(StandardCharsets.UTF_8));
        zip.closeEntry();
    }

    private long readyRows() {
        return db.queryForObject("SELECT rows FROM batch_events WHERE batch_id=? AND module='middleware' AND status='ready'", Long.class, id);
    }

    private void assertUnpublished() {
        for (String table : TABLES) {
            assertEquals(0L, db.queryForObject("SELECT count(*) FROM " + table + " WHERE batch_id=?", Long.class, id));
            assertTrue(db.queryForObject("SELECT to_regclass(?) IS NULL", Boolean.class, partition(table)));
        }
        assertEquals(0L, db.queryForObject("SELECT count(*) FROM batch_events WHERE batch_id=?", Long.class, id));
        assertEquals(0L, db.queryForObject("SELECT count(*) FROM batches WHERE id=?", Long.class, id));
        assertEquals(0L, db.queryForObject("SELECT count(*) FROM audit_log WHERE username=?", Long.class, owner));
        assertEquals("running", db.queryForObject("SELECT status FROM tasks WHERE id=?", String.class, id));
    }

    private Path batchDir() { return root.resolve("data/web").resolve(id.toString()); }

    private String partition(String table) { return table + "_" + id.toString().replace('-', '_'); }
}
