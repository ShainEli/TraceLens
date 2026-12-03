package io.tracelens.importer;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Map;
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
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.transaction.support.TransactionTemplate;
import static io.tracelens.importer.BatchImportService.Module.DATABASE;
import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@EnabledIfEnvironmentVariable(named = "TL_IMPORT_TEST_JDBC", matches = ".+")
class DatabaseImportDatabaseTest {
    private static final Map<String, String> FILES = Map.of(
            "oracle/listener.log", "24-OCT-2026 19:00:00 * (CONNECT_DATA=(SERVICE_NAME=inventory)"
                    + "(CID=(PROGRAM=inventory-client)(HOST=workstation)(USER=analyst))) * "
                    + "(ADDRESS=(PROTOCOL=tcp)(HOST=192.0.2.10)(PORT=44312)) * establish * inventory * 0\r\n",
            "redis/appendonly.aof.1.incr.aof", "*3\r\n$3\r\nSET\r\n$3\r\nkey\r\n$5\r\nvalue\r\n",
            "notes/summary.txt", "普通取证记录\n");

    @TempDir Path root;
    final ObjectMapper json = new ObjectMapper();
    final UUID id = UUID.randomUUID();
    final String owner = "spring-test-" + id;
    final ImportController.Request request = new ImportController.Request(id + "/database.zip", "test-replica");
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
        source = Files.createDirectories(root.resolve("inbox").resolve(id.toString())).resolve("database.zip");
        try (var zip = new ZipOutputStream(Files.newOutputStream(source))) {
            for (var entry : FILES.entrySet()) {
                zip.putNextEntry(new ZipEntry(entry.getKey()));
                zip.write(entry.getValue().getBytes(StandardCharsets.UTF_8));
                zip.closeEntry();
            }
        }
        db.update("""
                INSERT INTO tasks(id,kind,module,status,created_by,claimed_by,src_path,claimed_at)
                VALUES (?,'upload','database','running',?,'test-replica',?,now())
                """, id, owner, source.toString());
    }

    @AfterEach void clean() {
        db.execute("DROP TABLE IF EXISTS " + partition());
        db.update("DELETE FROM batch_events WHERE batch_id=?", id);
        db.update("DELETE FROM batches WHERE id=?", id);
        db.update("DELETE FROM tasks WHERE id=?", id);
        db.update("DELETE FROM audit_log WHERE username=?", owner);
    }

    @Test void endpointPublishesParserRowsAndEvidenceOnce() throws Exception {
        var mvc = MockMvcBuilders.standaloneSetup(new ImportController(service, null, null, null, null, null, "test-token")).build();
        var requestBody = json.writeValueAsString(request);
        mvc.perform(post("/internal/database/{id}", id).contentType("application/json").content(requestBody))
                .andExpect(status().isUnauthorized());
        mvc.perform(post("/internal/database/{id}", id).header("Authorization", "Bearer test-token")
                .contentType("application/json").content(requestBody.replace("test-replica", "stale")))
                .andExpect(status().isConflict());
        mvc.perform(post("/internal/database/{id}", id).header("Authorization", "Bearer test-token")
                .contentType("application/json").content(requestBody)).andExpect(status().isNoContent());

        var result = json.readTree(batchDir().resolve("meta.json").toFile());
        assertEquals("database.zip", result.path("name").asText());
        assertEquals("spring", result.path("importer").asText());
        assertEquals(FILES.size(), result.path("totalEvents").intValue());
        assertTrue(result.path("derivedSources").isMissingNode());
        assertEquals(id.toString(), Files.readString(batchDir().resolve(".import-task")));
        var cliRows = Files.readAllLines(batchDir().resolve("database.ndjson"));
        var pgRows = db.queryForList("""
                SELECT source,kind,time,ip,hostname,username AS "user",program,service,content,summary,source_path
                FROM ev_database WHERE batch_id=? ORDER BY id
                """, id);
        assertEquals(FILES.size(), pgRows.size());
        for (int i = 0; i < cliRows.size(); i++) {
            assertEquals(json.readTree(cliRows.get(i)), json.readTree(json.writeValueAsString(pgRows.get(i))));
        }
        for (var entry : FILES.entrySet()) {
            assertEquals(entry.getValue(), Files.readString(batchDir().resolve("evidence").resolve(entry.getKey())));
        }
        assertEquals("analyst", db.queryForObject(
                "SELECT username FROM ev_database WHERE batch_id=? AND kind='listener_connect'", String.class, id));
        assertEquals(2L, db.queryForObject("SELECT count(*) FROM ev_database WHERE batch_id=? AND time=0", Long.class, id));
        assertEquals((long) FILES.size(), db.queryForObject("""
                SELECT rows FROM batch_events WHERE batch_id=? AND module='database' AND status='ready'
                """, Long.class, id));
        assertEquals(result, json.readTree(db.queryForObject("""
                SELECT result::text FROM tasks WHERE id=? AND batch_id=? AND status='done' AND progress=100
                """, String.class, id, id)));
        assertEquals(result, json.readTree(db.queryForObject("""
                SELECT meta::text FROM batches WHERE id=? AND module='database' AND uploaded_by=?
                """, String.class, id, owner)));
        Files.delete(source);
        assertEquals(result, service.run(DATABASE, id, request));
        assertEquals(1L, db.queryForObject("""
                SELECT count(*) FROM audit_log WHERE username=? AND action='upload' AND target='database'
                """, Long.class, owner));
        assertStagingEmpty();
    }

    @ParameterizedTest
    @CsvSource({
            "schemaVersion,Unsupported 数据库 parser manifest",
            "totalEvents,Parser event count mismatch",
            "eventsFile,Unsupported 数据库 parser manifest",
            "derivedSources,Unsupported 数据库 parser manifest",
            "files,Unlisted database file report evidence",
            "source_path,Invalid ev_database event at row 1"
    })
    void invalidRecoveredArtifactsDoNotPublish(String invalid, String message) throws Exception {
        Files.createDirectories(batchDir().getParent());
        ParserRunner.run(parser, DATABASE, source, batchDir(), json, (s, p) -> {});
        Files.writeString(batchDir().resolve(".import-task"), id.toString());
        var manifestFile = batchDir().resolve("manifest.json");
        var manifest = (ObjectNode) json.readTree(manifestFile.toFile());
        switch (invalid) {
            case "schemaVersion" -> manifest.put(invalid, 2);
            case "totalEvents" -> manifest.put(invalid, FILES.size() + 1);
            case "eventsFile" -> manifest.put(invalid, "../other.ndjson");
            case "derivedSources" -> manifest.putNull(invalid);
            case "files" -> ((ObjectNode) manifest.path("files").get(0)).put("source_path", "evidence/absent.txt");
            case "source_path" -> {
                Path events = batchDir().resolve("database.ndjson");
                var rows = new ArrayList<>(Files.readAllLines(events));
                var first = (ObjectNode) json.readTree(rows.get(0));
                rows.set(0, first.put("source_path", "evidence/absent.txt").toString());
                Files.write(events, rows);
            }
            default -> fail("Unknown tamper case: " + invalid);
        }
        json.writeValue(manifestFile.toFile(), manifest);
        var failure = assertThrows(UncheckedIOException.class, () -> service.run(DATABASE, id, request));
        assertEquals(message, failure.getCause().getMessage());
        assertUnpublished();
    }

    @Test void corruptArchiveLeavesNoBatchOrStaging() throws Exception {
        Files.writeString(source, "not a ZIP archive");
        assertThrows(ParserRunner.Failure.class, () -> service.run(DATABASE, id, request));
        assertFalse(Files.exists(batchDir()));
        assertUnpublished();
    }

    private void assertUnpublished() throws Exception {
        assertTrue(db.queryForObject("SELECT to_regclass(?) IS NULL", Boolean.class, partition()));
        assertEquals(0L, db.queryForObject("SELECT count(*) FROM batch_events WHERE batch_id=?", Long.class, id));
        assertEquals(0L, db.queryForObject("SELECT count(*) FROM batches WHERE id=?", Long.class, id));
        assertEquals(0L, db.queryForObject("SELECT count(*) FROM audit_log WHERE username=?", Long.class, owner));
        assertEquals("running", db.queryForObject("SELECT status FROM tasks WHERE id=?", String.class, id));
        assertStagingEmpty();
    }

    private void assertStagingEmpty() throws Exception {
        try (var attempts = Files.list(root.resolve("import-staging"))) { assertEquals(0L, attempts.count()); }
    }

    private Path batchDir() { return root.resolve("data/db").resolve(id.toString()); }

    private String partition() { return "ev_database_" + id.toString().replace('-', '_'); }
}
