package io.tracelens.importer;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.UUID;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.transaction.support.TransactionTemplate;
import static org.junit.jupiter.api.Assertions.*;

/** Runs against an isolated, migrated W3 database and a real tracelens-parser binary. */
@EnabledIfEnvironmentVariable(named="TL_IMPORT_TEST_JDBC", matches=".+")
class WindowsImportDatabaseTest {
    @TempDir Path root;
    final ObjectMapper json = new ObjectMapper();
    final UUID id = UUID.randomUUID();
    JdbcTemplate db;
    BatchImportService service;
    final String owner = "spring-test-" + id;
    final ImportController.Request request = new ImportController.Request("RDP.json", "test-replica");

    @BeforeEach void prepare() throws Exception {
        var ds = new DriverManagerDataSource(System.getenv("TL_IMPORT_TEST_JDBC"),
                System.getenv("SPRING_DATASOURCE_USERNAME"), System.getenv("SPRING_DATASOURCE_PASSWORD"));
        db = new JdbcTemplate(ds);
        service = new BatchImportService(db, new TransactionTemplate(new DataSourceTransactionManager(ds)),
                json, root, System.getenv("TL_IMPORT_TEST_PARSER"));
        Path file = Files.createDirectories(root.resolve("inbox")).resolve("RDP.json");
        Files.writeString(file, "{\"RDP\":[{\"IP\":\"192.0.2.4\"}]}");
        db.update("""
                INSERT INTO tasks(id,kind,module,status,created_by,claimed_by,src_path,claimed_at)
                VALUES (?,'upload','windows','running',?,'test-replica',?,now())
                """, id, owner, file.toString());
    }

    @AfterEach void clean() {
        db.execute("DROP TABLE IF EXISTS ev_windows_" + id.toString().replace('-', '_'));
        db.update("DELETE FROM batch_events WHERE batch_id=?", id);
        db.update("DELETE FROM batches WHERE id=?", id);
        db.update("DELETE FROM tasks WHERE id=?", id);
        db.update("DELETE FROM audit_log WHERE username=?", owner);
    }

    @Test void commitsOnceAndPreservesEvidence() throws Exception {
        assertEquals(1, service.run(BatchImportService.Module.WINDOWS, id, request).path("totalEvents").intValue());
        assertEquals(1, service.run(BatchImportService.Module.WINDOWS, id, request).path("totalEvents").intValue());
        assertEquals("done", db.queryForObject("SELECT status FROM tasks WHERE id=?", String.class, id));
        assertEquals(owner, db.queryForObject("SELECT uploaded_by FROM batches WHERE id=?", String.class, id));
        String source = db.queryForObject("SELECT source_path FROM ev_windows WHERE batch_id=?", String.class, id);
        assertTrue(Files.isRegularFile(root.resolve("data/windows").resolve(id.toString()).resolve(source)));
        assertEquals(1149, db.queryForObject("SELECT event_id FROM ev_windows WHERE batch_id=?", Long.class, id));
        assertEquals(1, db.queryForObject("SELECT count(*) FROM audit_log WHERE username=?", Long.class, owner));
    }

    @Test void queriesUsePgReadyBatchAndPreserveFiltersGroupsAndDetail() throws Exception {
        service.run(BatchImportService.Module.WINDOWS, id, request);
        db.update("""
                UPDATE ev_windows SET time=20, username='Alice', summary='probe 100%_Done', computer='HOST', data_json='{"result":3}'
                WHERE batch_id=? AND id=1
                """, id);
        db.update("""
                INSERT INTO ev_windows(batch_id,id,source_file,time,event_id,summary)
                VALUES (?,2,'other.evtx',20,900,'probe 100xxDone')
                """, id);
        var queries = new WindowsQueryService(db, json);
        var listed = queries.batches().stream().filter(row -> id.toString().equals(row.path("id").asText())).count();
        assertEquals(1, listed);

        var filtered = queries.events(id, new WindowsQueryService.Filters(1L, 500L, "RDP.json", 1149L,
                "192.0.2", "ALIce", 20L, 20L, "%_done", false, null));
        assertEquals(1L, filtered.get("total"));
        assertEquals(1L, json.valueToTree(filtered).path("data").get(0).path("id").longValue());
        var fuzzy = queries.events(id, new WindowsQueryService.Filters(1L, 3L, null, null,
                null, null, null, null, null, false, "100%_"));
        assertEquals(1L, fuzzy.get("total"));
        var second = queries.events(id, new WindowsQueryService.Filters(2L, 1L, null, null,
                null, null, null, null, null, false, null));
        assertEquals(2L, second.get("total"));
        assertEquals(1L, json.valueToTree(second).path("data").get(0).path("id").longValue());
        var grouped = queries.events(id, new WindowsQueryService.Filters(1L, 1L, null, null,
                null, null, null, null, null, true, null));
        assertEquals(2L, grouped.get("total"));
        assertEquals(true, grouped.get("grouped"));
        assertEquals(900L, json.valueToTree(grouped).path("data").get(0).path("eventId").longValue());

        var detail = queries.detail(id, 1L);
        assertEquals("HOST", detail.get("computer"));
        assertNotNull(detail.get("sourcePath"));
        assertEquals(3, json.valueToTree(detail).path("data").path("result").intValue());
        var legacy = queries.detail(id, 2L);
        assertTrue(legacy.containsKey("recordId"));
        assertNull(legacy.get("recordId"));
        assertNull(legacy.get("data"));
        assertFalse(legacy.containsKey("sourcePath"));
        assertFalse(legacy.containsKey("computer"));

        var missing = assertThrows(org.springframework.web.server.ResponseStatusException.class,
                () -> queries.detail(id, 3L));
        assertEquals(404, missing.getStatusCode().value());
        db.update("UPDATE batch_events SET status='failed' WHERE batch_id=?", id);
        var unready = assertThrows(org.springframework.web.server.ResponseStatusException.class,
                () -> queries.detail(id, 1L));
        assertEquals(404, unready.getStatusCode().value());
    }

    @Test void staleClaimCannotPublish() {
        var stale = new ImportController.Request("RDP.json", "old-replica");
        assertThrows(org.springframework.web.server.ResponseStatusException.class, () -> service.run(BatchImportService.Module.WINDOWS, id, stale));
        assertEquals(0, db.queryForObject("SELECT count(*) FROM batches WHERE id=?", Integer.class, id));
    }

    @Test void countMismatchRollsBackEvenAfterRowsWereInserted() throws Exception {
        // Simulate an unpublished rename left by a killed worker. Recovery validates
        // the complete stored result again, including its row count, before publication.
        Path dir = Files.createDirectories(root.resolve("data/windows")).resolve(id.toString());
        ParserRunner.run(System.getenv("TL_IMPORT_TEST_PARSER"), BatchImportService.Module.WINDOWS, root.resolve("inbox/RDP.json"), dir, json, (s,p) -> {});
        Files.writeString(dir.resolve(".import-task"), id.toString());
        ObjectNode manifest = (ObjectNode) json.readTree(dir.resolve("manifest.json").toFile());
        manifest.put("totalEvents", 2);
        json.writeValue(dir.resolve("manifest.json").toFile(), manifest);
        var failure = assertThrows(java.io.UncheckedIOException.class, () -> service.run(BatchImportService.Module.WINDOWS, id, request));
        assertEquals("Parser event count mismatch", failure.getCause().getMessage());
        assertEquals(0, db.queryForObject("SELECT count(*) FROM ev_windows WHERE batch_id=?", Integer.class, id));
        assertEquals(0, db.queryForObject("SELECT count(*) FROM batch_events WHERE batch_id=?", Integer.class, id));
        assertEquals(0, db.queryForObject("SELECT count(*) FROM batches WHERE id=?", Integer.class, id));
        assertEquals("running", db.queryForObject("SELECT status FROM tasks WHERE id=?", String.class, id));
        assertTrue(db.queryForObject("SELECT to_regclass(?) IS NULL", Boolean.class, "ev_windows_" + id.toString().replace('-', '_')));
        try (var attempts = Files.list(root.resolve("import-staging"))) { assertEquals(0, attempts.count()); }
    }
}
