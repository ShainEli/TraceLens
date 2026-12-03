package io.tracelens.importer;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.transaction.support.TransactionTemplate;
import static io.tracelens.importer.BatchImportService.Module.EDR;
import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@EnabledIfEnvironmentVariable(named = "TL_IMPORT_TEST_JDBC", matches = ".+")
class EdrImportDatabaseTest {
    private static final byte[] EVIDENCE = """
            {"commands":[{"hash":"cmd-a","cmd_line":"inventory --list"},{"hash":"cmd-b","cmd_line":null}],
             "inventory":[{"owner":"分析员","active":true,"score":1.5}]}
            """.getBytes(StandardCharsets.UTF_8);

    @TempDir Path root;
    final ObjectMapper json = new ObjectMapper();
    final UUID id = UUID.randomUUID();
    final String owner = "spring-test-" + id;
    final ImportController.Request request = new ImportController.Request(id + "/inventory.json", "test-replica");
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
        source = Files.createDirectories(root.resolve("inbox").resolve(id.toString())).resolve("inventory.json");
        Files.write(source, EVIDENCE);
        db.update("""
                INSERT INTO tasks(id,kind,module,status,created_by,claimed_by,src_path,claimed_at)
                VALUES (?,'upload','edr','running',?,'test-replica',?,now())
                """, id, owner, source.toString());
    }

    @AfterEach void clean() {
        db.execute("DROP TABLE IF EXISTS " + partition());
        db.update("DELETE FROM ev_edr_tables WHERE batch_id=?", id);
        db.update("DELETE FROM batch_events WHERE batch_id=?", id);
        db.update("DELETE FROM batches WHERE id=?", id);
        db.update("DELETE FROM tasks WHERE id=?", id);
        db.update("DELETE FROM audit_log WHERE username=?", owner);
    }

    @Test void publishesCliSchemaRowsEvidenceAndTaskOnce() throws Exception {
        var mvc = MockMvcBuilders.standaloneSetup(new ImportController(service, null, null, null, null, null, "test-token")).build();
        String body = json.writeValueAsString(request);
        mvc.perform(post("/internal/edr/{id}", id).header("Authorization", "Bearer test-token")
                .contentType("application/json").content(body.replace("test-replica", "stale")))
                .andExpect(status().isConflict());
        mvc.perform(post("/internal/edr/{id}", id).header("Authorization", "Bearer test-token")
                .contentType("application/json").content(body)).andExpect(status().isNoContent());

        var manifest = json.readTree(batchDir().resolve("manifest.json").toFile());
        var meta = json.readTree(batchDir().resolve("meta.json").toFile());
        assertEquals("inventory.json", meta.path("name").textValue());
        assertEquals("spring", meta.path("importer").textValue());
        assertEquals(3, meta.path("totalRows").longValue());
        assertEquals(id.toString(), Files.readString(batchDir().resolve(".import-task")));
        assertArrayEquals(EVIDENCE, Files.readAllBytes(batchDir().resolve("evidence/inventory.json")));
        assertFalse(Files.exists(batchDir().resolve("edr.db")));

        int total = 0;
        var cliRows = Files.readAllLines(batchDir().resolve("edr.ndjson"));
        for (var table : manifest.path("tables")) {
            String name = table.path("table").textValue();
            var columns = table.path("columns");
            var stored = db.queryForMap("""
                    SELECT rows, columns::text, column_defs::text FROM ev_edr_tables WHERE batch_id=? AND table_name=?
                    """, id, name);
            assertEquals(table.path("rows").longValue(), stored.get("rows"));
            assertEquals(columns, json.readTree(stored.get("column_defs").toString()));
            var ordered = json.createArrayNode();
            for (int i = 1; i < columns.size(); i++) ordered.add(columns.get(i).path("name").textValue());
            assertEquals(ordered, json.readTree(stored.get("columns").toString()));
            for (String line : cliRows) {
                var event = json.readTree(line);
                if (!name.equals(event.path("table").textValue())) continue;
                var values = event.path("values");
                var pg = db.queryForMap("""
                        SELECT row::text,source_path FROM ev_edr_rows WHERE batch_id=? AND table_name=? AND id=?
                        """, id, name, values.get(0).longValue());
                var expected = json.createObjectNode();
                for (int i = 1; i < values.size(); i++) expected.set(ordered.get(i - 1).textValue(), values.get(i));
                assertEquals(expected, json.readTree(pg.get("row").toString()));
                assertEquals(event.path("source_path").textValue(), pg.get("source_path"));
                total++;
            }
        }
        assertEquals(3, total);
        assertEquals(3L, db.queryForObject("SELECT count(*) FROM ev_edr_rows WHERE batch_id=?", Long.class, id));
        assertEquals(3L, db.queryForObject("""
                SELECT rows FROM batch_events WHERE batch_id=? AND module='edr' AND status='ready'
                """, Long.class, id));
        assertEquals(meta, json.readTree(db.queryForObject("""
                SELECT result::text FROM tasks WHERE id=? AND batch_id=? AND status='done' AND progress=100
                """, String.class, id, id)));
        assertEquals(meta, json.readTree(db.queryForObject("""
                SELECT meta::text FROM batches WHERE id=? AND module='edr' AND uploaded_by=?
                """, String.class, id, owner)));
        assertEquals("cmd-a inventory --list", db.queryForObject("""
                SELECT vals_text FROM ev_edr_rows WHERE batch_id=? AND table_name='cmds' AND id=1
                """, String.class, id));
        Files.delete(source);
        assertEquals(meta, service.run(EDR, id, request));
        assertEquals(1L, db.queryForObject("""
                SELECT count(*) FROM audit_log WHERE username=? AND action='upload' AND target='edr'
                """, Long.class, owner));
        assertStagingEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"count", "missingRow", "unknownTable", "duplicateId", "width", "source", "missingEvidence", "blob", "columnType"})
    void malformedRecoveredArtifactsRollBack(String invalid) throws Exception {
        Files.createDirectories(batchDir().getParent());
        ParserRunner.run(parser, EDR, source, batchDir(), json, (s, p) -> {});
        Files.writeString(batchDir().resolve(".import-task"), id.toString());
        Path manifestFile = batchDir().resolve("manifest.json");
        var manifest = (ObjectNode) json.readTree(manifestFile.toFile());
        Path eventFile = batchDir().resolve("edr.ndjson");
        var rows = new ArrayList<>(Files.readAllLines(eventFile));
        var second = (ObjectNode) json.readTree(rows.get(1));
        var values = (ArrayNode) second.get("values");
        switch (invalid) {
            case "count" -> manifest.put("totalRows", 4);
            case "missingRow" -> rows.remove(rows.size() - 1);
            case "unknownTable" -> second.put("table", "not_declared");
            case "duplicateId" -> values.set(0, json.getNodeFactory().numberNode(1));
            case "width" -> values.remove(1);
            case "source" -> second.put("source_path", "evidence/../manifest.json");
            case "missingEvidence" -> Files.delete(batchDir().resolve("evidence/inventory.json"));
            case "blob" -> values.set(1, json.readTree("{\"type\":\"blob\",\"bytes\":[256]}"));
            case "columnType" -> ((ObjectNode) manifest.path("tables").get(0).path("columns").get(1)).putNull("type");
            default -> fail("Invalid test case");
        }
        if (!"missingRow".equals(invalid)) rows.set(1, second.toString());
        Files.write(eventFile, rows);
        json.writeValue(manifestFile.toFile(), manifest);
        assertThrows(UncheckedIOException.class, () -> service.run(EDR, id, request));
        assertUnpublished();
    }

    @Test void corruptInputLeavesNoBatchOrStaging() throws Exception {
        Files.writeString(source, "not JSON");
        assertThrows(ParserRunner.Failure.class, () -> service.run(EDR, id, request));
        assertFalse(Files.exists(batchDir()));
        assertUnpublished();
    }

    private void assertUnpublished() throws Exception {
        assertTrue(db.queryForObject("SELECT to_regclass(?) IS NULL", Boolean.class, partition()));
        assertEquals(0L, db.queryForObject("SELECT count(*) FROM ev_edr_tables WHERE batch_id=?", Long.class, id));
        assertEquals(0L, db.queryForObject("SELECT count(*) FROM batch_events WHERE batch_id=?", Long.class, id));
        assertEquals(0L, db.queryForObject("SELECT count(*) FROM batches WHERE id=?", Long.class, id));
        assertEquals(0L, db.queryForObject("SELECT count(*) FROM audit_log WHERE username=?", Long.class, owner));
        assertEquals("running", db.queryForObject("SELECT status FROM tasks WHERE id=?", String.class, id));
        assertStagingEmpty();
    }

    private void assertStagingEmpty() throws Exception {
        try (var attempts = Files.list(root.resolve("import-staging"))) { assertEquals(0L, attempts.count()); }
    }

    private Path batchDir() { return root.resolve("data/edr").resolve(id.toString()); }

    private String partition() { return "ev_edr_rows_" + id.toString().replace('-', '_'); }
}
