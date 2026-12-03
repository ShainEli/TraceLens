package io.tracelens.importer;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.web.server.ResponseStatusException;

import static org.junit.jupiter.api.Assertions.*;

@EnabledIfEnvironmentVariable(named = "TL_IMPORT_TEST_JDBC", matches = ".+")
class EdrQueryDatabaseTest {
    private static final String TABLE = "unusual table";
    private final UUID batch = UUID.randomUUID();
    private final String partition = "ev_edr_rows_" + batch.toString().replace('-', '_');
    private final ObjectMapper json = new ObjectMapper();
    private JdbcTemplate db;
    private EdrQueryService service;

    @BeforeEach void prepare() {
        db = new JdbcTemplate(new DriverManagerDataSource(System.getenv("TL_IMPORT_TEST_JDBC"),
                System.getenv("SPRING_DATASOURCE_USERNAME"), System.getenv("SPRING_DATASOURCE_PASSWORD")));
        service = new EdrQueryService(db, json);
        db.execute("CREATE TABLE " + partition + " PARTITION OF ev_edr_rows FOR VALUES IN ('" + batch + "')");
        db.update("INSERT INTO batches(id,module,meta) VALUES (?,'edr',jsonb_build_object('id',?::text,'importer','spring'))",
                batch, batch.toString());
        db.update("INSERT INTO batch_events(batch_id,module,rows,status) VALUES (?,'edr',2,'ready')", batch);
        db.update("""
                INSERT INTO ev_edr_tables(batch_id,table_name,columns,rows,column_defs)
                VALUES (?,?,'["z","a"]'::jsonb,2,'[{"name":"z","type":"BLOB"},{"name":"a","type":"TEXT"}]'::jsonb),
                       (?,'empty','["name"]'::jsonb,0,'[{"name":"name","type":"TEXT"}]'::jsonb),
                       (?,'older','["name"]'::jsonb,1,null)
                """, batch, TABLE, batch, batch);
        String insert = "INSERT INTO ev_edr_rows(batch_id,table_name,id,row,vals_text,source_path) VALUES (?,?,?,?::jsonb,?,?)";
        db.update(insert, batch, TABLE, 1, "{\"a\":null,\"z\":{\"type\":\"blob\",\"bytes\":[0,1,128,255]}}",
                "字面_%\\Needle", "source.db");
        db.update(insert, batch, TABLE, 2, "{\"z\":\"other\",\"a\":\"other\"}", "Other Needle", "sample.json");
        db.update(insert, batch, "older", 1, "{\"name\":\"old\"}", "old", null);
    }

    @AfterEach void clean() {
        db.execute("DROP TABLE IF EXISTS " + partition);
        db.update("DELETE FROM ev_edr_tables WHERE batch_id=?", batch);
        db.update("DELETE FROM batch_events WHERE batch_id=?", batch);
        db.update("DELETE FROM batches WHERE id=?", batch);
    }

    @Test void catalogRequiresSpringPublicationAndTablesRequireEdrReadiness() {
        assertTrue(catalogContainsBatch());
        assertTrue(service.tables(batch).get("tables").contains(new EdrQueryService.Table("empty", 0)));
        db.update("UPDATE batches SET meta=meta-'importer' WHERE id=?", batch);
        assertFalse(catalogContainsBatch());
        assertEquals(2, query(TABLE, 1, 10, null).path("total").asInt());
        db.update("UPDATE batch_events SET module='linux' WHERE batch_id=?", batch);
        assertEquals(404, assertThrows(ResponseStatusException.class,
                () -> service.tables(batch)).getStatusCode().value());
        db.update("UPDATE batch_events SET module='edr',status='failed' WHERE batch_id=?", batch);
        assertEquals(404, assertThrows(ResponseStatusException.class,
                () -> query(TABLE, 1, 10, null)).getStatusCode().value());
    }

    @Test void preservesOrderedColumnsNullBlobAndPageAlignedPaths() throws Exception {
        var first = query(TABLE, 1, 1, null);
        assertEquals(2, first.path("total").asInt());
        assertEquals(json.readTree("[\"z\",\"a\"]"), first.path("columns"));
        assertEquals("BLOB", first.at("/columnDefs/0/type").asText());
        assertEquals("sample.json", first.at("/sourcePaths/0").asText());
        var next = query(TABLE, 2, 1, null);
        assertTrue(next.at("/data/0/a").isNull());
        assertEquals(json.readTree("[0,1,128,255]"), next.at("/data/0/z/bytes"));
        assertEquals("source.db", next.at("/sourcePaths/0").asText());
        assertTrue(query(TABLE, Long.MAX_VALUE, 2, null).path("data").isEmpty());
        var empty = query("empty", 1, 1, null);
        assertEquals(json.readTree("[\"name\"]"), empty.path("columns"));
        assertEquals(json.readTree("[]"), empty.path("sourcePaths"));
        var older = query("older", 1, 1, null);
        assertFalse(older.has("columnDefs"));
        assertFalse(older.has("sourcePaths"));
    }

    @Test void appliesLiteralSearchAndOnlyAcceptsRegisteredTables() {
        assertEquals(2, query(TABLE, 1, 10, "NEEDLE").path("total").asInt());
        var literal = query(TABLE, 1, 10, "_%\\NEEDLE");
        assertEquals(1, literal.path("total").asInt());
        assertEquals("source.db", literal.at("/sourcePaths/0").asText());
        assertEquals(0, query(TABLE, 1, 10, "nonexistent").path("total").asInt());
        assertEquals(404, assertThrows(ResponseStatusException.class,
                () -> query("not registered", 1, 10, null)).getStatusCode().value());
    }

    private boolean catalogContainsBatch() {
        return service.batches().stream().anyMatch(meta -> batch.toString().equals(meta.path("id").asText()));
    }

    private JsonNode query(String table, long page, long perPage, String q) {
        return json.valueToTree(service.rows(batch, new EdrQueryService.Filters(table, page, perPage, q)));
    }
}
