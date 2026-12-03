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
class DatabaseQueryDatabaseTest {
    private final UUID batch = UUID.randomUUID();
    private final String partition = "ev_database_" + batch.toString().replace('-', '_');
    private final ObjectMapper json = new ObjectMapper();
    private JdbcTemplate db;
    private DatabaseQueryService service;

    @BeforeEach void prepare() {
        db = new JdbcTemplate(new DriverManagerDataSource(System.getenv("TL_IMPORT_TEST_JDBC"),
                System.getenv("SPRING_DATASOURCE_USERNAME"), System.getenv("SPRING_DATASOURCE_PASSWORD")));
        service = new DatabaseQueryService(db, json);
        db.execute("CREATE TABLE " + partition + " PARTITION OF ev_database FOR VALUES IN ('" + batch + "')");
        db.update("INSERT INTO batches(id,module,meta) VALUES (?,'database',jsonb_build_object('id',?::text,'importer','spring'))",
                batch, batch.toString());
        db.update("INSERT INTO batch_events(batch_id,module,rows,status) VALUES (?,'database',4,'ready')", batch);
        String insert = """
                INSERT INTO ev_database(batch_id,id,source,kind,time,ip,hostname,username,program,service,summary,content)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
                """;
        db.update(insert, batch, 1, "sourceA", "auth", 100, "192.0.2.10", "host",
                "Ana_%\\ops", "Client_%", "service", "result", "字面 _% evidence");
        db.update(insert, batch, 2, "sourceA", "auth", 100, "192.0.2.100", "host",
                "Ana-abops", "client-ab", "service", "result", "other");
        db.update(insert, batch, 3, "sourceA", null, 0, null, null, null, null, null, null, null);
        db.update(insert, batch, 4, "sourceB", "auth", 120, null, null, null, null, null, "other", "content");
    }

    @AfterEach void clean() {
        db.execute("DROP TABLE IF EXISTS " + partition);
        db.update("DELETE FROM batch_events WHERE batch_id=?", batch);
        db.update("DELETE FROM batches WHERE id=?", batch);
    }

    @Test void onlyReadySpringMetadataAppearsInCatalog() throws Exception {
        assertTrue(catalogContainsBatch());
        db.update("UPDATE batch_events SET status='failed' WHERE batch_id=?", batch);
        assertFalse(catalogContainsBatch());
        assertUnavailable();
        db.update("UPDATE batch_events SET module='linux',status='ready' WHERE batch_id=?", batch);
        assertFalse(catalogContainsBatch());
        assertUnavailable();
        db.update("UPDATE batch_events SET module='database' WHERE batch_id=?", batch);
        db.update("UPDATE batches SET meta=meta-'importer' WHERE id=?", batch);
        assertFalse(catalogContainsBatch());
        assertEquals(4, query(filters(1, 10)).path("total").asLong());
    }

    @Test void paginatesAscendingAcrossEqualTimesAndPreservesZeroAndNull() {
        var first = query(filters(1, 2));
        assertEquals(4, first.path("total").asLong());
        var zero = first.at("/data/0");
        assertEquals(3, zero.path("id").asLong());
        assertEquals(0, zero.path("time").longValue());
        for (var field : new String[]{"kind", "hostname", "user", "ip", "program", "service", "summary", "content"}) {
            assertTrue(zero.path(field).isNull(), field);
        }
        assertEquals(1, first.at("/data/1/id").asLong());
        var second = query(filters(2, 2));
        assertEquals(2, second.at("/data/0/id").asLong());
        assertEquals(4, second.at("/data/1/id").asLong());
        assertTrue(query(filters(Long.MAX_VALUE, 2)).path("data").isEmpty());
    }

    @Test void matchesExactCategoriesAndLiteralStructuredOrFuzzyText() {
        var structured = query(new DatabaseQueryService.Filters(1L, 10L, "sourceA", "auth", "192.0.2.10",
                "aNA_%\\OPS", 100L, 100L, "CLIENT_%", null));
        assertEquals(1, structured.path("total").asLong());
        assertEquals(1, structured.at("/data/0/id").asLong());
        assertEquals(0, query(new DatabaseQueryService.Filters(1L, 10L, "sourcea", "auth", null,
                null, null, null, null, null)).path("total").asLong());
        var fuzzy = query(new DatabaseQueryService.Filters(1L, 10L, null, null, null,
                null, null, null, null, "字面 _%"));
        assertEquals(1, fuzzy.path("total").asLong());
        assertEquals(1, fuzzy.at("/data/0/id").asLong());
    }

    private void assertUnavailable() {
        assertEquals(404, assertThrows(ResponseStatusException.class,
                () -> service.events(batch, filters(1, 10))).getStatusCode().value());
    }

    private boolean catalogContainsBatch() throws Exception {
        return service.batches().stream().anyMatch(meta -> batch.toString().equals(meta.path("id").asText()));
    }

    private JsonNode query(DatabaseQueryService.Filters filters) {
        return json.valueToTree(service.events(batch, filters));
    }

    private static DatabaseQueryService.Filters filters(long page, long perPage) {
        return new DatabaseQueryService.Filters(page, perPage, null, null, null, null,
                null, null, null, null);
    }
}
