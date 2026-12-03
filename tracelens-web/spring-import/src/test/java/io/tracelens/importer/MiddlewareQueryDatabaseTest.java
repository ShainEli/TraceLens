package io.tracelens.importer;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.List;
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
class MiddlewareQueryDatabaseTest {
    private static final String URI_PREFIX = "/" + "检".repeat(59);
    private static final List<String> TABLES = List.of("ev_middleware", "ev_middleware_errors");
    private final UUID batch = UUID.randomUUID();
    private final ObjectMapper json = new ObjectMapper();
    private JdbcTemplate db;
    private MiddlewareQueryService service;

    @BeforeEach void prepare() {
        db = new JdbcTemplate(new DriverManagerDataSource(System.getenv("TL_IMPORT_TEST_JDBC"),
                System.getenv("SPRING_DATASOURCE_USERNAME"), System.getenv("SPRING_DATASOURCE_PASSWORD")));
        service = new MiddlewareQueryService(db, json);
        for (String table : TABLES) {
            db.execute("CREATE TABLE " + partition(table) + " PARTITION OF " + table
                    + " FOR VALUES IN ('" + batch + "')");
        }
        db.update("""
                INSERT INTO batches(id,module,meta) VALUES (?,'middleware',jsonb_build_object('id',?::text,'importer','spring'))
                """, batch, batch.toString());
        db.update("INSERT INTO batch_events(batch_id,module,rows,status) VALUES (?,'middleware',6,'ready')", batch);
        String access = """
                INSERT INTO ev_middleware(batch_id,id,time,source_ip,source_port,method,uri,status,
                    response_size,user_agent,middleware_type)
                VALUES (?,?,?,?,?,?,?,?,?,?,?)
                """;
        db.update(access, batch, 1, 90, "192.0.2.4", 80, "GET", URI_PREFIX + "first", 200, 17,
                "Agent_%\\Example", "nginx");
        db.update(access, batch, 2, 100, "192.0.2.4", 80, "GET", URI_PREFIX + "second", 200, 19,
                "Agent-xxExample", "nginx");
        db.update(access, batch, 3, 100, "198.51.100.5", null, "POST", "/Case_%\\path", 500, null,
                null, null);
        db.update(access, batch, 4, 0, null, null, null, null, null, null, null, null);
        String errors = """
                INSERT INTO ev_middleware_errors(batch_id,id,file,line_no,kind,ip,content) VALUES (?,?,?,?,?,?,?)
                """;
        db.update(errors, batch, 2, "error.log", 9, "client_error", "198.51.100.5", "File_%\\Missing");
        db.update(errors, batch, 1, "startup.log", null, "warning", null, "File-xxMissing");
    }

    @AfterEach void clean() {
        for (String table : TABLES) db.execute("DROP TABLE IF EXISTS " + partition(table));
        db.update("DELETE FROM batch_events WHERE batch_id=?", batch);
        db.update("DELETE FROM batches WHERE id=?", batch);
    }

    @Test void catalogsPublishedSpringBatchesAndQueriesOnlyReadyMiddleware() throws Exception {
        assertTrue(catalogContainsBatch());
        db.update("UPDATE batch_events SET module='linux' WHERE batch_id=?", batch);
        assertFalse(catalogContainsBatch());
        assertBothQueriesReturn404();
        db.update("UPDATE batch_events SET module='middleware', status='failed' WHERE batch_id=?", batch);
        assertFalse(catalogContainsBatch());
        assertBothQueriesReturn404();
        db.update("UPDATE batch_events SET status='ready' WHERE batch_id=?", batch);
        db.update("UPDATE batches SET meta=meta-'importer' WHERE id=?", batch);
        assertFalse(catalogContainsBatch());
        assertEquals(4, events(filters(1, 10, false)).path("total").longValue());
    }

    @Test void accessesRowsInStablePagesWithNullableFields() {
        var first = events(filters(0, 2, false));
        assertEquals(4, first.path("total").longValue());
        assertFalse(first.has("grouped"));
        assertEquals(3, first.at("/data/0/id").longValue());
        assertEquals(500, first.at("/data/0/status").longValue());
        assertTrue(first.at("/data/0/sourcePort").isNull());
        assertTrue(first.at("/data/0/responseSize").isNull());
        assertEquals(2, first.at("/data/1/id").longValue());
        assertEquals("nginx", first.at("/data/1/middlewareType").textValue());
        var second = events(filters(2, 2, false));
        assertEquals(1, second.at("/data/0/id").longValue());
        assertEquals(0, second.at("/data/1/time").longValue());
        assertTrue(second.at("/data/1/status").isNull());
        assertTrue(events(filters(Long.MAX_VALUE, 2, false)).path("data").isEmpty());
    }

    @Test void filtersAccessRowsAndGroupsByStableNormalizedKeys() {
        var selected = events(new MiddlewareQueryService.Filters(1L, 10L, ".100.5", "POST", 500L,
                100L, 100L, "case_%\\PATH", false, null));
        assertEquals(1, selected.path("total").longValue());
        assertEquals(3, selected.at("/data/0/id").longValue());
        var fuzzy = events(new MiddlewareQueryService.Filters(1L, 10L, null, null, null,
                null, null, null, false, "agent_%\\EXAMPLE"));
        assertEquals(1, fuzzy.path("total").longValue());
        assertEquals(1, fuzzy.at("/data/0/id").longValue());
        var groups = events(filters(1, 1, true));
        assertEquals(3, groups.path("total").longValue());
        assertTrue(groups.path("grouped").asBoolean());
        assertEquals(2, groups.at("/data/0/count").longValue());
        assertEquals(90, groups.at("/data/0/t0").longValue());
        assertEquals(100, groups.at("/data/0/t1").longValue());
        assertEquals(URI_PREFIX, groups.at("/data/0/key").textValue());
        assertEquals(-1, events(filters(2, 1, true)).at("/data/0/status").longValue());
        assertEquals("198.51.100.5", events(filters(3, 1, true)).at("/data/0/ip").textValue());
    }

    @Test void errorOnlyBatchStillServesBothQueries() {
        db.update("DELETE FROM ev_middleware WHERE batch_id=?", batch);
        db.update("UPDATE batch_events SET rows=2 WHERE batch_id=?", batch);
        assertEquals(0, events(filters(1, 10, false)).path("total").longValue());
        assertEquals(0, events(filters(1, 10, true)).path("total").longValue());
        var all = errors(new MiddlewareQueryService.ErrorFilters(1L, 10L, "", "", ""));
        assertEquals(2, all.path("total").longValue());
        assertEquals(1, all.at("/data/0/id").longValue());
        assertTrue(all.at("/data/0/lineNo").isNull());
        assertEquals(2, all.at("/data/1/id").longValue());
        var filtered = errors(new MiddlewareQueryService.ErrorFilters(1L, 10L, "client_error", ".100.5", "file_%\\MISSING"));
        assertEquals(1, filtered.path("total").longValue());
        assertEquals(9, filtered.at("/data/0/lineNo").longValue());
        assertEquals("error.log", filtered.at("/data/0/file").textValue());
    }

    private String partition(String table) { return table + "_" + batch.toString().replace('-', '_'); }

    private boolean catalogContainsBatch() throws Exception {
        return service.batches().stream().anyMatch(meta -> batch.toString().equals(meta.path("id").asText()));
    }

    private void assertBothQueriesReturn404() {
        assertEquals(404, assertThrows(ResponseStatusException.class, () -> events(filters(1, 10, false)))
                .getStatusCode().value());
        assertEquals(404, assertThrows(ResponseStatusException.class, () -> errors(
                new MiddlewareQueryService.ErrorFilters(1L, 10L, null, null, null))).getStatusCode().value());
    }

    private JsonNode events(MiddlewareQueryService.Filters filters) {
        return json.valueToTree(service.events(batch, filters));
    }

    private JsonNode errors(MiddlewareQueryService.ErrorFilters filters) {
        return json.valueToTree(service.errors(batch, filters));
    }

    private static MiddlewareQueryService.Filters filters(long page, long perPage, boolean group) {
        return new MiddlewareQueryService.Filters(page, perPage, null, null, null, null, null, null, group, null);
    }
}
