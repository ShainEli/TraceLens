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
class LinuxQueryDatabaseTest {
    private final UUID batch = UUID.randomUUID();
    private final String partition = "ev_linux_" + batch.toString().replace('-', '_');
    private final ObjectMapper json = new ObjectMapper();
    private JdbcTemplate db;
    private LinuxQueryService service;

    @BeforeEach void prepare() {
        db = new JdbcTemplate(new DriverManagerDataSource(System.getenv("TL_IMPORT_TEST_JDBC"),
                System.getenv("SPRING_DATASOURCE_USERNAME"), System.getenv("SPRING_DATASOURCE_PASSWORD")));
        service = new LinuxQueryService(db, json);
        db.execute("CREATE TABLE " + partition + " PARTITION OF ev_linux FOR VALUES IN ('" + batch + "')");
        db.update("INSERT INTO batches(id,module,meta) VALUES (?,'linux',jsonb_build_object('id',?::text,'importer','spring'))",
                batch, batch.toString());
        db.update("INSERT INTO batch_events(batch_id,module,rows,status) VALUES (?,'linux',4,'ready')", batch);
        String prefix = "检".repeat(60);
        String insert = """
                INSERT INTO ev_linux(batch_id,id,source,kind,time,hostname,username,ip,path,content,summary)
                VALUES (?,?,?,?,?,?,?,?,?,?,?)
                """;
        db.update(insert, batch, 1, "Alpha", null, 0, null, null, null, null, null, null);
        db.update(insert, batch, 2, "Alpha", "SSH", 100, "host", "Ana_%\\ops", "192.0.2.4", "/stage/marked",
                "literal C:\\_drop%", prefix + " Profile_%\\Value 2");
        db.update(insert, batch, 3, "Alpha", "SSH", 100, "host", "ana-zzops", "192.0.2.4", null,
                "literal C:/xdropZ", prefix + " Profile-zzValue 3");
        db.update(insert, batch, 4, "Beta", "ssh", 110, "host", "ana-zzops", "192.0.2.40", null, null, "login");
    }

    @AfterEach void clean() {
        db.execute("DROP TABLE IF EXISTS " + partition);
        db.update("DELETE FROM batch_events WHERE batch_id=?", batch);
        db.update("DELETE FROM batches WHERE id=?", batch);
    }

    @Test void onlyPublishedSpringMetadataAppearsInCatalog() throws Exception {
        assertTrue(catalogContainsBatch());
        db.update("UPDATE batch_events SET status='failed' WHERE batch_id=?", batch);
        assertFalse(catalogContainsBatch());
        assertEquals(404, assertThrows(ResponseStatusException.class, () -> service.events(batch,
                filters(1, 10, false))).getStatusCode().value());
        db.update("UPDATE batch_events SET module='windows', status='ready' WHERE batch_id=?", batch);
        assertFalse(catalogContainsBatch());
        assertEquals(404, assertThrows(ResponseStatusException.class, () -> service.events(batch,
                filters(1, 10, false))).getStatusCode().value());
        db.update("UPDATE batch_events SET module='linux' WHERE batch_id=?", batch);
        db.update("UPDATE batches SET meta=meta-'importer' WHERE id=?", batch);
        assertFalse(catalogContainsBatch());
        assertEquals(4, query(filters(1, 10, false)).path("total").asLong());
    }

    @Test void paginatesByTimeThenIdAndPreservesNullsAndZeroTime() {
        var first = query(filters(1, 2, false));
        assertEquals(4, first.path("total").asLong());
        assertFalse(first.has("grouped"));
        assertEquals(4, first.at("/data/0/id").asLong());
        assertEquals(3, first.at("/data/1/id").asLong());
        var second = query(filters(2, 2, false));
        assertEquals(2, second.at("/data/0/id").asLong());
        var noTime = second.at("/data/1");
        assertEquals(1, noTime.path("id").asLong());
        assertEquals(0, noTime.path("time").longValue());
        for (var field : new String[]{"kind", "hostname", "user", "ip", "path", "summary"}) {
            assertTrue(noTime.path(field).isNull(), field);
        }
        assertEquals(4, query(filters(Long.MAX_VALUE, 2, false)).path("total").asLong());
        assertTrue(query(filters(Long.MAX_VALUE, 2, false)).path("data").isEmpty());
    }

    @Test void appliesExactAndLiteralSubstringFilters() {
        assertEquals(0, query(new LinuxQueryService.Filters(1L, 10L, "alpha", null, null, null,
                null, null, null, null, null)).path("total").asLong());
        assertEquals(0, query(new LinuxQueryService.Filters(1L, 10L, "Alpha", "ssh", null, null,
                null, null, null, null, null)).path("total").asLong());
        var structured = query(new LinuxQueryService.Filters(1L, 10L, "Alpha", "SSH", "192.0.2.4", "ANA_%\\OPS",
                100L, 100L, "profile_%\\value", null, null));
        assertEquals(1, structured.path("total").asLong());
        assertEquals(2, structured.at("/data/0/id").asLong());
        var fuzzy = query(new LinuxQueryService.Filters(1L, 10L, null, null, null, null,
                null, null, null, null, "c:\\_DROP%"));
        assertEquals(1, fuzzy.path("total").asLong());
        assertEquals(2, fuzzy.at("/data/0/id").asLong());
    }

    @Test void groupsBySummaryPrefixAndStabilizesEqualCountPages() {
        var first = query(filters(1, 1, true));
        assertEquals(3, first.path("total").asLong());
        assertTrue(first.path("grouped").asBoolean());
        assertEquals(2, first.at("/data/0/count").asLong());
        assertEquals(100, first.at("/data/0/t0").asLong());
        assertEquals(100, first.at("/data/0/t1").asLong());
        assertEquals("检".repeat(60), first.at("/data/0/key").asText());
        var second = query(filters(2, 1, true)).at("/data/0");
        assertEquals("Alpha", second.path("source").asText());
        assertEquals("", second.path("ip").textValue());
        assertEquals("", second.path("key").textValue());
        assertEquals(0, second.path("t0").longValue());
        assertEquals("Beta", query(filters(3, 1, true)).at("/data/0/source").asText());
    }

    private boolean catalogContainsBatch() throws Exception {
        return service.batches().stream().anyMatch(meta -> batch.toString().equals(meta.path("id").asText()));
    }

    private JsonNode query(LinuxQueryService.Filters filters) {
        return json.valueToTree(service.events(batch, filters));
    }

    private static LinuxQueryService.Filters filters(long page, long perPage, boolean grouped) {
        return new LinuxQueryService.Filters(page, perPage, null, null, null, null,
                null, null, null, grouped, null);
    }
}
