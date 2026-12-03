package io.tracelens.importer;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.web.server.ResponseStatusException;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class PilotWindowsTest {
    @TempDir Path tmp;
    private final ObjectMapper json = new ObjectMapper();
    private final Catalog jdbc = new Catalog();
    private final WindowsQueryService postgres = mock(WindowsQueryService.class);

    @Test void readsPureLegacyBatchWithWindowFiltersAndNeverChangesFiles() throws Exception {
        var work = tmp.resolve("work # 旧批次%");
        var id = "9516e90bc2614242aa77bf417c7baddd";
        var path = fixture(work, id, "classic", false);
        byte[] beforeDb = Files.readAllBytes(path.resolve("win.db"));
        byte[] beforeMeta = Files.readAllBytes(path.resolve("meta.json"));
        var pilot = new PilotWindows(jdbc, json, postgres, work.toString());
        assertEquals(id, pilot.batches().get(0).path("id").asText());

        String alias = "9516e90b-c261-4242-aa77-bf417c7baddd";
        var first = call(pilot, "windows_get_log", alias, """
                {"page":1,"perPage":2}
                """);
        assertEquals(4, first.path("total").asLong());
        assertEquals(List.of(3L, 2L), ids(first));
        assertEquals(List.of(1L, 4L), ids(call(pilot, "windows_get_log", id, """
                {"page":2,"per_page":2}
                """)));
        assertEquals(List.of(2L, 1L), ids(call(pilot, "windows_get_log", id, """
                {"page":1,"perPage":50,"source_file":"Security","eventId":"4625","ip":"198.51",
                 "user":"User_","keyword":"100%_","timeStart":1700,"timeEnd":1700}
                """)));

        var groups = call(pilot, "windows_get_log", id, """
                {"page":1,"perPage":2,"group":1}
                """);
        assertTrue(groups.path("grouped").asBoolean());
        assertEquals(3, groups.path("total").asLong());
        assertEquals("market 100%_done", groups.path("data").path(0).path("key").asText());
        assertEquals(2, groups.path("data").path(0).path("count").asLong());
        assertEquals(1700, groups.path("data").path(0).path("t0").asLong());

        assertEquals(List.of(2L, 1L), ids(call(pilot, "windows_fuzzy_search", id, """
                {"q":"100%_","page":1,"perPage":10}
                """)));
        assertEquals(List.of(2L, 1L), ids(call(pilot, "windows_fuzzy_search", id, """
                {"q":"acmealpha","page":1,"perPage":10}
                """)));
        assertEquals(List.of(3L), ids(call(pilot, "windows_fuzzy_search", id, """
                {"q":"1234","page":1,"perPage":10}
                """)));
        var detail = call(pilot, "windows_get_event_detail", id, "{\"id\":1}");
        assertEquals(1, detail.path("data").path("value").asInt());
        assertEquals("Security", detail.path("sourceFile").asText());
        assertFalse(detail.has("sourcePath"));
        assertTrue(call(pilot, "windows_get_event_detail", id, "{\"id\":4}").path("data").isNull());
        assertStatus(HttpStatus.NOT_FOUND, () -> call(pilot, "windows_get_event_detail", id, "{\"id\":99}"));
        assertStatus(HttpStatus.BAD_REQUEST, () -> call(pilot, "windows_get_log", id, "{\"page\":1}"));
        assertStatus(HttpStatus.BAD_REQUEST, () -> call(pilot, "windows_get_log", "../" + id, "{}"));
        assertArrayEquals(beforeDb, Files.readAllBytes(path.resolve("win.db")));
        assertArrayEquals(beforeMeta, Files.readAllBytes(path.resolve("meta.json")));
        try (var files = Files.list(path)) {
            assertEquals(List.of("meta.json", "win.db"), files.map(p -> p.getFileName().toString()).sorted().toList());
        }
        verifyNoInteractions(postgres);
    }

    @Test void matchesExistingTrigramPhrasesAndFallsBackForShortInput() throws Exception {
        var id = "trigram";
        fixture(tmp, id, "classic", true);
        var pilot = new PilotWindows(jdbc, json, postgres, tmp.toString());
        assertEquals(List.of(1L), ids(call(pilot, "windows_fuzzy_search", id,
                "{\"page\":1,\"perPage\":20,\"q\":\"trigram-only\"}")));
        assertEquals(List.of(2L, 1L), ids(call(pilot, "windows_fuzzy_search", id,
                "{\"page\":1,\"perPage\":20,\"q\":\"%_\"}")));
    }

    @Test void publishedCatalogWinsOverLocalCopyAndNeverFallsBackAfterPostgresError() throws Exception {
        var id = UUID.fromString("9516e90b-c261-4242-aa77-bf417c7baddd");
        String compact = id.toString().replace("-", "");
        fixture(tmp, compact, "classic", false);
        jdbc.rows.add(new FakeRow(id, """
                {"id":"9516e90b-c261-4242-aa77-bf417c7baddd","totalEvents":18,"uploadedAt":"2026-11-21"}
                """, true));
        var pilot = new PilotWindows(jdbc, json, postgres, tmp.toString());
        var list = pilot.batches();
        assertEquals(1, list.size());
        assertEquals(compact, list.get(0).path("id").asText());
        assertEquals(18, list.get(0).path("totalEvents").asLong());
        assertEquals("legacy remark", list.get(0).path("remark").asText());
        when(postgres.events(eq(id), any())).thenReturn(Map.of("total", 18, "data", List.of()));
        assertEquals(18, call(pilot, "windows_get_log", compact, "{\"page\":1,\"perPage\":10}").path("total").asLong());
        when(postgres.events(eq(id), any())).thenThrow(new DataAccessResourceFailureException("fixture offline"));
        assertThrows(DataAccessResourceFailureException.class,
                () -> call(pilot, "windows_get_log", compact, "{\"page\":1,\"perPage\":10}"));
        when(postgres.detail(eq(id), eq(5L))).thenReturn(Map.of("id", 5, "sourcePath", "evidence/fixture.evtx"));
        assertEquals("evidence/fixture.evtx",
                call(pilot, "windows_get_event_detail", compact, "{\"id\":5}").path("sourcePath").asText());
    }

    @Test void excludesUnpublishedSpringArtifactsAndInvalidLocalCatalogPaths() throws Exception {
        var pending = UUID.fromString("9516e90b-c261-4242-aa77-bf417c7baddd");
        fixture(tmp, pending.toString(), "classic", false);
        jdbc.rows.add(new FakeRow(pending, "{\"importer\":\"spring\"}", false));
        fixture(tmp, "orphan-spring", "spring", false);
        var invalid = fixture(tmp, "broken-meta", "classic", false);
        Files.writeString(invalid.resolve("meta.json"), "broken");
        var wrong = fixture(tmp, "wrong-instance", "classic", false);
        Files.writeString(wrong.resolve("meta.json"), "{\"id\":\"not-this-dir\"}");
        var pilot = new PilotWindows(jdbc, json, postgres, tmp.toString());
        assertTrue(pilot.batches().isEmpty());
        assertStatus(HttpStatus.NOT_FOUND,
                () -> call(pilot, "windows_get_event_detail", pending.toString(), "{\"id\":1}"));
        assertStatus(HttpStatus.NOT_FOUND,
                () -> call(pilot, "windows_get_event_detail", "orphan-spring", "{\"id\":1}"));
        verifyNoInteractions(postgres);
    }

    @Test void conflictingLegacyPathsCannotShareOnePermissionIdentity() throws Exception {
        String canonical = "9516e90b-c261-4242-aa77-bf417c7baddd";
        String compact = canonical.replace("-", "");
        fixture(tmp, canonical, "classic", false);
        fixture(tmp, compact, "classic", false);
        var pilot = new PilotWindows(jdbc, json, postgres, tmp.toString());
        assertTrue(pilot.batches().isEmpty());
        assertStatus(HttpStatus.NOT_FOUND, () -> call(pilot, "windows_get_event_detail", canonical, "{\"id\":1}"));
        assertStatus(HttpStatus.NOT_FOUND, () -> call(pilot, "windows_get_event_detail", compact, "{\"id\":1}"));
    }

    @Test void doesNotFollowSymlinksEvenWhenTheTargetIsReadableAndInsideConfiguredRoot() throws Exception {
        Path real = fixture(tmp, "real-fixture", "classic", false);
        Path alias = real.resolveSibling("test-alias");
        try {
            Files.createSymbolicLink(alias, real);
        } catch (IOException | UnsupportedOperationException denied) {
            Assumptions.assumeTrue(false, "Symlinks unavailable in test workspace");
        }
        var pilot = new PilotWindows(jdbc, json, postgres, tmp.toString());
        assertEquals(List.of("real-fixture"), pilot.batches().stream().map(x -> x.path("id").asText()).toList());
        assertStatus(HttpStatus.NOT_FOUND,
                () -> call(pilot, "windows_get_event_detail", "test-alias", "{\"id\":1}"));
        var swap = fixture(tmp, "linked-database", "classic", false);
        Files.delete(swap.resolve("win.db"));
        Files.createSymbolicLink(swap.resolve("win.db"), real.resolve("win.db"));
        assertEquals(List.of("real-fixture"), pilot.batches().stream().map(x -> x.path("id").asText()).toList());
    }

    private JsonNode call(PilotWindows pilot, String command, String batch, String args) throws IOException {
        return json.valueToTree(pilot.read(command, batch, json.readTree(args)));
    }

    private static List<Long> ids(JsonNode page) {
        var result = new ArrayList<Long>();
        page.path("data").forEach(row -> result.add(row.path("id").asLong()));
        return result;
    }

    private static Path fixture(Path work, String id, String importer, boolean trigram) throws Exception {
        Path dir = Files.createDirectories(work.resolve("data/windows").resolve(id));
        Files.writeString(dir.resolve("meta.json"),
                "{\"id\":\"" + id + "\",\"importer\":\"" + importer + "\",\"remark\":\"legacy remark\"}");
        try (var conn = DriverManager.getConnection("jdbc:sqlite:" + dir.resolve("win.db"));
             var sql = conn.createStatement()) {
            sql.execute("""
                    CREATE TABLE windows_event(
                      id INTEGER PRIMARY KEY, source_file TEXT, record_id INTEGER, time INTEGER,
                      event_id INTEGER, provider TEXT, channel TEXT, level INTEGER, login_type INTEGER,
                      user TEXT, ip TEXT, summary TEXT, data_json TEXT)
                    """);
            sql.execute("""
                    INSERT INTO windows_event VALUES
                    (1,'Security',10,1700,4625,'AcmeAlpha','security',2,10,'User_A','198.51.100.1','market 100%_done','{"value":1}'),
                    (2,'Security',11,1700,4625,'AcmeAlpha','security',2,10,'User_A','198.51.100.1','market 100%_done','{"value":2}'),
                    (3,'Application',12,1700,1234,'Beta','application',NULL,NULL,'Userx','198.51.100.2','market 100xZdone','{}'),
                    (4,'Application',13,1600,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,'not JSON')
                    """);
            if (trigram) {
                sql.execute("CREATE VIRTUAL TABLE win_fts USING fts5(body, tokenize='trigram')");
                sql.execute("INSERT INTO win_fts(rowid,body) VALUES (1,'trigram-only')");
            }
        }
        return dir;
    }

    private static void assertStatus(HttpStatus status, org.junit.jupiter.api.function.Executable read) {
        assertEquals(status, assertThrows(ResponseStatusException.class, read).getStatusCode());
    }

    private record FakeRow(UUID id, String metadata, boolean ready) {}

    private static class Catalog extends JdbcTemplate {
        final List<FakeRow> rows = new ArrayList<>();

        @Override public <T> List<T> query(String sql, RowMapper<T> mapper, Object... params) {
            var result = new ArrayList<T>();
            for (FakeRow row : rows) {
                if (params.length > 0 && !row.id().equals(params[0])) continue;
                try {
                    ResultSet record = mock(ResultSet.class);
                    when(record.getObject("id", UUID.class)).thenReturn(row.id());
                    when(record.getString("name")).thenReturn("PG fixture");
                    when(record.getString("metadata")).thenReturn(row.metadata());
                    when(record.getBoolean("ready")).thenReturn(row.ready());
                    result.add(mapper.mapRow(record, result.size()));
                } catch (SQLException ex) {
                    throw new IllegalStateException(ex);
                }
            }
            return result;
        }
    }
}
