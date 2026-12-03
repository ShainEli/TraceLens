package io.tracelens.importer;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.mock;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.DriverManager;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.server.ResponseStatusException;

class PilotEdrTest {
    @TempDir Path root;

    @Test
    void readsQuotedLegacyTableAndDoesNotChangeDatabase() throws Exception {
        var dir = Files.createDirectories(root.resolve("data/edr/legacy"));
        Files.writeString(dir.resolve("meta.json"), "{\"id\":\"legacy\"}");
        var db = dir.resolve("edr.db");
        try (var connection = DriverManager.getConnection("jdbc:sqlite:" + db);
             var statement = connection.createStatement()) {
            statement.execute("""
                    CREATE TABLE "example table" (id INTEGER PRIMARY KEY, "summary value" TEXT, payload BLOB, empty TEXT)
                    """);
            statement.execute("""
                    INSERT INTO "example table" VALUES (1,'literal%_',x'000180FF',NULL)
                    """);
        }
        byte[] before = Files.readAllBytes(db);
        var mapper = new ObjectMapper();
        var pilot = new PilotEdr(mock(JdbcTemplate.class), mapper, mock(EdrQueryService.class), root);
        assertEquals(List.of(new EdrQueryService.Table("example table", 1L)),
                pilot.query("legacy", true, mapper.createObjectNode()).get("tables"));
        var query = mapper.createObjectNode().put("table", "example table").put("q", "%_");
        var result = pilot.query("legacy", false, query);
        assertEquals(List.of("summary value", "payload", "empty"), result.get("columns"));
        assertEquals(1L, result.get("total"));
        var cells = (Map<?, ?>) ((List<?>) result.get("data")).get(0);
        assertEquals("\0\u0001\uFFFD\uFFFD", cells.get("payload"));
        assertEquals(null, cells.get("empty"));
        assertThrows(ResponseStatusException.class,
                () -> pilot.query("legacy", false, query.put("table", "sqlite_master")));
        assertArrayEquals(before, Files.readAllBytes(db));
    }
}
