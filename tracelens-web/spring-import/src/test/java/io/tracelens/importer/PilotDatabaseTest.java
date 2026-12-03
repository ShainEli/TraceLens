package io.tracelens.importer;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.mock;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.DriverManager;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.jdbc.core.JdbcTemplate;

class PilotDatabaseTest {
    @TempDir Path root;

    @Test
    void preservesLegacyOrderLiteralSearchAndFileBytes() throws Exception {
        var dir = Files.createDirectories(root.resolve("data/db/legacy"));
        Files.writeString(dir.resolve("meta.json"), "{\"id\":\"legacy\"}");
        var db = dir.resolve("db.db");
        try (var connection = DriverManager.getConnection("jdbc:sqlite:" + db);
             var statement = connection.createStatement()) {
            statement.execute("""
                    CREATE TABLE database_event (id INTEGER PRIMARY KEY,source TEXT,kind TEXT,time INTEGER,ip TEXT,
                      hostname TEXT,user TEXT,program TEXT,service TEXT,summary TEXT,content TEXT)
                    """);
            statement.execute("""
                    INSERT INTO database_event (id,source,time,user,summary) VALUES
                      (1,'mysql',2,'reader','safe query'),
                      (2,'redis',0,'reader','literal%_')
                    """);
        }
        byte[] before = Files.readAllBytes(db);
        var mapper = new ObjectMapper();
        var pilot = new PilotDatabase(mock(JdbcTemplate.class), mapper, mock(DatabaseQueryService.class), root);
        var rows = (List<?>) pilot.events("legacy", false, mapper.createObjectNode().put("user", "reader")).get("data");
        assertEquals(2, rows.size());
        assertEquals(0L, ((DatabaseQueryService.Event) rows.get(0)).time());
        assertEquals(1L, pilot.events("legacy", true, mapper.createObjectNode().put("q", "literal%_")).get("total"));
        assertEquals(0L, pilot.events("legacy", true, mapper.createObjectNode().put("q", "literalXX")).get("total"));
        assertArrayEquals(before, Files.readAllBytes(db));
    }
}
