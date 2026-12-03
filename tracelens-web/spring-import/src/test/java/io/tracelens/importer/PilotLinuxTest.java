package io.tracelens.importer;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.mock;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.DriverManager;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.server.ResponseStatusException;

class PilotLinuxTest {
    @TempDir Path root;

    @Test
    void queriesLegacyWithoutWritingAndPreservesLiteralSearch() throws Exception {
        var mapper = new ObjectMapper();
        var directory = Files.createDirectories(root.resolve("data/linux/legacy"));
        Files.writeString(directory.resolve("meta.json"), "{\"id\":\"legacy\",\"totalEvents\":1}");
        var path = directory.resolve("linux.db");
        try (var connection = DriverManager.getConnection("jdbc:sqlite:" + path);
             var statement = connection.createStatement()) {
            statement.execute("""
                    CREATE TABLE linux_event(id INTEGER PRIMARY KEY,source TEXT,kind TEXT,time INTEGER,
                      hostname TEXT,user TEXT,ip TEXT,path TEXT,content TEXT,summary TEXT)
                    """);
            statement.execute("INSERT INTO linux_event VALUES (1,'fixture','login',0,null,null,null,null,'sample%_','')");
        }
        byte[] before = Files.readAllBytes(path);
        var pilot = new PilotLinux(mock(JdbcTemplate.class), mapper, mock(LinuxQueryService.class), root);
        assertEquals(1L, pilot.events("legacy", false, mapper.createObjectNode()).get("total"));
        assertEquals(1L, pilot.events("legacy", true, mapper.createObjectNode().put("q", "sample%_")).get("total"));
        assertEquals(0L, pilot.events("legacy", true, mapper.createObjectNode().put("q", "sampleXX")).get("total"));
        assertEquals(true, pilot.events("legacy", false, mapper.createObjectNode().put("group", true)).get("grouped"));
        assertThrows(ResponseStatusException.class, () -> pilot.events("../legacy", false, mapper.createObjectNode()));
        assertArrayEquals(before, Files.readAllBytes(path));
    }
}
