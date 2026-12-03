package io.tracelens.importer;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.DriverManager;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class EvidenceTest {
    @Test
    void clipsUtf8AtWholeEvidenceRowsWithoutWritingHistoricalSqlite(@TempDir Path folder) throws Exception {
        var db = folder.resolve("win.db");
        try (var connection = DriverManager.getConnection("jdbc:sqlite:" + db);
             var sql = connection.createStatement()) {
            sql.execute("""
                    CREATE TABLE windows_event(id INTEGER PRIMARY KEY, record_id INTEGER, event_id INTEGER,
                        time INTEGER, channel TEXT, source_file TEXT, user TEXT, ip TEXT, login_type INTEGER, summary TEXT)
                    """);
            try (var insert = connection.prepareStatement("INSERT INTO windows_event VALUES(?,?,?,?,?,?,?,NULL,NULL,?)")) {
                int[] eventIds = {21, 39, 400, 600, 1102, 1149, 4104, 4624, 4625, 4672,
                        4688, 4697, 4698, 4702, 4720, 4722, 4724, 4726, 4732, 4740, 7045};
                for (int index = 0; index < 105; index++) {
                    insert.setInt(1, index + 1);
                    insert.setInt(2, index + 1000);
                    insert.setInt(3, eventIds[index / 5]);
                    insert.setInt(4, index + 2000);
                    insert.setString(5, "安全".repeat(50));
                    insert.setString(6, "原件".repeat(150));
                    insert.setString(7, "账号".repeat(50));
                    insert.setString(8, "事件😀".repeat(180));
                    insert.addBatch();
                }
                insert.executeBatch();
            }
        }
        byte[] frozen = Files.readAllBytes(db);
        var json = new ObjectMapper();
        var input = new GovernanceCustody.Target(null, false, null, null, folder, json.nullNode());
        var evidence = new Evidence(null, json);

        var snapshot = evidence.read(input);
        byte[] prompt = snapshot.prompt().getBytes(StandardCharsets.UTF_8);
        var view = json.readTree(prompt);

        assertTrue(prompt.length <= Evidence.LIMIT);
        assertTrue(view.path("samplesTruncated").asBoolean());
        assertEquals(105, snapshot.eventCount());
        assertEquals(105, view.path("samples").get(0).path("id").asInt());
        assertTrue(view.path("samples").get(0).path("ip").isNull());
        assertEquals(snapshot.sha256(), evidence.read(input).sha256());
        assertArrayEquals(frozen, Files.readAllBytes(db));
    }
}
