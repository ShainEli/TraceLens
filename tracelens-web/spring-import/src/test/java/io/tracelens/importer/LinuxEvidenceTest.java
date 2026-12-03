package io.tracelens.importer;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.DriverManager;
import java.sql.SQLException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class LinuxEvidenceTest {
    private final ObjectMapper json = new ObjectMapper();
    private final Evidence evidence = new Evidence(null, json);

    @Test
    void preservesUnknownTimeAndPrioritizesSparseLinuxSignals(@TempDir Path dir) throws Exception {
        var file = createDatabase(dir);
        try (var conn = DriverManager.getConnection("jdbc:sqlite:" + file); var sql = conn.createStatement()) {
            sql.execute("""
                    INSERT INTO linux_event (id,source,kind,time,user,path,content,summary) VALUES
                    (1,'UserLoginInfo',NULL,101,'responder',NULL,'Failed password','SSH failure'),
                    (2,'UserLoginInfo',NULL,102,'responder',NULL,'Accepted publickey','SSH success'),
                    (3,'LinuxFilesinfo','Webshell',0,NULL,'/var/www/synthetic',NULL,'Synthetic file')
                    """);
            sql.execute("""
                    WITH RECURSIVE seq(x) AS (SELECT 10 UNION ALL SELECT x+1 FROM seq WHERE x<40)
                    INSERT INTO linux_event (id,source,time,summary)
                        SELECT x,'Other',x+1000,'routine sample' FROM seq
                    """);
        }
        byte[] original = Files.readAllBytes(file);
        var snapshot = evidence.readLinux(target(dir));
        var view = json.readTree(snapshot.prompt());
        assertEquals(34, snapshot.eventCount());
        assertEquals(1, view.path("unknownTimeCount").asInt());
        assertEquals(101, view.path("firstTime").asInt());
        assertEquals(1040, view.path("lastTime").asInt());
        assertEquals(23, view.path("samples").size());
        var rows = view.path("samples");
        assertEquals(2, rows.get(0).path("id").asInt());
        assertEquals(1, rows.get(1).path("id").asInt());
        var unknown = rows.get(2);
        assertEquals(0, unknown.path("time").asInt());
        assertTrue(unknown.path("user").isNull());
        assertTrue(unknown.path("ip").isNull());
        assertTrue(unknown.path("sourcePath").isNull());
        assertEquals("/var/www/synthetic", unknown.path("path").asText());
        assertEquals("unregistered", view.path("sourcePathAvailability").asText());
        assertEquals(snapshot.sha256(), evidence.readLinux(target(dir)).sha256());
        assertArrayEquals(original, Files.readAllBytes(file));
    }

    @Test
    void rejectsAnEmptyHistoricalBatch(@TempDir Path dir) throws Exception {
        createDatabase(dir);
        assertThrows(IOException.class, () -> evidence.readLinux(target(dir)));
    }

    @Test
    void clipsLinuxPromptOnWholeRowsAtUtf8Limit(@TempDir Path dir) throws Exception {
        var file = createDatabase(dir);
        String[] sources = {"AccountAudit", "CronJobsInfo", "LnPersist", "StartUpInfo", "authorized_keysFileInfo",
                "CommandHistory", "HostInfo", "NetworkConnectionInfo", "ProcessesInfo", "ServiceFilesInfo",
                "LinuxFilesinfo", "AuditLog", "Syslog"};
        try (var conn = DriverManager.getConnection("jdbc:sqlite:" + file);
             var sql = conn.prepareStatement("INSERT INTO linux_event VALUES (?,?,NULL,1,?,?,NULL,?,NULL,?)")) {
            int id = 1;
            for (String source : sources) {
                for (int row = 0; row < 4; row++) {
                    sql.setInt(1, id++);
                    sql.setString(2, source);
                    sql.setString(3, "主".repeat(100));
                    sql.setString(4, "人".repeat(100));
                    sql.setString(5, "路".repeat(300));
                    sql.setString(6, "证".repeat(400));
                    sql.addBatch();
                }
            }
            sql.executeBatch();
        }
        var snapshot = evidence.readLinux(target(dir));
        assertEquals(52, snapshot.eventCount());
        assertTrue(snapshot.prompt().getBytes(StandardCharsets.UTF_8).length <= Evidence.LIMIT);
        assertTrue(json.readTree(snapshot.prompt()).path("samplesTruncated").asBoolean());
    }

    private GovernanceCustody.Target target(Path dir) {
        return new GovernanceCustody.Target(null, false, null, null, dir, json.nullNode());
    }

    private static Path createDatabase(Path dir) throws SQLException {
        Path path = dir.resolve("linux.db");
        try (var connection = DriverManager.getConnection("jdbc:sqlite:" + path);
             var sql = connection.createStatement()) {
            sql.execute("""
                    CREATE TABLE linux_event(id INTEGER PRIMARY KEY,source TEXT NOT NULL,kind TEXT,time INTEGER NOT NULL,
                        hostname TEXT,user TEXT,ip TEXT,path TEXT,content TEXT,summary TEXT)
                    """);
        }
        return path;
    }
}
