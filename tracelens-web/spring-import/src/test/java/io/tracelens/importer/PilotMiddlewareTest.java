package io.tracelens.importer;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.mock;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.DriverManager;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.jdbc.core.JdbcTemplate;

class PilotMiddlewareTest {
    @TempDir Path root;

    @Test
    void retainsBothLegacyStreamsAndReadOnlyBytes() throws Exception {
        var dir = Files.createDirectories(root.resolve("data/web/legacy"));
        Files.writeString(dir.resolve("meta.json"), "{\"id\":\"legacy\",\"totalLogs\":1,\"totalErrors\":1}");
        var db = dir.resolve("log.db");
        try (var connection = DriverManager.getConnection("jdbc:sqlite:" + db);
             var statement = connection.createStatement()) {
            statement.execute("""
                    CREATE TABLE MiddlewareAccessLog (id INTEGER PRIMARY KEY,时间 INTEGER,源IP TEXT,源端口 INTEGER,
                      方法 TEXT,URI BLOB,状态码 INTEGER,请求大小 INTEGER,响应大小 INTEGER,响应耗时 INTEGER,
                      Refer BLOB,UserAgent BLOB,中间件类型 TEXT)
                    """);
            statement.execute("INSERT INTO MiddlewareAccessLog VALUES (1,0,'192.0.2.1',NULL,'GET','/literal%_',200,0,0,0,NULL,NULL,'nginx')");
            statement.execute("""
                    CREATE TABLE MiddlewareErrorEvent (id INTEGER PRIMARY KEY,file TEXT,line_no INTEGER,
                      kind TEXT,ip TEXT,content TEXT)
                    """);
            statement.execute("INSERT INTO MiddlewareErrorEvent VALUES (1,'error.log',NULL,'sample',NULL,'fixture')");
        }
        byte[] before = Files.readAllBytes(db);
        var mapper = new ObjectMapper();
        var pilot = new PilotMiddleware(mock(JdbcTemplate.class), mapper, mock(MiddlewareQueryService.class), root);
        var empty = mapper.createObjectNode();
        assertEquals(1L, pilot.query("legacy", "middleware_get_log", empty).get("total"));
        assertEquals(1L, pilot.query("legacy", "middleware_get_errors", empty).get("total"));
        assertEquals(1L, pilot.query("legacy", "middleware_fuzzy_search", empty.put("q", "literal%_")).get("total"));
        assertEquals(0L, pilot.query("legacy", "middleware_fuzzy_search", empty.put("q", "literalXY")).get("total"));
        assertArrayEquals(before, Files.readAllBytes(db));
    }
}
