package io.tracelens.importer;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.DriverManager;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ReadersTest {
    @TempDir Path batch;
    private final Readers readers = new Readers(null);

    @Test
    void legacyWindowsSearchAndTimelineHaveStableOrderAndLiteralFilters() throws Exception {
        Path database = batch.resolve("win.db");
        try (var db = DriverManager.getConnection("jdbc:sqlite:" + database); var sql = db.createStatement()) {
            // Older databases can lack the optional FTS index and display-only columns.
            sql.executeUpdate("""
                    CREATE TABLE windows_event (id INTEGER PRIMARY KEY,time INTEGER,event_id INTEGER,ip TEXT,user TEXT,summary TEXT)
                    """);
            sql.executeUpdate("""
                    INSERT INTO windows_event VALUES
                    (1,1700000000,4625,'192.0.2.11','alpha','probe %_'),
                    (2,1700000000,7045,'192.0.2.11','alpha','probe is ordinary'),
                    (3,0,NULL,NULL,'beta','probe %_'),
                    (4,1700000001,4688,'192.0.2.12','alpha','probe %_')
                    """);
        }
        byte[] frozen = Files.readAllBytes(database);
        var scope = new Readers.Batch("windows", null, batch);
        var search = readers.search(scope, "%_", 2);
        assertEquals(3, search.total());
        assertEquals(List.of(4L, 1L), search.rows().stream().map(Readers.Row::id).toList());
        assertEquals(4, readers.search(scope, "probe", 20).total());
        var timeline = readers.timeline(scope, new Readers.Filter(null, null, "%_", "192.0.2.", "alpha"), 1);
        assertTrue(timeline.truncated());
        assertEquals(1L, timeline.rows().get(0).id());
        assertEquals("登录失败", timeline.rows().get(0).kind());
        assertNull(timeline.rows().get(0).sourcePath());
        assertEquals("进程创建", readers.lookup(scope, "windows_event", 4L).kind());
        assertNull(readers.lookup(scope, "linux_event", 4L));
        var entity = readers.entity(scope, "ip", "192.0.2.11");
        assertEquals(2, entity.total());
        assertEquals(1700000000L, entity.first());
        assertEquals(1700000000L, entity.last());
        assertEquals(2L, entity.users().get("alpha"));
        assertEquals(1L, entity.types().get("Windows 事件 4625"));
        assertEquals(List.of(1L, 2L), entity.samples().stream().map(Readers.Row::id).toList());
        assertEquals(0L, readers.entity(scope, "ip", "192.0.2.1").total());
        assertArrayEquals(frozen, Files.readAllBytes(database));
    }

    @Test
    void edrNormalizesTimeAndKeepsNativeRowIdentitiesWhenOptionalTablesAreMissing() throws Exception {
        try (var db = DriverManager.getConnection("jdbc:sqlite:" + batch.resolve("edr.db")); var sql = db.createStatement()) {
            sql.executeUpdate("CREATE TABLE NET_CONNECT_OPERATOR (c_time TEXT,dst_ip TEXT,src_ip TEXT,dst_port TEXT)");
            sql.executeUpdate("""
                    INSERT INTO NET_CONNECT_OPERATOR VALUES
                    ('1700000000123','192.0.2.31','192.0.2.30','443'),
                    ('1700000002','192.0.2.31','192.0.2.30','443'),
                    ('invalid','192.0.2.31','192.0.2.30','443'),
                    ('0','192.0.2.31','192.0.2.30','443')
                    """);
            sql.executeUpdate("CREATE TABLE gen_schtask_create (c_time INTEGER,name TEXT,path TEXT)");
            sql.executeUpdate("INSERT INTO gen_schtask_create VALUES (1700000001000,'marker','/controlled/a_%_.sh')");
        }
        var scope = new Readers.Batch("edr", null, batch);
        var rows = readers.timeline(scope, new Readers.Filter(null, null, null, null, null), 20).rows();
        assertEquals(List.of(1700000000L, 1700000001L, 1700000002L), rows.stream().map(Readers.Row::time).toList());
        assertEquals(List.of("NET_CONNECT_OPERATOR", "gen_schtask_create", "NET_CONNECT_OPERATOR"),
                rows.stream().map(Readers.Row::table).toList());
        assertEquals(List.of(1L, 1L, 2L), rows.stream().map(Readers.Row::id).toList());
        assertEquals(1, readers.timeline(scope, new Readers.Filter(null, null, null, "192.0.2.30", null),
                1).rows().size());
        assertTrue(readers.timeline(scope, new Readers.Filter(null, null, null, "192.0.2.30", null),
                1).truncated());
        assertEquals(4, readers.search(scope, "192.0.2.30", 5).total());
        assertEquals(3L, readers.lookup(scope, "NET_CONNECT_OPERATOR", 3L).id());
        assertEquals("计划任务创建", readers.lookup(scope, "gen_schtask_create", 1L).kind());
        assertNull(readers.lookup(scope, "sqlite_master", 1L));
    }

    @Test
    void middlewareSearchDoesNotMixInErrorRowsButExactLookupDoes() throws Exception {
        try (var db = DriverManager.getConnection("jdbc:sqlite:" + batch.resolve("log.db")); var sql = db.createStatement()) {
            sql.executeUpdate("""
                    CREATE TABLE MiddlewareAccessLog (id INTEGER PRIMARY KEY, 时间 INTEGER,  源IP TEXT,
                        方法 TEXT, URI BLOB, 状态码 INTEGER, UserAgent BLOB)
                    """);
            sql.executeUpdate("""
                    INSERT INTO MiddlewareAccessLog VALUES (2,1700000000,'192.0.2.50','GET',X'2F255F',404,NULL)
                    """);
            sql.executeUpdate("""
                    CREATE TABLE MiddlewareErrorEvent (id INTEGER PRIMARY KEY,file TEXT,line_no INTEGER,kind TEXT,ip TEXT,content TEXT)
                    """);
            sql.executeUpdate("""
                    INSERT INTO MiddlewareErrorEvent VALUES (2,'service.log',8,'synthetic',NULL,'error-only needle %_')
                    """);
        }
        var scope = new Readers.Batch("middleware", null, batch);
        assertEquals(1, readers.search(scope, "%_", 5).total());
        assertEquals(0, readers.search(scope, "error-only", 5).total());
        assertEquals("service.log:8", readers.lookup(scope, "MiddlewareErrorEvent", 2L).desc());
        var filters = new Readers.Filter(1700000000L, 1700000000L, "%_", "192.0.2.50", null);
        assertEquals("异常请求", readers.timeline(scope, filters, 5).rows().get(0).kind());
        assertTrue(readers.timeline(scope, new Readers.Filter(null, null, null, null, "username"), 5)
                .rows().isEmpty());
    }

    @Test
    void edrCorrelatesWithinBatchWithoutDuplicatingRowsAndKeepsOptionalEvidencePath() throws Exception {
        try (var db = DriverManager.getConnection("jdbc:sqlite:" + batch.resolve("edr.db")); var sql = db.createStatement()) {
            sql.executeUpdate("""
                    CREATE TABLE files (id INTEGER PRIMARY KEY,hash TEXT,file TEXT);
                    """);
            sql.executeUpdate("INSERT INTO files VALUES (1,'f1','/controlled/needle_%_'),(2,'f1','/other')");
            sql.executeUpdate("CREATE TABLE processes (id INTEGER PRIMARY KEY,hash TEXT,p_path_hash TEXT)");
            sql.executeUpdate("INSERT INTO processes VALUES (1,'p1','f1'),(2,'p1','f2')");
            sql.executeUpdate("""
                    CREATE TABLE dns_operator (
                        id INTEGER PRIMARY KEY,c_time INTEGER,name TEXT,results TEXT,src_hash TEXT,source_path TEXT)
                    """);
            sql.executeUpdate("""
                    INSERT INTO dns_operator VALUES
                    (8,1700000000000,'probe.example','192.0.2.1','p1','evidence/derived%data.jsonl')
                    """);
        }
        var scope = new Readers.Batch("edr", null, batch);
        var timeline = readers.timeline(scope, new Readers.Filter(null, null, "%_", null, "needle"), 10);
        assertFalse(timeline.truncated());
        assertEquals(1, timeline.rows().size());
        assertEquals(8, timeline.rows().get(0).id());
        assertEquals("/controlled/needle_%_", timeline.rows().get(0).actor());
        assertEquals("evidence/derived%data.jsonl",
                readers.lookup(scope, "dns_operator", 8).sourcePath());
        assertEquals(1, readers.search(scope, "probe.example", 10).total());
    }
}
