package io.tracelens.importer;

import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.file.Path;
import java.sql.DriverManager;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.SingleConnectionDataSource;

/** WEB-003：无时间事件口径与来源归类（认旧格式 + TLSC）回归测试。 */
class WebUndatedTimeFixTest {
    private final ObjectMapper json = new ObjectMapper();

    @Test
    void eventSourceCategoriesCoverBothFormats() {
        assertTrue(EventSource.categoryCondition("task").contains("tlsc:win_task"));
        assertTrue(EventSource.categoryCondition("task").contains("taskschedule"));
        assertTrue(EventSource.categoryCondition("download").contains("tlsc:sys_browser"));
        assertTrue(EventSource.categoryCondition("run").contains("tlsc:win_last_activity"));
        assertNull(EventSource.categoryCondition("unknown"));
        assertNotNull(EventSource.sourceFilterClause("category:task"));
        assertNull(EventSource.sourceFilterClause("category:unknown"), "未知类别回退精确匹配");
        assertNull(EventSource.sourceFilterClause("Security.evtx"), "普通来源名走精确匹配");
        assertNull(EventSource.sourceFilterClause(null));
    }

    @Test
    void categoryConditionMatchesLegacyAndTlsc(@TempDir Path dir) throws Exception {
        Path db = dir.resolve("win.db");
        try (var c = DriverManager.getConnection("jdbc:sqlite:" + db); var s = c.createStatement()) {
            s.executeUpdate("CREATE TABLE windows_event(source_file TEXT)");
            s.executeUpdate("INSERT INTO windows_event VALUES ('TaskSchedule.json'),('tlsc:win_task'),"
                    + "('download.json'),('tlsc:sys_browser'),('LastActivity.json'),('tlsc:win_last_activity'),('Security.evtx')");
            for (String[] pair : new String[][] {{"task", "2"}, {"download", "2"}, {"run", "2"}}) {
                try (var rs = s.executeQuery("SELECT COUNT(*) FROM windows_event WHERE " + EventSource.categoryCondition(pair[0]))) {
                    rs.next();
                    assertEquals(Integer.parseInt(pair[1]), rs.getInt(1), pair[0] + " 应认旧格式 + TLSC 各一行");
                }
            }
        }
    }

    @Test
    void windowsEvidenceCountsUnknownTimeAndExcludesZeroFromRange(@TempDir Path dir) throws Exception {
        Path db = dir.resolve("win.db");
        try (var c = DriverManager.getConnection("jdbc:sqlite:" + db); var s = c.createStatement()) {
            s.executeUpdate("CREATE TABLE windows_event(id INTEGER PRIMARY KEY, record_id INTEGER, event_id INTEGER,"
                    + " time INTEGER, channel TEXT, source_file TEXT, user TEXT, ip TEXT, login_type INTEGER, summary TEXT)");
            s.executeUpdate("INSERT INTO windows_event VALUES (1,1,4625,0,'c','tlsc:win_console_history','u',NULL,NULL,'undated'),"
                    + "(2,2,4624,1700000000,'c','Security.evtx','u',NULL,NULL,'dated'),"
                    + "(3,3,4624,1700000050,'c','Security.evtx','u',NULL,NULL,'dated')");
        }
        var evidence = new Evidence(null, json);
        var snap = evidence.read(new GovernanceCustody.Target(null, false, null, null, dir, json.nullNode()));
        var view = json.readTree(snap.prompt());
        assertEquals(3, view.path("eventCount").asInt());
        assertEquals(1, view.path("unknownTimeCount").asInt(), "应统计无时间行");
        assertEquals(1700000000L, view.path("firstTime").asLong(), "时间范围排除 0");
        assertEquals(1700000050L, view.path("lastTime").asLong());
    }

    @Test
    void readersEntityExcludesZeroFromHistogramAndCountsUndated(@TempDir Path dir) throws Exception {
        Path db = dir.resolve("win.db");
        try (var c = DriverManager.getConnection("jdbc:sqlite:" + db); var s = c.createStatement()) {
            s.executeUpdate("CREATE TABLE windows_event(id INTEGER PRIMARY KEY, record_id INTEGER, event_id INTEGER,"
                    + " time INTEGER, provider TEXT, channel TEXT, source_file TEXT, user TEXT, ip TEXT, data_json TEXT, summary TEXT)");
            s.executeUpdate("INSERT INTO windows_event VALUES "
                    + "(1,1,0,0,'Autorun','','tlsc:sys_autorun','alice','10.0.0.9','{}','undated wmi'),"
                    + "(2,2,4624,1700000400,'Security','Security','Security.evtx','alice','10.0.0.9','{}','ok login')");
        }
        var readers = new Readers(null);
        var entity = readers.entity(new Readers.Batch("windows", null, dir), "ip", "10.0.0.9");
        assertEquals(2L, entity.total());
        assertEquals(1L, entity.undated(), "应统计无时间事件条数");
        assertEquals(1700000400L, entity.first());
        assertFalse(entity.hours().containsKey(0L), "直方图不得包含 hour=0 桶");
        assertEquals(1L, entity.hours().get((1700000400L / 3600L) * 3600L));

        var timeline = readers.timeline(new Readers.Batch("windows", null, dir),
                new Readers.Filter(null, null, null, "10.0.0.9", null), 100);
        assertEquals(1, timeline.rows().size(), "时间线应排除 time=0");
        assertEquals(1L, timeline.undated(), "时间线应准确上报排除的无时间条数");
    }

    @Test
    void databaseLegacyQuerySupportsThreeTimeModesAndUndatedCount(@TempDir Path dir) throws Exception {
        Path db = dir.resolve("db.db");
        try (var c = DriverManager.getConnection("jdbc:sqlite:" + db); var s = c.createStatement()) {
            s.executeUpdate("CREATE TABLE database_event(id INTEGER PRIMARY KEY, source TEXT, kind TEXT, time INTEGER,"
                    + " ip TEXT, hostname TEXT, user TEXT, program TEXT, service TEXT, summary TEXT, content TEXT)");
            s.executeUpdate("INSERT INTO database_event VALUES "
                    + "(1,'redis_aof','command',0,'10.0.0.1','','u','p','s','aof1','SET k v'),"
                    + "(2,'mysql','query',1700000100,'10.0.0.1','','u','p','s','q1','SELECT 1'),"
                    + "(3,'redis_aof','command',0,'10.0.0.1','','u','p','s','aof2','SET k2 v2')");
            var jdbc = new JdbcTemplate(new SingleConnectionDataSource(c, true));
            var all = DatabaseQueryService.legacyEvents(jdbc, new DatabaseQueryService.Filters(
                    1L, 20L, null, null, null, null, 1700000050L, 1700000200L, null, null, null));
            assertEquals(1L, all.get("total"));
            assertEquals(2L, all.get("undatedCount"));

            var include = DatabaseQueryService.legacyEvents(jdbc, new DatabaseQueryService.Filters(
                    1L, 20L, null, null, null, null, 1700000050L, 1700000200L, null, null, "include_undated"));
            assertEquals(3L, include.get("total"));
            assertEquals(2L, include.get("undatedCount"));

            var only = DatabaseQueryService.legacyEvents(jdbc, new DatabaseQueryService.Filters(
                    1L, 20L, null, null, null, null, 1700000050L, null, null, null, "undated"));
            assertEquals(2L, only.get("total"));
            assertEquals(2L, only.get("undatedCount"));
        }
    }
}
