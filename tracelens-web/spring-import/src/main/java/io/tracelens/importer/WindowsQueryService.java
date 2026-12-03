package io.tracelens.importer;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
class WindowsQueryService {
    record Filters(Long page, Long perPage, String sourceFile, Long eventId, String ip, String user,
                   Long timeStart, Long timeEnd, String keyword, Boolean group, String fuzzy, String timeMode) {
        Filters(Long page, Long perPage, String sourceFile, Long eventId, String ip, String user,
                Long timeStart, Long timeEnd, String keyword, Boolean group, String fuzzy) {
            this(page, perPage, sourceFile, eventId, ip, user, timeStart, timeEnd, keyword, group, fuzzy, null);
        }
    }

    private static final String COLUMNS = "id, source_file, record_id, time, event_id, provider, channel, level, login_type, username, ip, summary";
    private static final String GROUP_KEYS = "event_id, COALESCE(ip,''), left(COALESCE(summary,''),60)";
    private static final String READY = "SELECT EXISTS (SELECT 1 FROM batch_events WHERE batch_id=? AND module='windows' AND status='ready')";

    private final JdbcTemplate jdbc;
    private final ObjectMapper json;

    WindowsQueryService(JdbcTemplate jdbc, ObjectMapper json) {
        this.jdbc = jdbc;
        this.json = json;
    }

    List<JsonNode> batches() throws IOException {
        var result = new ArrayList<JsonNode>();
        for (String meta : jdbc.queryForList(
                "SELECT meta::text FROM batches WHERE module='windows' AND meta->>'importer'='spring' ORDER BY id", String.class)) {
            result.add(json.readTree(meta));
        }
        return result;
    }

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ, timeout = 25)
    public Map<String, Object> events(UUID batch, Filters filters) {
        if (filters.page() == null || filters.perPage() == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        }
        requireReady(batch);
        long page = Math.max(1, filters.page());
        long perPage = Math.min(500, Math.max(1, filters.perPage()));
        long offset = (page - 1) > Long.MAX_VALUE / perPage ? Long.MAX_VALUE : (page - 1) * perPage;

        var where = new QueryPredicates(batch);
        // WEB-003：category: 前缀按来源归类取数（认旧格式 + TLSC），否则精确匹配
        String sourceClause = EventSource.sourceFilterClause(filters.sourceFile());
        if (sourceClause != null) where.clauses.add(sourceClause);
        else where.text("source_file = ?", filters.sourceFile());
        where.add("event_id = ?", filters.eventId());
        where.like("ip", filters.ip());
        where.like("username", filters.user());
        where.like("summary", filters.keyword());
        where.like("search_text", filters.fuzzy());
        var undatedWhere = where.copy();
        undatedWhere.clauses.add("time <= 0");
        where.timeRange(filters.timeStart(), filters.timeEnd(), filters.timeMode());

        String from = " FROM ev_windows WHERE " + String.join(" AND ", where.clauses);
        boolean grouped = Boolean.TRUE.equals(filters.group());
        String groupBy = " GROUP BY " + GROUP_KEYS;
        String countSource = grouped ? " FROM (SELECT 1" + from + groupBy + ") grouped_events" : from;
        Long total = jdbc.queryForObject("SELECT COUNT(*)" + countSource, Long.class, where.args.toArray());
        Long undated = jdbc.queryForObject("SELECT COUNT(*) FROM ev_windows WHERE " + String.join(" AND ", undatedWhere.clauses),
                Long.class, undatedWhere.args.toArray());

        where.args.add(perPage);
        where.args.add(offset);
        if (grouped) {
            var data = jdbc.query("SELECT " + GROUP_KEYS + ", COUNT(*), MIN(time), MAX(time)" + from + groupBy
                            + " ORDER BY 4 DESC, 1 NULLS FIRST, 2, 3 LIMIT ? OFFSET ?",
                    (row, index) -> groupRow(row), where.args.toArray());
            return Map.of("total", total, "undatedCount", undated, "data", data, "grouped", true);
        }
        var data = jdbc.query("SELECT " + COLUMNS + from + " ORDER BY time DESC, id DESC LIMIT ? OFFSET ?",
                (row, index) -> eventRow(row), where.args.toArray());
        return Map.of("total", total, "undatedCount", undated, "data", data);
    }

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ, timeout = 25)
    public Map<String, Object> detail(UUID batch, long id) throws IOException {
        requireReady(batch);
        var rows = jdbc.query("SELECT " + COLUMNS + ", data_json::text, source_path, computer FROM ev_windows WHERE batch_id=? AND id=?",
                (row, index) -> {
                    var result = eventRow(row);
                    result.put("data", row.getString(13));
                    String path = row.getString(14);
                    if (path != null) result.put("sourcePath", path);
                    String computer = row.getString(15);
                    if (computer != null) result.put("computer", computer);
                    return result;
                }, batch, id);
        if (rows.isEmpty()) throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        var result = rows.get(0);
        String data = (String) result.get("data");
        result.put("data", data == null ? null : json.readTree(data));
        return result;
    }

    private void requireReady(UUID batch) {
        if (!Boolean.TRUE.equals(jdbc.queryForObject(READY, Boolean.class, batch))) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }
    }

    private static Map<String, Object> eventRow(ResultSet row) throws SQLException {
        var result = new LinkedHashMap<String, Object>();
        result.put("id", row.getLong(1));
        result.put("sourceFile", row.getString(2));
        result.put("recordId", row.getObject(3, Long.class));
        result.put("time", row.getLong(4));
        result.put("eventId", row.getObject(5, Long.class));
        result.put("provider", row.getString(6));
        result.put("channel", row.getString(7));
        result.put("level", row.getObject(8, Long.class));
        result.put("loginType", row.getObject(9, Long.class));
        result.put("user", row.getString(10));
        result.put("ip", row.getString(11));
        result.put("summary", row.getString(12));
        return result;
    }

    private static Map<String, Object> groupRow(ResultSet row) throws SQLException {
        var result = new LinkedHashMap<String, Object>();
        result.put("eventId", row.getObject(1, Long.class));
        result.put("ip", row.getString(2));
        result.put("key", row.getString(3));
        result.put("count", row.getLong(4));
        result.put("t0", row.getLong(5));
        result.put("t1", row.getLong(6));
        return result;
    }
}
