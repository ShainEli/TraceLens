package io.tracelens.importer;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
class MiddlewareQueryService {
    record Filters(Long page, Long perPage, String sourceIp, String method, Long status,
                   Long timeStart, Long timeEnd, String keyword, Boolean group, String fuzzy) {}

    record ErrorFilters(Long page, Long perPage, String kind, String ip, String q) {}

    record Event(long id, long time, String sourceIp, Long sourcePort, String method, String uri,
                 Long status, Long requestSize, Long responseSize, Long responseTime, String referer,
                 String userAgent, String middlewareType) {}

    record Group(String ip, String method, long status, String key, long count, long t0, long t1) {}

    record ErrorEvent(long id, String file, Long lineNo, String kind, String ip, String content) {}

    private static final String COLUMNS = "id, time, source_ip, source_port, method, uri, status, request_size, "
            + "response_size, response_time, referer, user_agent, middleware_type";
    private static final String GROUP_KEYS = "COALESCE(source_ip,''), COALESCE(method,''), COALESCE(status,-1), "
            + "left(COALESCE(uri,''),60)";
    private static final String LEGACY_ACCESS = """
            (SELECT id,时间 AS time,源IP AS source_ip,源端口 AS source_port,方法 AS method,CAST(URI AS TEXT) AS uri,
                    状态码 AS status,请求大小 AS request_size,响应大小 AS response_size,响应耗时 AS response_time,
                    CAST(Refer AS TEXT) AS referer,CAST(UserAgent AS TEXT) AS user_agent,中间件类型 AS middleware_type
             FROM MiddlewareAccessLog) legacy_access
            """;
    private static final String READY = """
            SELECT EXISTS (SELECT 1 FROM batch_events WHERE batch_id=? AND module='middleware' AND status='ready')
            """;

    private record Page(long limit, long offset) {
        static Page of(Long page, Long perPage) {
            if (page == null || perPage == null) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
            }
            long limit = Math.min(500, Math.max(1, perPage));
            long index = Math.max(1, page) - 1;
            return new Page(limit, index > Long.MAX_VALUE / limit ? Long.MAX_VALUE : index * limit);
        }

        Object[] bind(QueryPredicates where) {
            var args = new ArrayList<>(where.args);
            args.add(limit);
            args.add(offset);
            return args.toArray();
        }
    }

    private final JdbcTemplate jdbc;
    private final ObjectMapper json;

    MiddlewareQueryService(JdbcTemplate jdbc, ObjectMapper json) {
        this.jdbc = jdbc;
        this.json = json;
    }

    List<JsonNode> batches() throws IOException {
        var result = new ArrayList<JsonNode>();
        for (String meta : jdbc.queryForList("""
                SELECT b.meta::text FROM batches b JOIN batch_events e ON e.batch_id=b.id
                WHERE b.module='middleware' AND b.meta->>'importer'='spring'
                  AND e.module='middleware' AND e.status='ready'
                ORDER BY b.id
                """, String.class)) {
            result.add(json.readTree(meta));
        }
        return result;
    }

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ, timeout = 25)
    public Map<String, Object> events(UUID batch, Filters filters) {
        Page page = Page.of(filters.page(), filters.perPage());
        requireReady(batch);
        var where = accessPredicates(batch, filters);
        where.like("search_text", filters.fuzzy());
        return access(jdbc, "ev_middleware", where, page, Boolean.TRUE.equals(filters.group()), false);
    }

    static Map<String, Object> legacyEvents(JdbcTemplate database, Filters filters) {
        Page page = Page.of(filters.page(), filters.perPage());
        var where = accessPredicates(null, filters);
        String fuzzy = filters.fuzzy();
        if (fuzzy != null && !fuzzy.isEmpty()) {
            if (fuzzy.codePointCount(0, fuzzy.length()) >= 3) {
                var fts = accessPredicates(null, filters);
                fts.add("id IN (SELECT rowid FROM log_fts WHERE log_fts MATCH ?)", "\"" + fuzzy.replace("\"", "\"\"") + "\"");
                try {
                    return access(database, LEGACY_ACCESS, fts, page, false, true);
                } catch (DataAccessException indexUnavailable) {
                    // Older SQLite batches may lack the optional FTS index.
                }
            }
            var columns = List.of("uri", "source_ip", "user_agent", "referer", "method");
            where.clauses.add("(" + String.join(" OR ", columns.stream()
                    .map(column -> column + " LIKE ? ESCAPE '\\'").toList()) + ")");
            columns.forEach(column -> where.args.add(QueryPredicates.literalPattern(fuzzy)));
        }
        return access(database, LEGACY_ACCESS, where, page, Boolean.TRUE.equals(filters.group()), true);
    }

    private static QueryPredicates accessPredicates(UUID batch, Filters filters) {
        var where = new QueryPredicates(batch);
        where.like("source_ip", filters.sourceIp());
        where.text("method = ?", filters.method());
        where.add("status = ?", filters.status());
        where.add("time >= ?", filters.timeStart());
        where.add("time <= ?", filters.timeEnd());
        where.like("uri", filters.keyword());
        return where;
    }

    private static Map<String, Object> access(JdbcTemplate db, String table, QueryPredicates where,
                                               Page page, boolean grouped, boolean legacy) {
        String from = from(table, where, legacy);
        if (grouped) {
            String groupKeys = legacy ? GROUP_KEYS.replace("left(COALESCE(uri,''),60)", "substr(COALESCE(uri,''),1,60)")
                    : GROUP_KEYS;
            String groupBy = " GROUP BY " + groupKeys;
            Long total = count(db, " FROM (SELECT 1" + from + groupBy + ") grouped_events", where);
            var data = db.query("SELECT " + groupKeys + ", COUNT(*), MIN(time), MAX(time)" + from + groupBy
                            + " ORDER BY 5 DESC, 1, 2, 3, 4 LIMIT ? OFFSET ?",
                    (row, index) -> new Group(row.getString(1), row.getString(2), row.getLong(3), row.getString(4),
                            row.getLong(5), row.getLong(6), row.getLong(7)), page.bind(where));
            return Map.of("total", total, "data", data, "grouped", true);
        }
        Long total = count(db, from, where);
        var data = db.query("SELECT " + COLUMNS + from + " ORDER BY time DESC, id DESC LIMIT ? OFFSET ?",
                (row, index) -> new Event(row.getLong(1), row.getLong(2), row.getString(3),
                        optional(row, 4), row.getString(5), row.getString(6),
                        optional(row, 7), optional(row, 8), optional(row, 9),
                        optional(row, 10), row.getString(11), row.getString(12), row.getString(13)),
                page.bind(where));
        return Map.of("total", total, "data", data);
    }

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ, timeout = 25)
    public Map<String, Object> errors(UUID batch, ErrorFilters filters) {
        Page page = Page.of(filters.page(), filters.perPage());
        requireReady(batch);
        return errors(jdbc, batch, filters, page, false);
    }

    static Map<String, Object> legacyErrors(JdbcTemplate database, ErrorFilters filters) {
        var page = Page.of(filters.page(), filters.perPage());
        Integer tables = database.queryForObject("""
                SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='MiddlewareErrorEvent' COLLATE NOCASE
                """, Integer.class);
        if (tables == null || tables == 0) return Map.of("total", 0L, "data", List.of());
        return errors(database, null, filters, page, true);
    }

    private static Map<String, Object> errors(JdbcTemplate db, UUID batch, ErrorFilters filters, Page page, boolean legacy) {
        var where = new QueryPredicates(batch);
        where.text("kind = ?", filters.kind());
        where.like("ip", filters.ip());
        where.like("content", filters.q());

        String from = from(legacy ? "MiddlewareErrorEvent" : "ev_middleware_errors", where, legacy);
        Long total = count(db, from, where);
        var data = db.query("SELECT id, file, line_no, kind, ip, content" + from + " ORDER BY id ASC LIMIT ? OFFSET ?",
                (row, index) -> new ErrorEvent(row.getLong(1), row.getString(2), optional(row, 3),
                        row.getString(4), row.getString(5), row.getString(6)), page.bind(where));
        return Map.of("total", total, "data", data);
    }

    private void requireReady(UUID batch) {
        if (!Boolean.TRUE.equals(jdbc.queryForObject(READY, Boolean.class, batch))) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }
    }

    private static String from(String table, QueryPredicates where, boolean legacy) {
        String clauses = String.join(" AND ", where.clauses);
        if (legacy) clauses = clauses.replace(" ILIKE ", " LIKE ");
        return " FROM " + table + (clauses.isEmpty() ? "" : " WHERE " + clauses);
    }

    private static Long optional(ResultSet row, int column) throws SQLException {
        long value = row.getLong(column);
        return row.wasNull() ? null : value;
    }

    private static Long count(JdbcTemplate db, String from, QueryPredicates where) {
        return db.queryForObject("SELECT COUNT(*)" + from, Long.class, where.args.toArray());
    }
}
