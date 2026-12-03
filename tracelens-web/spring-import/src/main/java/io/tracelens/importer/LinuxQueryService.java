package io.tracelens.importer;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.util.ArrayList;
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
class LinuxQueryService {
    record Filters(Long page, Long perPage, String source, String kind, String ip, String user,
                   Long timeStart, Long timeEnd, String keyword, Boolean group, String fuzzy, String timeMode) {
        Filters(Long page, Long perPage, String source, String kind, String ip, String user,
                Long timeStart, Long timeEnd, String keyword, Boolean group, String fuzzy) {
            this(page, perPage, source, kind, ip, user, timeStart, timeEnd, keyword, group, fuzzy, null);
        }
    }

    record Event(long id, String source, String kind, long time, String hostname, String user,
                 String ip, String path, String summary) {}

    record Group(String source, String ip, String key, long count, long t0, long t1) {}

    private static final String COLUMNS = "id, source, kind, time, hostname, username, ip, path, summary";
    private static final String GROUP_KEYS = "source, COALESCE(ip,''), left(COALESCE(summary,''),60)";
    private static final String READY = "SELECT EXISTS (SELECT 1 FROM batch_events WHERE batch_id=? AND module='linux' AND status='ready')";

    private final JdbcTemplate jdbc;
    private final ObjectMapper json;

    LinuxQueryService(JdbcTemplate jdbc, ObjectMapper json) {
        this.jdbc = jdbc;
        this.json = json;
    }

    List<JsonNode> batches() throws IOException {
        var result = new ArrayList<JsonNode>();
        for (String meta : jdbc.queryForList("""
                SELECT b.meta::text FROM batches b JOIN batch_events e ON e.batch_id=b.id
                WHERE b.module='linux' AND b.meta->>'importer'='spring' AND e.module='linux' AND e.status='ready'
                ORDER BY b.id
                """, String.class)) {
            result.add(json.readTree(meta));
        }
        return result;
    }

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ, timeout = 25)
    public Map<String, Object> events(UUID batch, Filters filters) {
        if (filters.page() == null || filters.perPage() == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        }
        if (!Boolean.TRUE.equals(jdbc.queryForObject(READY, Boolean.class, batch))) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }
        long page = Math.max(1, filters.page());
        long perPage = Math.min(500, Math.max(1, filters.perPage()));
        long offset = (page - 1) > Long.MAX_VALUE / perPage ? Long.MAX_VALUE : (page - 1) * perPage;

        var where = new QueryPredicates(batch);
        where.text("source = ?", filters.source());
        where.text("kind = ?", filters.kind());
        where.like("ip", filters.ip());
        where.like("username", filters.user());
        where.like("summary", filters.keyword());
        where.like("search_text", filters.fuzzy());
        var undatedWhere = where.copy();
        undatedWhere.clauses.add("time <= 0");
        where.timeRange(filters.timeStart(), filters.timeEnd(), filters.timeMode());

        String from = " FROM ev_linux WHERE " + String.join(" AND ", where.clauses);
        boolean grouped = Boolean.TRUE.equals(filters.group());
        String groupBy = " GROUP BY " + GROUP_KEYS;
        String countSource = grouped ? " FROM (SELECT 1" + from + groupBy + ") grouped_events" : from;
        Long total = jdbc.queryForObject("SELECT COUNT(*)" + countSource, Long.class, where.args.toArray());
        Long undated = jdbc.queryForObject("SELECT COUNT(*) FROM ev_linux WHERE " + String.join(" AND ", undatedWhere.clauses),
                Long.class, undatedWhere.args.toArray());

        where.args.add(perPage);
        where.args.add(offset);
        if (grouped) {
            var data = jdbc.query("SELECT " + GROUP_KEYS + ", COUNT(*), MIN(time), MAX(time)" + from + groupBy
                            + " ORDER BY 4 DESC, 1, 2, 3 LIMIT ? OFFSET ?",
                    (row, index) -> new Group(row.getString(1), row.getString(2), row.getString(3),
                            row.getLong(4), row.getLong(5), row.getLong(6)), where.args.toArray());
            return Map.of("total", total, "undatedCount", undated, "data", data, "grouped", true);
        }
        var data = jdbc.query("SELECT " + COLUMNS + from + " ORDER BY time DESC, id DESC LIMIT ? OFFSET ?",
                (row, index) -> new Event(row.getLong(1), row.getString(2), row.getString(3),
                        row.getLong(4), row.getString(5), row.getString(6), row.getString(7),
                        row.getString(8), row.getString(9)), where.args.toArray());
        return Map.of("total", total, "undatedCount", undated, "data", data);
    }
}
