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
class DatabaseQueryService {
    record Filters(Long page, Long perPage, String source, String kind, String ip, String user,
                   Long timeStart, Long timeEnd, String keyword, String fuzzy, String timeMode) {
        Filters(Long page, Long perPage, String source, String kind, String ip, String user,
                Long timeStart, Long timeEnd, String keyword, String fuzzy) {
            this(page, perPage, source, kind, ip, user, timeStart, timeEnd, keyword, fuzzy, null);
        }
    }

    record Event(long id, String source, String kind, long time, String ip, String hostname,
                 String user, String program, String service, String summary, String content) {}

    private static final String COLUMNS = "id, source, kind, time, ip, hostname, username, program, service, summary, content";
    private static final String READY = """
            SELECT EXISTS (SELECT 1 FROM batch_events WHERE batch_id=? AND module='database' AND status='ready')
            """;

    private final JdbcTemplate jdbc;
    private final ObjectMapper json;

    DatabaseQueryService(JdbcTemplate jdbc, ObjectMapper json) {
        this.jdbc = jdbc;
        this.json = json;
    }

    List<JsonNode> batches() throws IOException {
        var result = new ArrayList<JsonNode>();
        for (String meta : jdbc.queryForList("""
                SELECT b.meta::text FROM batches b JOIN batch_events e ON e.batch_id=b.id
                WHERE b.module='database' AND b.meta->>'importer'='spring'
                  AND e.module='database' AND e.status='ready'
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
        return events(jdbc, batch, filters, false);
    }

    static Map<String, Object> legacyEvents(JdbcTemplate database, Filters filters) {
        return events(database, null, filters, true);
    }

    private static Map<String, Object> events(JdbcTemplate database, UUID batch, Filters filters, boolean legacy) {
        long page = Math.max(1, filters.page());
        long perPage = Math.min(500, Math.max(1, filters.perPage()));
        long offset = (page - 1) > Long.MAX_VALUE / perPage ? Long.MAX_VALUE : (page - 1) * perPage;

        var where = new QueryPredicates(batch);
        String user = legacy ? "user" : "username";
        QueryPredicates undatedWhere;
        if (filters.fuzzy() != null) {
            if (legacy) {
                String pattern = QueryPredicates.literalPattern(filters.fuzzy());
                where.clauses.add("(content LIKE ? ESCAPE '\\' OR summary LIKE ? ESCAPE '\\' OR program LIKE ? ESCAPE '\\' OR ip LIKE ? ESCAPE '\\')");
                where.args.addAll(List.of(pattern, pattern, pattern, pattern));
            } else {
                where.like("search_text", filters.fuzzy());
            }
            undatedWhere = where.copy();
        } else {
            where.text("source = ?", filters.source());
            where.text("kind = ?", filters.kind());
            where.like("ip", filters.ip());
            where.like(user, filters.user());
            if (filters.keyword() != null && !filters.keyword().isEmpty()) {
                String pattern = QueryPredicates.literalPattern(filters.keyword());
                where.clauses.add("(summary ILIKE ? ESCAPE '\\' OR content ILIKE ? ESCAPE '\\' OR program ILIKE ? ESCAPE '\\')");
                where.args.addAll(List.of(pattern, pattern, pattern));
            }
            undatedWhere = where.copy();
            where.timeRange(filters.timeStart(), filters.timeEnd(), filters.timeMode());
        }
        undatedWhere.clauses.add("time <= 0");
        String undatedPred = String.join(" AND ", undatedWhere.clauses);
        if (legacy) undatedPred = undatedPred.replace(" ILIKE ", " LIKE ");
        String table = legacy ? "database_event" : "ev_database";
        Long undated = database.queryForObject("SELECT COUNT(*) FROM " + table + " WHERE " + undatedPred,
                Long.class, undatedWhere.args.toArray());

        String predicates = String.join(" AND ", where.clauses);
        if (legacy) predicates = predicates.replace(" ILIKE ", " LIKE ");
        String from = " FROM " + table + (predicates.isEmpty() ? "" : " WHERE " + predicates);
        Long total = database.queryForObject("SELECT COUNT(*)" + from, Long.class, where.args.toArray());
        where.args.add(perPage);
        where.args.add(offset);
        String columns = legacy ? COLUMNS.replace("username", "user") : COLUMNS;
        var data = database.query("SELECT " + columns + from + " ORDER BY time ASC, id ASC LIMIT ? OFFSET ?",
                (row, index) -> new Event(row.getLong(1), row.getString(2), row.getString(3),
                        row.getLong(4), row.getString(5), row.getString(6), row.getString(7),
                        row.getString(8), row.getString(9), row.getString(10), row.getString(11)),
                where.args.toArray());
        return Map.of("total", total, "undatedCount", undated, "data", data);
    }
}
