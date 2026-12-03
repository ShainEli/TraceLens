package io.tracelens.importer;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.ObjectReader;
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
class EdrQueryService {
    record Filters(String table, Long page, Long perPage, String q) {}
    record Table(String table, long rows) {}
    private record Structure(JsonNode columns, JsonNode definitions) {}
    private record Row(long id, JsonNode data, String sourcePath) {}

    private final JdbcTemplate jdbc;
    private final ObjectReader json;

    EdrQueryService(JdbcTemplate jdbc, ObjectMapper json) {
        this.jdbc = jdbc;
        this.json = json.reader().with(DeserializationFeature.USE_BIG_DECIMAL_FOR_FLOATS);
    }

    List<JsonNode> batches() {
        return jdbc.query("""
                SELECT b.meta::text FROM batches b JOIN batch_events e ON e.batch_id=b.id
                WHERE b.module='edr' AND b.meta->>'importer'='spring'
                  AND e.module='edr' AND e.status='ready'
                ORDER BY b.id
                """, (row, index) -> parse(row.getString(1)));
    }

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ, timeout = 25)
    public Map<String, List<Table>> tables(UUID batch) {
        requireReady(batch);
        return Map.of("tables", jdbc.query("""
                SELECT table_name, rows FROM ev_edr_tables WHERE batch_id=? ORDER BY table_name
                """, (row, index) -> new Table(row.getString(1), row.getLong(2)), batch));
    }

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ, timeout = 25)
    public Map<String, Object> rows(UUID batch, Filters filters) {
        return rows(batch, filters, false);
    }

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ, timeout = 25)
    public Map<String, Object> rowsWithReferences(UUID batch, Filters filters) {
        return rows(batch, filters, true);
    }

    private Map<String, Object> rows(UUID batch, Filters filters, boolean includeIds) {
        if (filters.table() == null || filters.page() == null || filters.perPage() == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        }
        requireReady(batch);
        var structures = jdbc.query("""
                SELECT columns::text, column_defs::text FROM ev_edr_tables WHERE batch_id=? AND table_name=?
                """, (row, index) -> new Structure(parse(row.getString(1)), parse(row.getString(2))),
                batch, filters.table());
        if (structures.isEmpty() || structures.get(0).columns().isEmpty()) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }
        var structure = structures.get(0);
        long page = Math.max(1, filters.page());
        long size = Math.min(500, Math.max(1, filters.perPage()));
        long offset = page - 1 > Long.MAX_VALUE / size ? Long.MAX_VALUE : (page - 1) * size;
        var where = new QueryPredicates(batch);
        where.add("table_name = ?", filters.table());
        where.like("vals_text", filters.q());
        String from = " FROM ev_edr_rows WHERE " + String.join(" AND ", where.clauses);
        Long total = jdbc.queryForObject("SELECT COUNT(*)" + from, Long.class, where.args.toArray());
        where.args.add(size);
        where.args.add(offset);
        var rows = jdbc.query("SELECT id, row::text, source_path" + from + " ORDER BY id DESC LIMIT ? OFFSET ?",
                (row, index) -> new Row(row.getLong(1), parse(row.getString(2)), row.getString(3)), where.args.toArray());

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("total", total);
        result.put("columns", structure.columns());
        result.put("data", rows.stream().map(Row::data).toList());
        if (includeIds) result.put("rowIds", rows.stream().map(Row::id).toList());
        if (structure.definitions() != null) {
            result.put("columnDefs", structure.definitions());
        }
        if (structure.definitions() != null || rows.stream().anyMatch(row -> row.sourcePath() != null)) {
            result.put("sourcePaths", rows.stream().map(Row::sourcePath).toList());
        }
        return result;
    }

    private void requireReady(UUID batch) {
        if (!Boolean.TRUE.equals(jdbc.queryForObject("""
                SELECT EXISTS(SELECT 1 FROM batch_events WHERE batch_id=? AND module='edr' AND status='ready')
                """, Boolean.class, batch))) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }
    }

    private JsonNode parse(String value) {
        if (value == null) return null;
        try {
            return json.readTree(value);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Invalid EDR JSON in PostgreSQL", e);
        }
    }
}
