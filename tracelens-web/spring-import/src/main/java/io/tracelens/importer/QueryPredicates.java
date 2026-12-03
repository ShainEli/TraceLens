package io.tracelens.importer;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

final class QueryPredicates {
    final List<String> clauses = new ArrayList<>();
    final List<Object> args = new ArrayList<>();

    QueryPredicates(UUID batch) { add("batch_id = ?", batch); }

    private QueryPredicates() {}

    QueryPredicates copy() {
        var clone = new QueryPredicates();
        clone.clauses.addAll(clauses);
        clone.args.addAll(args);
        return clone;
    }

    void add(String clause, Object value) {
        if (value == null) return;
        clauses.add(clause);
        args.add(value);
    }

    /** TLSC-03 时间筛选三态：all(默认) | include_undated | undated。 */
    void timeRange(Long start, Long end, String mode) {
        if ("undated".equals(mode)) {
            clauses.add("time <= 0");
            return;
        }
        if ("include_undated".equals(mode)) {
            var range = new ArrayList<String>();
            if (start != null) {
                range.add("time >= ?");
                args.add(start);
            }
            if (end != null) {
                range.add("time <= ?");
                args.add(end);
            }
            if (!range.isEmpty()) {
                clauses.add("(time <= 0 OR (" + String.join(" AND ", range) + "))");
            }
            return;
        }
        add("time >= ?", start);
        add("time <= ?", end);
    }

    void text(String clause, String value) {
        if (value != null && !value.isEmpty()) add(clause, value);
    }

    void like(String column, String value) {
        if (value == null || value.isEmpty()) return;
        add(column + " ILIKE ? ESCAPE '\\'", literalPattern(value));
    }

    static String literalPattern(String value) {
        return "%" + value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%";
    }
}
