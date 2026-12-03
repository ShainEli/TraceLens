package io.tracelens.importer;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.datasource.SingleConnectionDataSource;
import org.springframework.stereotype.Component;

/** Storage readers for one already-authorized Collaboration batch. */
@Component
class Readers {
    record Batch(String module, UUID pgId, Path localDir) {
        Batch {
            if ((pgId == null) == (localDir == null)) throw new IllegalArgumentException("One batch source is required");
        }
    }
    record Filter(Long start, Long end, String q, String ip, String user) {}
    record Row(long id, String table, long time, String kind, String desc, String actor,
               String summary, String text, String ip, String user, String sourcePath) {}
    record Search(long total, List<Row> rows) {}
    record Timeline(List<Row> rows, boolean truncated, long undated) {
        Timeline(List<Row> rows, boolean truncated) {
            this(rows, truncated, 0);
        }
    }
    record Entity(long total, long first, long last, long undated, List<Row> samples, Map<String, Long> users,
                  Map<String, Long> agents, Map<String, Long> types, Map<Long, Long> hours, boolean partial) {
        Entity(long total, long first, long last, List<Row> samples, Map<String, Long> users,
               Map<String, Long> agents, Map<String, Long> types, Map<Long, Long> hours, boolean partial) {
            this(total, first, last, 0, samples, users, agents, types, hours, partial);
        }
        static Entity empty() {
            return new Entity(0, 0, 0, 0, List.of(), Map.of(), Map.of(), Map.of(), Map.of(), false);
        }
    }

    private static final LinkOption NO_LINKS = LinkOption.NOFOLLOW_LINKS;
    private static final int MAX_TIMELINE = 3000;
    private static final int MAX_SAMPLES = 20;
    private static final int ENTITY_TOP = 100;
    private static final int ENTITY_HOURS = 2048;
    private static final Comparator<Row> ORDER = Comparator.comparingLong(Row::time)
            .thenComparing(Row::table).thenComparingLong(Row::id);

    private record Sql(String text, List<Object> args) {}
    private record Field(String alias, String pg, String local, boolean text) {}
    private record Feed(String nativeTable, String pgTable, String fts, List<Field> fields,
                        List<String> search, List<String> timeline) {}
    private enum Flavor {
        WINDOWS, LINUX, ACCESS, ERRORS, DATABASE, COMMAND, NETWORK, DNS, FILE, PROCESS, TASK
    }
    private static final Field TIME = field("event_time", "time");
    private static final Field IP = field("ip", "ip");
    private static final Field SUMMARY = field("summary", "summary");
    private static final Field USER = field("actor_user", "username", "user");
    private static final Field SOURCE = field("category", "source");
    private static final Field KIND = field("event_kind", "kind");
    private static final Field CONTENT = field("content", "content");
    private static final Field SEARCH = field("search_all", "search_text", null);
    private static final Feed WINDOWS = new Feed("windows_event", "ev_windows", "win_fts",
            List.of(TIME, field("event_id", "event_id"), IP, USER, SUMMARY, field("provider", "provider"),
                    field("raw_details", "data_json"), SEARCH),
            List.of("summary", "raw_details", "ip", "actor_user", "provider", "CAST(event_id AS TEXT)"),
            List.of("summary"));
    private static final Feed LINUX = new Feed("linux_event", "ev_linux", "linux_fts",
            List.of(TIME, SOURCE, KIND, IP, USER, SUMMARY, CONTENT, field("event_path", "path"), SEARCH),
            List.of("summary", "content", "event_path", "ip", "actor_user"), List.of("summary", "content"));
    private static final Feed ACCESS = new Feed("MiddlewareAccessLog", "ev_middleware", "log_fts",
            List.of(field("event_time", "time", "时间"), field("ip", "source_ip", "源IP"),
                    field("method", "method", "方法"), text("uri", "uri", "URI"),
                    field("status", "status", "状态码"), text("agent", "user_agent", "UserAgent"),
                    text("referer", "referer", "Refer"), SEARCH),
            List.of("uri", "ip", "agent", "referer", "method"), List.of("uri", "agent"));
    private static final Feed ERRORS = new Feed("MiddlewareErrorEvent", "ev_middleware_errors", null,
            List.of(field("source_file", "file"), field("line_no", "line_no"), KIND, IP, CONTENT),
            List.of(), List.of());
    private static final Feed DATABASE = new Feed("database_event", "ev_database", null,
            List.of(TIME, SOURCE, KIND, IP, USER, SUMMARY, CONTENT, field("program", "program"), SEARCH),
            List.of("content", "summary", "program", "ip"), List.of("summary", "content"));

    private static final Map<String, Flavor> EDR_SEARCH = ordered(
            "cmds", Flavor.COMMAND, "net_connect_operator", Flavor.NETWORK,
            "dns_operator", Flavor.DNS, "files", Flavor.FILE);
    private static final Map<String, Flavor> EDR_TITLE = ordered(
            "net_connect_operator", Flavor.NETWORK, "dns_operator", Flavor.DNS,
            "processes_create", Flavor.PROCESS, "schtask_create", Flavor.TASK);

    private final JdbcTemplate pg;

    Readers(JdbcTemplate pg) { this.pg = pg; }

    Search search(Batch batch, String query, int samples) throws IOException {
        if (query == null || query.trim().isEmpty()) return new Search(0, List.of());
        String q = query.trim();
        int cap = Math.max(1, Math.min(samples, MAX_SAMPLES));
        try (var source = open(batch)) {
            if ("edr".equals(batch.module())) return edrSearch(source, q, cap);
            Flavor kind = flavor(batch.module());
            Feed feed = feed(kind);
            Sql data = events(source, feed);
            if (data == null) return new Search(0, List.of());
            var where = new Conditions();
            if (!source.legacy()) {
                where.like(q, List.of("search_all"));
            } else if (feed.fts() != null && q.codePointCount(0, q.length()) >= 3) {
                String fts = quote(feed.fts());
                var indexed = new Conditions().add("row_id IN (SELECT rowid FROM " + fts + " WHERE " + fts + " MATCH ?)",
                        "\"" + q.replace("\"", "\"\"") + "\"");
                try {
                    return search(source, data, indexed, feed.nativeTable(), kind, cap);
                } catch (DataAccessException unavailableIndex) {
                    // Older batches may have a missing or incompatible trigram index.
                }
                where.like(q, feed.search());
            } else {
                where.like(q, feed.search());
            }
            return search(source, data, where, feed.nativeTable(), kind, cap);
        }
    }

    Timeline timeline(Batch batch, Filter filter, int limit) throws IOException {
        int cap = Math.max(1, Math.min(limit, MAX_TIMELINE));
        try (var source = open(batch)) {
            var rows = new ArrayList<Row>();
            long undated = 0;
            if ("edr".equals(batch.module())) {
                Sql paths = paths(source);
                for (var candidate : EDR_TITLE.entrySet()) {
                    String table = source.edrTable(candidate.getKey(), candidate.getValue() == Flavor.PROCESS
                            || candidate.getValue() == Flavor.TASK);
                    if (table == null) continue;
                    Flavor kind = candidate.getValue();
                    Sql data = edr(source, table, kind, paths);
                    rows.addAll(read(source, data, edrTimeline(filter, kind), table, kind,
                            "event_time ASC,row_id ASC", cap + 1));
                }
                rows.sort(ORDER);
            } else {
                Flavor kind = flavor(batch.module());
                Feed feed = feed(kind);
                Sql data = events(source, feed);
                if (data == null) return new Timeline(List.of(), false, 0);
                var where = time(filter).like(filter.q(), feed.timeline()).like(filter.ip(), List.of("ip"));
                where.like(filter.user(), kind == Flavor.ACCESS ? List.of() : List.of("actor_user"));
                rows.addAll(read(source, data, where, feed.nativeTable(), kind, "event_time ASC,row_id ASC", cap + 1));
                // TLSC-03：按同非时间条件统计被 event_time>0 排除的无时间事件条数
                var undatedWhere = new Conditions().add("event_time<=0")
                        .like(filter.q(), feed.timeline()).like(filter.ip(), List.of("ip"));
                undatedWhere.like(filter.user(), kind == Flavor.ACCESS ? List.of() : List.of("actor_user"));
                undated = count(source, data, undatedWhere);
            }
            return new Timeline(List.copyOf(rows.subList(0, Math.min(rows.size(), cap))), rows.size() > cap, undated);
        }
    }

    Entity entity(Batch batch, String kind, String value) throws IOException {
        if ("user".equals(kind) && !List.of("windows", "linux").contains(batch.module())) return Entity.empty();
        try (var source = open(batch)) {
            if ("edr".equals(batch.module())) {
                String table = source.edrTable("cmds", false);
                if (table == null) return Entity.empty();
                Sql data = edr(source, table, Flavor.COMMAND, null);
                var where = new Conditions().like(value, List.of("line"));
                long total = count(source, data, where);
                return total == 0 ? Entity.empty() : new Entity(total, 0, 0, total,
                        read(source, data, where, table, Flavor.COMMAND, "row_id ASC", 5),
                        Map.of(), Map.of(), Map.of(), Map.of(), false);
            }
            Flavor flavor = flavor(batch.module());
            Feed feed = feed(flavor);
            Sql data = events(source, feed);
            if (data == null) return Entity.empty();
            boolean address = "ip".equals(kind);
            var where = new Conditions().add("event_time IS NOT NULL").add(address ? "ip=?" : "actor_user=?", value);
            Sql totals = select("COUNT(*),COALESCE(MIN(CASE WHEN event_time>0 THEN event_time END),0),"
                    + "COALESCE(MAX(CASE WHEN event_time>0 THEN event_time END),0),"
                    + "COALESCE(SUM(CASE WHEN event_time<=0 THEN 1 ELSE 0 END),0)", data, where, null, 0, source.legacy());
            long[] span = source.jdbc.queryForObject(totals.text(), (row, index) -> new long[] {
                    row.getLong(1), row.getLong(2), row.getLong(3), row.getLong(4)}, totals.args().toArray());
            if (span == null || span[0] == 0) return Entity.empty();
            var related = switch (flavor) {
                case WINDOWS, LINUX -> frequencies(source, data, where, address ? "actor_user" : "ip", ENTITY_TOP);
                default -> new Groups<String>(Map.of(), false);
            };
            var types = switch (flavor) {
                case WINDOWS -> address ? frequencies(source, data, where, "'Windows 事件 ' || CAST(event_id AS TEXT)",
                        ENTITY_TOP) : new Groups<String>(Map.of(), false);
                case LINUX -> frequencies(source, data, where, "'Linux/' || category", ENTITY_TOP);
                case ACCESS -> frequencies(source, data, where, "'HTTP ' || CAST(COALESCE(status,0)/100 AS TEXT) || 'xx'",
                        ENTITY_TOP);
                case DATABASE -> frequencies(source, data, where, "'DB/' || COALESCE(event_kind,'')", ENTITY_TOP);
                default -> new Groups<String>(Map.of(), false);
            };
            var agents = flavor == Flavor.ACCESS
                    ? frequencies(source, data, where, "agent", 5) : new Groups<String>(Map.of(), false);
            // TLSC-04：小时分布仅统计 event_time>0，杜绝无时间行落入 hour=0 桶
            var datedWhere = new Conditions().add("event_time IS NOT NULL").add("event_time>0")
                    .add(address ? "ip=?" : "actor_user=?", value);
            var hours = grouped(source, data, datedWhere, "(event_time/3600)*3600", "bucket ASC", ENTITY_HOURS,
                    (row, index) -> row.getLong(1));
            return new Entity(span[0], span[1], span[2], span[3], read(source, data, where, feed.nativeTable(), flavor,
                    "event_time ASC,row_id ASC", 5), related.values(), agents.values(), types.values(), hours.values(),
                    related.partial() || types.partial() || hours.partial());
        }
    }

    private record Groups<T>(Map<T, Long> values, boolean partial) {}

    private static Groups<String> frequencies(Source source, Sql data, Conditions where, String expression, int max) {
        return grouped(source, data, where, expression, "COUNT(*) DESC,bucket ASC", max, (row, index) -> row.getString(1));
    }

    private static <T> Groups<T> grouped(Source source, Sql data, Conditions where, String expression,
                                           String order, int max, RowMapper<T> keys) {
        Sql inner = select("*", data, where, null, 0, source.legacy());
        var args = new ArrayList<>(inner.args());
        args.add(max + 1);
        var items = source.jdbc.query("SELECT bucket,count(*) FROM (SELECT " + expression + " AS bucket FROM ("
                        + inner.text() + ") hits) counted WHERE bucket IS NOT NULL AND CAST(bucket AS TEXT)<>''"
                        + " GROUP BY bucket ORDER BY " + order + " LIMIT ?",
                (row, index) -> Map.entry(keys.mapRow(row, index), row.getLong(2)), args.toArray());
        var selected = new LinkedHashMap<T, Long>();
        items.stream().limit(max).forEach(item -> selected.put(item.getKey(), item.getValue()));
        return new Groups<>(Map.copyOf(selected), items.size() > max);
    }

    Row lookup(Batch batch, String table, long id) throws IOException {
        if (table == null || id < 0) return null;
        try (var source = open(batch)) {
            Flavor kind;
            Sql data;
            if ("edr".equals(batch.module())) {
                String logical = table.toLowerCase(Locale.ROOT);
                kind = EDR_SEARCH.get(logical);
                if (kind == null) kind = EDR_TITLE.get(logical);
                if (kind == null && logical.equals("gen_processes_create")) kind = Flavor.PROCESS;
                if (kind == null && logical.equals("gen_schtask_create")) kind = Flavor.TASK;
                String stored = kind == null ? null : source.edrTable(table, false);
                if (!table.equals(stored)) return null;
                data = edr(source, stored, kind, needsPaths(kind) ? paths(source) : null);
            } else {
                kind = "middleware".equals(batch.module()) && table.equals(ERRORS.nativeTable())
                        ? Flavor.ERRORS : flavor(batch.module());
                Feed feed = feed(kind);
                if (!feed.nativeTable().equals(table)) return null;
                data = events(source, feed);
                if (data == null) return null;
            }
            var rows = read(source, data, new Conditions().add("row_id=?", id), table, kind, "row_id ASC", 1);
            return rows.isEmpty() ? null : rows.get(0);
        }
    }

    private Search edrSearch(Source source, String q, int cap) {
        long total = 0;
        var result = new ArrayList<Row>();
        Sql paths = paths(source);
        for (var candidate : EDR_SEARCH.entrySet()) {
            String table = source.edrTable(candidate.getKey(), false);
            if (table == null) continue;
            Flavor kind = candidate.getValue();
            var where = new Conditions().like(q, switch (kind) {
                case COMMAND -> List.of("line");
                case NETWORK -> List.of("src_ip", "dst_ip");
                case DNS -> List.of("title", "answer");
                case FILE -> List.of("event_path");
                default -> throw new IllegalStateException("Invalid EDR search source");
            });
            long matched = count(source, edr(source, table, kind, null), where);
            total = Math.addExact(total, matched);
            if (matched != 0 && result.size() < cap) {
                result.addAll(read(source, edr(source, table, kind, paths), where, table, kind,
                        "row_id ASC", cap - result.size()));
            }
        }
        return new Search(total, List.copyOf(result));
    }

    private static Conditions edrTimeline(Filter filter, Flavor kind) {
        var where = time(filter);
        switch (kind) {
            case NETWORK -> where.like(filter.q(), List.of("dst_ip", "event_path"))
                    .like(filter.ip(), List.of("dst_ip", "src_ip")).like(filter.user(), List.of("event_path"));
            case DNS -> where.like(filter.q(), List.of("title", "answer", "event_path"))
                    .like(filter.ip(), List.of("answer")).like(filter.user(), List.of("event_path"));
            case PROCESS -> where.like(filter.q(), List.of("event_path"))
                    .like(filter.ip(), List.of()).like(filter.user(), List.of("event_path"));
            case TASK -> where.like(filter.q(), List.of("title", "event_path"))
                    .like(filter.ip(), List.of()).like(filter.user(), List.of("event_path"));
            default -> throw new IllegalStateException("Invalid EDR time source");
        }
        return where;
    }

    private static Conditions time(Filter filter) {
        return new Conditions().add("event_time>0").add("event_time>=?", filter.start())
                .add("event_time<=?", filter.end());
    }

    private static Search search(Source source, Sql data, Conditions where, String table, Flavor kind, int cap) {
        long total = count(source, data, where);
        String ordering = kind == Flavor.DATABASE ? "event_time ASC,row_id ASC" : "event_time DESC,row_id DESC";
        return new Search(total, total == 0 ? List.of() : read(source, data, where, table, kind, ordering, cap));
    }

    private static long count(Source source, Sql data, Conditions where) {
        Sql query = select("count(*)", data, where, null, 0, source.legacy());
        Long count = source.jdbc.queryForObject(query.text(), Long.class, query.args().toArray());
        return count == null ? 0 : count;
    }

    private static List<Row> read(Source source, Sql data, Conditions where, String table,
                                  Flavor kind, String order, int limit) {
        Sql query = select("*", data, where, order, limit, source.legacy());
        RowMapper<Row> map = (row, index) -> map(table, kind, row);
        return source.jdbc.query(query.text(), map, query.args().toArray());
    }

    private static Sql select(String columns, Sql data, Conditions where, String order, int max, boolean legacy) {
        var args = new ArrayList<>(data.args());
        args.addAll(where.values);
        String sql = "SELECT " + columns + " FROM (" + data.text() + ") selected" + where.sql(legacy);
        if (order != null) {
            sql += " ORDER BY " + order + " LIMIT ?";
            args.add(max);
        }
        return new Sql(sql, args);
    }

    private static Sql events(Source source, Feed feed) {
        Table local = source.legacy() ? source.table(feed.nativeTable()) : null;
        if (source.legacy() && local == null) return null;
        List<String> fields = new ArrayList<>();
        for (Field field : feed.fields()) {
            String expr = source.column(local, source.legacy() ? field.local() : field.pg());
            if (field.text() && source.legacy()) expr = "CAST(" + expr + " AS TEXT)";
            if (field.alias().equals("event_time")) expr = "CAST(" + expr + " AS BIGINT)";
            fields.add(expr + " AS " + field.alias());
        }
        fields.add(source.column(local, "source_path") + " AS source_path");
        return new Sql("SELECT " + source.rowId(local) + " AS row_id," + String.join(",", fields)
                + " FROM " + (source.legacy() ? quote(local.name()) : feed.pgTable()) + " r"
                + (source.legacy() ? "" : " WHERE r.batch_id=?"),
                source.legacy() ? List.of() : List.of(source.batch.pgId()));
    }

    private static Sql edr(Source source, String name, Flavor kind, Sql paths) {
        List<String> fields = switch (kind) {
            case COMMAND -> List.of("line=cmd_line");
            case NETWORK -> List.of("stamp=c_time", "src_ip", "dst_ip", "dst_port", "proc_key=src_hash");
            case DNS -> List.of("stamp=c_time", "title=name", "answer=results", "proc_key=src_hash");
            case FILE -> List.of("event_path=file");
            case PROCESS -> List.of("stamp=c_time", "proc_key=des_hash", "parent_key=src_hash");
            case TASK -> List.of("stamp=c_time", "title=name", "event_path=path");
            default -> throw new IllegalStateException("Invalid EDR table");
        };
        Sql table = source.edr(name, fields);
        var args = new ArrayList<>(table.args());
        String time = switch (kind) {
            case NETWORK, DNS, PROCESS, TASK -> epoch(source.legacy());
            default -> "0";
        };
        String sql = "SELECT r.*," + time + " AS event_time";
        boolean join = needsPaths(kind);
        if (join) sql += paths == null ? ",NULL AS event_path" : ",p.event_path";
        if (kind == Flavor.PROCESS) sql += paths == null ? ",NULL AS parent_path" : ",pp.event_path AS parent_path";
        sql += " FROM (" + table.text() + ") r";
        if (join && paths != null) {
            sql += " LEFT JOIN (" + paths.text() + ") p ON p.proc_hash=r.proc_key";
            args.addAll(paths.args());
            if (kind == Flavor.PROCESS) {
                sql += " LEFT JOIN (" + paths.text() + ") pp ON pp.proc_hash=r.parent_key";
                args.addAll(paths.args());
            }
        }
        return new Sql(sql, args);
    }

    private static String epoch(boolean legacy) {
        String raw = "trim(r.stamp)";
        String valid = legacy ? raw + " NOT GLOB '*[^0-9]*'" : raw + " ~ '^[0-9]+$'";
        String integer = "CAST(" + raw + " AS BIGINT)";
        return "CASE WHEN length(" + raw + ") BETWEEN 1 AND 18 AND " + valid + " THEN CASE WHEN "
                + integer + ">=100000000000 THEN " + integer + "/1000 ELSE " + integer + " END ELSE 0 END";
    }

    private static boolean needsPaths(Flavor kind) {
        return kind == Flavor.NETWORK || kind == Flavor.DNS || kind == Flavor.PROCESS;
    }

    private static Sql paths(Source source) {
        Sql proc = source.edr(or(source.edrTable("processes", false), "processes"),
                List.of("proc_hash=hash", "file_hash=p_path_hash"));
        Sql files = source.edr(or(source.edrTable("files", false), "files"),
                List.of("file_hash=hash", "event_path=file"));
        String sql = "SELECT p.proc_hash,f.event_path FROM (" + unique(proc, "proc_hash")
                + ") p LEFT JOIN (" + unique(files, "file_hash") + ") f ON f.file_hash=p.file_hash";
        var args = new ArrayList<>(proc.args());
        args.addAll(files.args());
        return new Sql(sql, args);
    }

    private static String unique(Sql data, String key) {
        return "SELECT * FROM (SELECT a.*,row_number() OVER (PARTITION BY " + key + " ORDER BY row_id) AS path_rank FROM ("
                + data.text() + ") a WHERE " + key + " IS NOT NULL AND " + key + "<>'') ranked WHERE path_rank=1";
    }

    private static Row map(String table, Flavor kind, ResultSet row) throws SQLException {
        long id = row.getLong("row_id");
        long time = kind == Flavor.ERRORS ? 0 : row.getLong("event_time");
        String path = row.getString("source_path");
        return switch (kind) {
            case WINDOWS -> {
                Long code = nullableLong(row, "event_id");
                String ip = row.getString("ip"), user = row.getString("actor_user");
                String summary = value(row, "summary");
                yield new Row(id, table, time, windowsLabel(code), code == null ? "事件" : "事件 " + code,
                        or(ip, ""), summary, "[" + code + "] " + or(ip, "-") + " " + or(user, "-") + " | " + summary,
                        ip, user, path);
            }
            case LINUX -> {
                String source = value(row, "category"), code = row.getString("event_kind");
                String ip = row.getString("ip"), user = row.getString("actor_user"), summary = value(row, "summary");
                String label = ("password".equals(code) || "UserLoginInfo".equals(code)) && source.contains("Login")
                        ? "登录事件" : or(code, "事件");
                yield new Row(id, table, time, source + "·" + label, source, or(ip, ""), summary,
                        "[" + or(row.getString("category"), "-") + "] " + or(ip, "-") + " | " + summary, ip, user, path);
            }
            case ACCESS -> {
                String ip = row.getString("ip"), method = row.getString("method"), uri = value(row, "uri");
                Long status = nullableLong(row, "status");
                long code = status == null ? 0 : status;
                String summary = or(method, "") + " " + uri;
                String label = code >= 400 ? "异常请求" : "POST".equals(method) || "PUT".equals(method) ? "Web 写入" : "Web 访问";
                yield new Row(id, table, time, label, summary + " [" + code + "]", or(ip, ""), summary,
                        or(ip, "-") + " " + or(method, "-") + " " + uri + " " + status + " [" + value(row, "agent") + "]",
                        ip, null, path);
            }
            case ERRORS -> {
                String ip = row.getString("ip"), text = value(row, "content"), frame = value(row, "source_file");
                Long line = nullableLong(row, "line_no");
                yield new Row(id, table, time, value(row, "event_kind"), line == null ? frame : frame + ":" + line,
                        or(ip, ""), text, text, ip, null, path);
            }
            case DATABASE -> {
                String source = value(row, "category"), label = databaseLabel(value(row, "event_kind"));
                String ip = row.getString("ip"), user = row.getString("actor_user"), summary = value(row, "summary");
                yield new Row(id, table, time, source + "·" + label, label, or(ip, ""), summary,
                        "[" + or(row.getString("category"), "-") + "] " + or(ip, "-") + " "
                                + or(row.getString("program"), "-") + " | " + summary, ip, user, path);
            }
            case COMMAND -> {
                String line = value(row, "line");
                yield new Row(id, table, time, "命令行", "", "", line, "[cmd] " + line, null, null, path);
            }
            case NETWORK -> {
                String from = value(row, "src_ip"), to = value(row, "dst_ip"), port = value(row, "dst_port");
                String proc = value(row, "event_path");
                yield new Row(id, table, time, "网络外联", to + ":" + port, proc,
                        "外联 " + to + ":" + port + "（进程 " + proc + "）",
                        "[net] " + from + " → " + to + ":" + port + " 进程 " + proc, to, null, path);
            }
            case DNS -> {
                String title = value(row, "title"), answer = value(row, "answer"), proc = value(row, "event_path");
                yield new Row(id, table, time, "DNS 请求", title, proc, "解析 " + title + " → " + answer,
                        "[dns] " + title + " → " + answer + " 进程 " + proc, answer, null, path);
            }
            case FILE -> {
                String file = value(row, "event_path");
                yield new Row(id, table, time, "文件路径", file, "", file, "[file] " + file, null, null, path);
            }
            case PROCESS -> {
                String child = value(row, "event_path"), parent = value(row, "parent_path");
                String summary = "创建 " + child + "（父 " + parent + "）";
                yield new Row(id, table, time, "进程创建", child, child, summary, summary, null, null, path);
            }
            case TASK -> {
                String title = value(row, "title"), task = value(row, "event_path");
                String summary = "新建计划任务 " + title + " → " + task;
                yield new Row(id, table, time, "计划任务创建", title, task, summary, summary, null, null, path);
            }
        };
    }

    private Source open(Batch batch) throws IOException {
        if (batch.pgId() != null) return new Source(batch, pg, null);
        String name = BatchPackage.database(batch.module());
        Path local = batch.localDir().resolve(name);
        if (!Files.isDirectory(batch.localDir(), NO_LINKS) || !Files.isRegularFile(local, NO_LINKS)) {
            throw new IOException("Collaboration legacy batch file unavailable");
        }
        for (String suffix : List.of("-shm", "-wal", "-journal")) {
            if (Files.isSymbolicLink(local.resolveSibling(name + suffix))) throw new IOException("Invalid legacy SQLite sidecar");
        }
        Connection connection = null;
        try {
            connection = DriverManager.getConnection("jdbc:sqlite:" + local.toUri().toASCIIString() + "?mode=ro");
            try (var settings = connection.createStatement()) {
                settings.execute("PRAGMA query_only=ON");
                settings.execute("PRAGMA trusted_schema=OFF");
            }
            connection.setAutoCommit(false);
            return new Source(batch, new JdbcTemplate(new SingleConnectionDataSource(connection, true)), connection);
        } catch (SQLException error) {
            if (connection != null) {
                try {
                    connection.close();
                } catch (SQLException close) {
                    error.addSuppressed(close);
                }
            }
            throw new IOException("Collaboration legacy batch read failed", error);
        }
    }

    private record Table(String name, Map<String, String> columns) {}

    private static final class Source implements AutoCloseable {
        private final Batch batch;
        private final JdbcTemplate jdbc;
        private final Connection connection;
        private final Map<String, Table> localTables = new HashMap<>();
        private List<String> edrTables;

        Source(Batch batch, JdbcTemplate jdbc, Connection connection) {
            this.batch = batch;
            this.jdbc = jdbc;
            this.connection = connection;
        }

        boolean legacy() { return connection != null; }

        Table table(String wanted) {
            if (localTables.containsKey(wanted)) return localTables.get(wanted);
            var tables = jdbc.queryForList("""
                    SELECT name FROM sqlite_master WHERE type='table' AND name=? COLLATE NOCASE
                    """, String.class, wanted);
            if (tables.isEmpty()) {
                localTables.put(wanted, null);
                return null;
            }
            String name = tables.get(0);
            Map<String, String> columns = new HashMap<>();
            for (String column : jdbc.queryForList("SELECT name FROM pragma_table_info(?)", String.class, name)) {
                columns.putIfAbsent(column.toLowerCase(Locale.ROOT), column);
            }
            var table = new Table(name, columns);
            localTables.put(wanted, table);
            return table;
        }

        String edrTable(String candidate, boolean fallback) {
            if (legacy()) {
                Table match = table(candidate);
                if (match == null && fallback) match = table("gen_" + candidate);
                return match == null ? null : match.name();
            }
            if (edrTables == null) {
                edrTables = jdbc.queryForList("SELECT table_name FROM ev_edr_tables WHERE batch_id=? ORDER BY table_name",
                        String.class, batch.pgId());
            }
            return edrTables.stream().filter(candidate::equals).findFirst()
                    .orElseGet(() -> edrTables.stream().filter(candidate::equalsIgnoreCase).findFirst().orElseGet(() ->
                            fallback ? edrTables.stream().filter(("gen_" + candidate)::equalsIgnoreCase)
                                    .findFirst().orElse(null) : null));
        }

        String column(Table table, String name) {
            if (name == null) return "NULL";
            if (!legacy()) return "r." + name;
            String local = table == null ? null : table.columns().get(name.toLowerCase(Locale.ROOT));
            return local == null ? "NULL" : "r." + quote(local);
        }

        String rowId(Table table) {
            if (!legacy()) return "r.id";
            String declared = table.columns().get("id");
            if (declared != null) return "r." + quote(declared);
            return List.of("_rowid_", "rowid", "oid").stream().filter(name -> !table.columns().containsKey(name))
                    .findFirst().map(name -> "r." + name).orElse("NULL");
        }

        Sql edr(String name, List<String> fields) {
            Table table = legacy() ? table(name) : null;
            boolean empty = legacy() && table == null;
            var select = new ArrayList<String>();
            select.add((empty ? "NULL" : rowId(table)) + " AS row_id");
            select.add(column(table, "source_path") + " AS source_path");
            for (String spec : fields) {
                String[] pair = spec.split("=", 2);
                String alias = pair[0];
                String col = pair[pair.length - 1];
                String expr = legacy() ? "CAST(" + column(table, col) + " AS TEXT)"
                        : "COALESCE(r.row->>'" + col + "',r.row->>'" + col.toUpperCase(Locale.ROOT) + "')";
                select.add(expr + " AS " + alias);
            }
            String sql = "SELECT " + String.join(",", select);
            if (empty) return new Sql(sql + " WHERE 1=0", List.of());
            if (legacy()) return new Sql(sql + " FROM " + quote(table.name()) + " r", List.of());
            return new Sql(sql + " FROM ev_edr_rows r WHERE r.batch_id=? AND r.table_name=?",
                    List.of(batch.pgId(), name));
        }

        @Override
        public void close() throws IOException {
            if (connection == null) return;
            try (connection) {
                connection.rollback();
            } catch (SQLException error) {
                throw new IOException("Collaboration SQLite close failed", error);
            }
        }
    }

    private static final class Conditions {
        private final List<String> clauses = new ArrayList<>();
        private final List<Object> values = new ArrayList<>();

        Conditions add(String clause) {
            clauses.add(clause);
            return this;
        }

        Conditions add(String clause, Object value) {
            if (value != null) {
                clauses.add(clause);
                values.add(value);
            }
            return this;
        }

        Conditions like(String q, List<String> fields) {
            if (q == null || q.isEmpty()) return this;
            if (fields.isEmpty()) return add("1=0");
            String pattern = QueryPredicates.literalPattern(q);
            clauses.add("(" + String.join(" OR ", fields.stream().map(field -> field + " ILIKE ? ESCAPE '\\'").toList()) + ")");
            fields.forEach(field -> values.add(pattern));
            return this;
        }

        String sql(boolean legacy) {
            String sql = clauses.isEmpty() ? "" : " WHERE " + String.join(" AND ", clauses);
            return legacy ? sql.replace(" ILIKE ", " LIKE ") : sql;
        }
    }

    private static Flavor flavor(String module) {
        return switch (module) {
            case "windows" -> Flavor.WINDOWS;
            case "linux" -> Flavor.LINUX;
            case "middleware" -> Flavor.ACCESS;
            case "database" -> Flavor.DATABASE;
            default -> throw new IllegalArgumentException("Unsupported Collaboration module");
        };
    }

    private static Feed feed(Flavor kind) {
        return switch (kind) {
            case WINDOWS -> WINDOWS;
            case LINUX -> LINUX;
            case ACCESS -> ACCESS;
            case ERRORS -> ERRORS;
            case DATABASE -> DATABASE;
            default -> throw new IllegalArgumentException("Unsupported event table");
        };
    }

    private static String windowsLabel(Long id) {
        if (id == null || id < 0L || id > 65_535L) return "Windows 事件";
        return switch (id.intValue()) {
            case 4624 -> "登录成功";
            case 4625 -> "登录失败";
            case 4648 -> "显式凭据登录";
            case 4672 -> "特权登录";
            case 4688 -> "进程创建";
            case 4720 -> "账户创建";
            case 4726 -> "账户删除";
            case 4740 -> "账户锁定";
            case 7045 -> "服务安装";
            case 1102 -> "日志清除";
            case 1149 -> "RDP 连接";
            case 4104 -> "PowerShell 脚本";
            case 18456 -> "MSSQL 登录失败";
            default -> "Windows 事件";
        };
    }

    private static String databaseLabel(String kind) {
        return switch (kind) {
            case "auth_failed" -> "认证失败";
            case "connect", "connection" -> "连接";
            case "query", "statement" -> "语句执行";
            case "command" -> "命令";
            case "listener_error" -> "监听失败";
            case "listener_connect" -> "监听连接";
            case "alert_ora" -> "数据库告警";
            case "evidence_file" -> "证据文件";
            default -> "数据库事件";
        };
    }

    private static String quote(String name) { return "\"" + name.replace("\"", "\"\"") + "\""; }
    private static String or(String value, String fallback) { return value == null ? fallback : value; }
    private static String value(ResultSet row, String column) throws SQLException { return or(row.getString(column), ""); }

    private static Long nullableLong(ResultSet row, String column) throws SQLException {
        long value = row.getLong(column);
        return row.wasNull() ? null : value;
    }

    private static Field field(String alias, String name) { return field(alias, name, name); }
    private static Field field(String alias, String pg, String local) { return new Field(alias, pg, local, false); }
    private static Field text(String alias, String pg, String local) { return new Field(alias, pg, local, true); }

    private static Map<String, Flavor> ordered(String first, Flavor firstKind, String second, Flavor secondKind,
                                                String third, Flavor thirdKind, String fourth, Flavor fourthKind) {
        var entries = new LinkedHashMap<String, Flavor>();
        entries.put(first, firstKind);
        entries.put(second, secondKind);
        entries.put(third, thirdKind);
        entries.put(fourth, fourthKind);
        return java.util.Collections.unmodifiableMap(entries);
    }
}
