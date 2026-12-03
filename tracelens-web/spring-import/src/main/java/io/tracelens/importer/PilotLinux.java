package io.tracelens.importer;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Pattern;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.SingleConnectionDataSource;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;
import org.sqlite.SQLiteConfig;

@Service
@ConditionalOnProperty(name = "TL_PILOT_ENABLED", havingValue = "true")
class PilotLinux {
    private static final Pattern ID = Pattern.compile("[A-Za-z0-9-]{1,64}");
    private static final Pattern UUID_ID = Pattern.compile("(?i)[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}|[0-9a-f]{32}");
    private static final LinkOption NO_LINKS = LinkOption.NOFOLLOW_LINKS;
    private static final String CATALOG = """
            SELECT b.id,b.name,b.meta::text,
                COALESCE(e.status='ready' AND b.status IN ('ready','archived'),false)
            FROM batches b LEFT JOIN batch_events e ON e.batch_id=b.id AND e.module='linux'
            WHERE b.module='linux'
            """;
    private static final String COLUMNS = "id,source,kind,time,hostname,user,ip,path,summary";
    private static final String GROUP = "source,IFNULL(ip,''),substr(IFNULL(summary,''),1,60)";

    private record Published(UUID id, String name, String metadata, boolean ready) {}
    private record Local(Path db, ObjectNode meta) {}

    private final JdbcTemplate pg;
    private final ObjectMapper json;
    private final LinuxQueryService linux;
    private final Path root;

    PilotLinux(JdbcTemplate pg, ObjectMapper json, LinuxQueryService linux, @Value("${TL_PILOT_DATA}") Path root) {
        this.pg = pg;
        this.json = json;
        this.linux = linux;
        this.root = root.toAbsolutePath().normalize().resolve("data/linux");
    }

    List<JsonNode> batches() throws IOException {
        var locals = locals();
        var visible = new LinkedHashMap<String, JsonNode>();
        locals.forEach((id, local) -> visible.put(id, local.meta()));
        for (var row : published(CATALOG + " ORDER BY b.id")) {
            String key = row.id().toString();
            ObjectNode meta = metadata(row.metadata());
            boolean spring = "spring".equals(meta.path("importer").asText());
            if (!row.ready()) {
                if (spring) visible.remove(key);
                continue;
            }
            String id = meta.path("id").asText(key);
            if (!key.equals(identity(id))) id = key;
            var local = locals.get(key);
            if (local != null) {
                if (!spring) id = local.meta().path("id").asText(id);
                if (local.meta().has("remark")) meta.set("remark", local.meta().get("remark"));
            }
            meta.put("id", id);
            if (!meta.path("name").isTextual()) meta.put("name", row.name());
            visible.put(key, meta);
        }
        return visible.values().stream().sorted(Comparator
                .comparing((JsonNode row) -> row.path("uploadedAt").asText("")).reversed()
                .thenComparing(row -> row.path("id").asText())).toList();
    }

    Map<String, Object> events(String id, boolean fuzzy, JsonNode args) throws IOException {
        if (!ID.matcher(id).matches()) throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        long page = number(args, "page", 1), perPage = number(args, "perPage", 25);
        var filters = fuzzy
                ? new LinuxQueryService.Filters(page, perPage, null, null, null, null, null, null,
                        null, false, args.path("q").asText(""))
                : new LinuxQueryService.Filters(page, perPage, args.path("source").textValue(),
                        args.path("kind").textValue(), args.path("ip").textValue(), args.path("user").textValue(),
                        integer(args, "timeStart"), integer(args, "timeEnd"), args.path("keyword").textValue(),
                        args.path("group").asBoolean(false), null, args.path("timeMode").textValue());
        if (UUID_ID.matcher(id).matches()) {
            UUID batch = UUID.fromString(identity(id));
            var rows = published(CATALOG + " AND b.id=?", batch);
            if (!rows.isEmpty()) {
                if (rows.get(0).ready()) return linux.events(batch, filters);
                if ("spring".equals(metadata(rows.get(0).metadata()).path("importer").asText())) throw notFound();
            }
        }
        var local = locals().get(identity(id));
        if (local == null) throw notFound();
        try {
            var config = new SQLiteConfig();
            config.setReadOnly(true);
            config.setBusyTimeout(5000);
            try (var connection = DriverManager.getConnection(
                    "jdbc:sqlite:" + local.db().toUri().toASCIIString() + "?mode=ro", config.toProperties())) {
                try (var statement = connection.createStatement()) {
                    statement.execute("PRAGMA query_only=ON");
                    statement.execute("PRAGMA trusted_schema=OFF");
                }
                connection.setAutoCommit(false);
                return legacyEvents(new JdbcTemplate(new SingleConnectionDataSource(connection, true)), filters);
            }
        } catch (SQLException e) {
            throw new IOException("Unable to read the legacy Linux batch", e);
        }
    }

    private static Map<String, Object> legacyEvents(JdbcTemplate database, LinuxQueryService.Filters filters) {
        var predicates = new QueryPredicates(null);
        predicates.text("source = ?", filters.source());
        predicates.text("kind = ?", filters.kind());
        predicates.like("ip", filters.ip());
        predicates.like("user", filters.user());
        predicates.like("summary", filters.keyword());
        if (filters.fuzzy() != null && !filters.fuzzy().isEmpty()) {
            String query = filters.fuzzy();
            if (query.codePointCount(0, query.length()) >= 3) {
                var fts = new QueryPredicates(null);
                fts.add("id IN (SELECT rowid FROM linux_fts WHERE linux_fts MATCH ?)",
                        "\"" + query.replace("\"", "\"\"") + "\"");
                try {
                    return selectLegacy(database, filters, fts, fts.copy());
                } catch (DataAccessException unavailable) {
                    // Older batches may lack the trigram index.
                }
            }
            var columns = List.of("summary", "content", "path", "ip", "user");
            predicates.clauses.add("(" + String.join(" OR ", columns.stream()
                    .map(column -> column + " LIKE ? ESCAPE '\\'").toList()) + ")");
            columns.forEach(column -> predicates.args.add(QueryPredicates.literalPattern(query)));
        }
        var undatedWhere = predicates.copy();
        predicates.timeRange(filters.timeStart(), filters.timeEnd(), filters.timeMode());
        return selectLegacy(database, filters, predicates, undatedWhere);
    }

    private static Map<String, Object> selectLegacy(JdbcTemplate database, LinuxQueryService.Filters filters,
                                                    QueryPredicates predicates, QueryPredicates undatedWhere) {
        String from = " FROM linux_event" + (predicates.clauses.isEmpty() ? "" : " WHERE "
                + String.join(" AND ", predicates.clauses).replace(" ILIKE ", " LIKE "));
        undatedWhere.clauses.add("time <= 0");
        Long undated = database.queryForObject("SELECT COUNT(*) FROM linux_event WHERE "
                + String.join(" AND ", undatedWhere.clauses).replace(" ILIKE ", " LIKE "),
                Long.class, undatedWhere.args.toArray());
        boolean grouped = Boolean.TRUE.equals(filters.group());
        String groups = " GROUP BY " + GROUP;
        Long total = database.queryForObject("SELECT COUNT(*)"
                + (grouped ? " FROM (SELECT 1" + from + groups + ")" : from), Long.class, predicates.args.toArray());
        long perPage = Math.max(1, Math.min(500, filters.perPage()));
        long page = Math.max(1, filters.page());
        var parameters = new ArrayList<>(predicates.args);
        parameters.add(perPage);
        parameters.add((page - 1) > Long.MAX_VALUE / perPage ? Long.MAX_VALUE : (page - 1) * perPage);
        if (grouped) {
            var rows = database.query("SELECT " + GROUP + ",COUNT(*),MIN(time),MAX(time)" + from
                    + groups + " ORDER BY 4 DESC,1,2,3 LIMIT ? OFFSET ?",
                    (r, i) -> new LinuxQueryService.Group(r.getString(1), r.getString(2), r.getString(3),
                            r.getLong(4), r.getLong(5), r.getLong(6)), parameters.toArray());
            return Map.of("total", total, "undatedCount", undated, "data", rows, "grouped", true);
        }
        var rows = database.query("SELECT " + COLUMNS + from + " ORDER BY time DESC,id DESC LIMIT ? OFFSET ?",
                (r, i) -> new LinuxQueryService.Event(r.getLong(1), r.getString(2), r.getString(3), r.getLong(4),
                        r.getString(5), r.getString(6), r.getString(7), r.getString(8), r.getString(9)),
                parameters.toArray());
        return Map.of("total", total, "undatedCount", undated, "data", rows);
    }

    private Map<String, Local> locals() throws IOException {
        var result = new LinkedHashMap<String, Local>();
        var ambiguous = new HashSet<String>();
        if (!Files.isDirectory(root.getParent(), NO_LINKS) || !Files.isDirectory(root, NO_LINKS)) return result;
        try (var entries = Files.list(root)) {
            for (var folder : entries.sorted().toList()) {
                String id = folder.getFileName().toString(), key = identity(id);
                if (!ID.matcher(id).matches() || ambiguous.contains(key) || !Files.isDirectory(folder, NO_LINKS)) continue;
                Path db = folder.resolve("linux.db"), metadata = folder.resolve("meta.json");
                if (!Files.isRegularFile(db, NO_LINKS) || !Files.isRegularFile(metadata, NO_LINKS)) continue;
                if (List.of("-wal", "-shm", "-journal").stream()
                        .anyMatch(suffix -> Files.isSymbolicLink(folder.resolve("linux.db" + suffix)))) continue;
                JsonNode value;
                try {
                    value = json.readTree(metadata.toFile());
                } catch (com.fasterxml.jackson.core.JsonProcessingException invalid) {
                    continue;
                }
                if (!(value instanceof ObjectNode meta) || "spring".equals(meta.path("importer").asText())
                        || !key.equals(identity(meta.path("id").asText(id)))) continue;
                meta.put("id", id);
                if (result.putIfAbsent(key, new Local(db, meta)) != null) {
                    ambiguous.add(key);
                    result.remove(key);
                }
            }
        }
        return result;
    }

    private List<Published> published(String query, Object... args) {
        return pg.query(query, (row, i) -> new Published(row.getObject(1, UUID.class), row.getString(2),
                row.getString(3), row.getBoolean(4)), args);
    }

    private ObjectNode metadata(String source) throws IOException {
        return json.readTree(source) instanceof ObjectNode meta ? meta : json.createObjectNode();
    }

    private static String identity(String id) {
        if (!UUID_ID.matcher(id).matches()) return id;
        String digits = id.replace("-", "").toLowerCase(Locale.ROOT);
        return digits.replaceFirst("^(.{8})(.{4})(.{4})(.{4})(.{12})$", "$1-$2-$3-$4-$5");
    }

    private static Long integer(JsonNode args, String name) {
        JsonNode node = args.path(name);
        if (node.isIntegralNumber() && node.canConvertToLong()) return node.longValue();
        if (node.isTextual()) {
            try { return Long.parseLong(node.textValue()); } catch (NumberFormatException ignored) {}
        }
        return null;
    }

    private static long number(JsonNode args, String name, long fallback) {
        Long value = integer(args, name);
        return value == null ? fallback : value;
    }

    private static ResponseStatusException notFound() {
        return new ResponseStatusException(HttpStatus.NOT_FOUND);
    }
}
