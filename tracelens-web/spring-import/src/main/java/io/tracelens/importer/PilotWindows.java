package io.tracelens.importer;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Pattern;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;
import org.sqlite.SQLiteConfig;

@Service
@ConditionalOnProperty(name = "TL_PILOT_ENABLED", havingValue = "true")
class PilotWindows {
    private static final String CATALOG = """
            SELECT b.id, b.name, b.meta::text AS metadata,
                   COALESCE(e.status='ready' AND b.status IN ('ready','archived'),false) AS ready
            FROM batches b
            LEFT JOIN batch_events e ON e.batch_id=b.id AND e.module='windows'
            WHERE b.module='windows'
            """;
    private static final String COLUMNS =
            "id, source_file, record_id, time, event_id, provider, channel, level, login_type, user, ip, summary";
    private static final String GROUP_KEYS = "event_id, IFNULL(ip,''), substr(IFNULL(summary,''),1,60)";
    private static final List<String> FUZZY_COLUMNS = List.of(
            "summary", "data_json", "ip", "user", "provider", "CAST(event_id AS TEXT)");
    private static final Pattern BATCH_ID = Pattern.compile("[A-Za-z0-9-]{1,64}");
    private static final Pattern UUID_TEXT =
            Pattern.compile("[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}");
    private static final Pattern UUID_COMPACT = Pattern.compile("[0-9a-fA-F]{32}");
    private static final byte[] SQLITE_HEADER = "SQLite format 3\0".getBytes(StandardCharsets.US_ASCII);
    private static final LinkOption NO_LINKS = LinkOption.NOFOLLOW_LINKS;

    private final JdbcTemplate jdbc;
    private final ObjectMapper json;
    private final WindowsQueryService postgres;
    private final Path dataRoot;

    PilotWindows(JdbcTemplate jdbc, ObjectMapper json, WindowsQueryService postgres,
                 @Value("${TL_PILOT_DATA}") String root) {
        this.jdbc = jdbc;
        this.json = json;
        this.postgres = postgres;
        this.dataRoot = Path.of(root).toAbsolutePath().normalize();
    }

    private record CatalogRow(UUID id, String name, String metadata, boolean ready) {}

    private record Published(UUID id, String name, ObjectNode meta, boolean ready) {
        boolean springArtifact() { return meta.path("importer").asText().equals("spring"); }
    }

    private record Local(Path database, ObjectNode meta) {}

    List<JsonNode> batches() throws IOException {
        var catalog = new LinkedHashMap<String, JsonNode>();
        var ambiguous = new HashSet<String>();
        Path root = legacyRoot();
        if (root != null) {
            try (var directories = Files.list(root)) {
                for (Path directory : directories.sorted().toList()) {
                    String id = directory.getFileName().toString();
                    Local local = legacy(root, id);
                    if (local == null) continue;
                    String key = identityKey(id);
                    if (!ambiguous.contains(key) && catalog.putIfAbsent(key, local.meta()) != null) {
                        catalog.remove(key);
                        ambiguous.add(key);
                    }
                }
            }
        }
        for (Published row : published(CATALOG + " ORDER BY b.id")) {
            String key = row.id().toString();
            if (!row.ready()) {
                if (row.springArtifact()) catalog.remove(key);
                continue;
            }
            ObjectNode meta = row.meta();
            JsonNode local = catalog.get(key);
            String id = meta.path("id").asText("");
            if (!key.equals(identityKey(id))) id = key;
            if (local != null && !row.springArtifact()) {
                id = local.path("id").asText();
                if (local.has("remark")) meta.set("remark", local.get("remark"));
            }
            meta.put("id", id);
            if (!meta.path("name").isTextual()) meta.put("name", row.name());
            catalog.put(key, meta);
        }
        return catalog.values().stream().sorted(
                Comparator.comparing((JsonNode row) -> row.path("uploadedAt").asText("")).reversed()
                        .thenComparing(row -> row.path("id").asText()))
                .toList();
    }

    Object read(String command, String batchId, JsonNode args) throws IOException {
        if (command == null || batchId == null || !BATCH_ID.matcher(batchId).matches()) throw badRequest();
        boolean detail = "windows_get_event_detail".equals(command);
        WindowsQueryService.Filters filters = switch (command) {
            case "windows_get_log" -> filters(args, false);
            case "windows_fuzzy_search" -> filters(args, true);
            case "windows_get_event_detail" -> null;
            default -> throw badRequest();
        };
        long eventId = detail ? requiredLong(args, "id") : 0;

        UUID canonical = uuid(batchId);
        if (canonical != null) {
            var rows = published(CATALOG + " AND b.id=?", canonical);
            if (!rows.isEmpty()) {
                Published row = rows.get(0);
                if (row.ready()) {
                    // Once a batch is published, SQL failures cannot expose a stale local copy.
                    return detail ? postgres.detail(canonical, eventId) : postgres.events(canonical, filters);
                }
                if (row.springArtifact()) throw notFound();
            }
        }
        Path root = legacyRoot();
        if (root == null) throw notFound();
        Local local = canonical == null ? legacy(root, batchId) : legacyByIdentity(root, canonical);
        if (local == null) throw notFound();
        return readLegacy(local.database(), filters, detail, eventId);
    }

    private List<Published> published(String sql, Object... args) throws IOException {
        var rows = jdbc.query(sql, (row, index) -> new CatalogRow(
                row.getObject("id", UUID.class), row.getString("name"),
                row.getString("metadata"), row.getBoolean("ready")
        ), args);
        var result = new ArrayList<Published>(rows.size());
        for (CatalogRow row : rows) {
            JsonNode meta = json.readTree(row.metadata());
            result.add(new Published(row.id(), row.name(),
                    meta instanceof ObjectNode object ? object : json.createObjectNode(), row.ready()));
        }
        return result;
    }

    private Path legacyRoot() throws IOException {
        Path data = dataRoot.resolve("data");
        Path windows = data.resolve("windows");
        if (!Files.isDirectory(data, NO_LINKS) || !Files.isDirectory(windows, NO_LINKS)) return null;
        Path root = windows.toRealPath();
        return root.startsWith(dataRoot.toRealPath()) ? root : null;
    }

    private Local legacy(Path root, String id) throws IOException {
        if (!BATCH_ID.matcher(id).matches()) return null;
        Path directory = root.resolve(id);
        if (!Files.isDirectory(directory, NO_LINKS)) return null;
        directory = directory.toRealPath();
        if (!root.equals(directory.getParent())) return null;
        Path metadata = regularChild(directory, "meta.json");
        Path database = regularChild(directory, "win.db");
        if (metadata == null || database == null) return null;
        JsonNode contents;
        try {
            contents = json.readTree(metadata.toFile());
        } catch (com.fasterxml.jackson.core.JacksonException invalid) {
            return null;
        }
        if (!(contents instanceof ObjectNode meta)
                || "spring".equals(meta.path("importer").asText())) return null;
        if (meta.hasNonNull("id")
                && (!meta.path("id").isTextual() || !identityKey(id).equals(identityKey(meta.path("id").asText())))) {
            return null;
        }
        try (var input = Files.newInputStream(database)) {
            if (!Arrays.equals(input.readNBytes(SQLITE_HEADER.length), SQLITE_HEADER)) return null;
        }
        for (String suffix : List.of("-shm", "-wal", "-journal")) {
            String name = "win.db" + suffix;
            if (Files.exists(directory.resolve(name), NO_LINKS) && regularChild(directory, name) == null) return null;
        }
        meta.put("id", id);
        if (!meta.path("name").isTextual()) meta.put("name", id);
        if (!meta.path("files").isArray()) meta.putArray("files");
        if (!meta.path("totalEvents").isIntegralNumber()) meta.put("totalEvents", 0);
        return new Local(database, meta);
    }

    private Local legacyByIdentity(Path root, UUID id) throws IOException {
        try (var directories = Files.list(root)) {
            Local found = null;
            for (Path directory : directories.toList()) {
                String name = directory.getFileName().toString();
                if (!id.equals(uuid(name))) continue;
                Local row = legacy(root, name);
                if (row == null) continue;
                // Distinct directories sharing one permission identity cannot select different evidence.
                if (found != null) return null;
                found = row;
            }
            return found;
        }
    }

    private static Path regularChild(Path directory, String name) throws IOException {
        Path file = directory.resolve(name);
        if (!Files.isRegularFile(file, NO_LINKS)) return null;
        Path real = file.toRealPath();
        return directory.equals(real.getParent()) ? real : null;
    }

    private Object readLegacy(Path path, WindowsQueryService.Filters filters, boolean detail, long eventId)
            throws IOException {
        var config = new SQLiteConfig();
        config.setReadOnly(true);
        config.setBusyTimeout(10_000);
        try (Connection conn = DriverManager.getConnection(
                "jdbc:sqlite:" + path.toUri().toASCIIString() + "?mode=ro", config.toProperties())) {
            try (var settings = conn.createStatement()) {
                settings.execute("PRAGMA query_only=ON");
                settings.execute("PRAGMA trusted_schema=OFF");
            }
            conn.setAutoCommit(false);
            return detail ? detail(conn, eventId) : events(conn, filters);
        } catch (SQLException ex) {
            throw new IOException("Cannot read legacy Windows batch", ex);
        }
    }

    private Map<String, Object> detail(Connection conn, long id) throws SQLException, IOException {
        try (var stmt = prepare(conn, "SELECT " + COLUMNS + ", data_json FROM windows_event WHERE id=?", List.of(id));
             var row = stmt.executeQuery()) {
            if (!row.next()) throw notFound();
            var result = eventRow(row);
            String raw = row.getString(13);
            JsonNode data = null;
            if (raw != null) {
                try {
                    data = json.readTree(raw);
                } catch (com.fasterxml.jackson.core.JacksonException ignored) {
                    // The classic reader renders malformed legacy JSON as null.
                }
            }
            result.put("data", data);
            return result;
        }
    }

    private static Map<String, Object> events(Connection conn, WindowsQueryService.Filters filters) throws SQLException {
        long page = Math.max(1, filters.page());
        long perPage = Math.max(1, Math.min(500, filters.perPage()));
        long offset = (page - 1) > Long.MAX_VALUE / perPage ? Long.MAX_VALUE : (page - 1) * perPage;
        var predicate = new LegacyPredicates();
        // WEB-003：category: 前缀按来源归类取数（认旧格式 + TLSC），否则精确匹配
        String sourceClause = EventSource.sourceFilterClause(filters.sourceFile());
        if (sourceClause != null) predicate.clauses.add(sourceClause);
        else predicate.add("source_file=?", nonempty(filters.sourceFile()));
        predicate.add("event_id=?", filters.eventId());
        predicate.like("ip", filters.ip());
        predicate.like("user", filters.user());
        predicate.like("summary", filters.keyword());
        String fuzzy = nonempty(filters.fuzzy());
        if (fuzzy != null) {
            String fts = "id IN (SELECT rowid FROM win_fts WHERE win_fts MATCH ?)";
            String phrase = "\"" + fuzzy.replace("\"", "\"\"") + "\"";
            if (fuzzy.codePointCount(0, fuzzy.length()) >= 3 && supportsFts(conn, fts, phrase)) {
                predicate.add(fts, phrase);
            } else {
                predicate.clauses.add("(" + String.join(" OR ", FUZZY_COLUMNS.stream()
                        .map(column -> column + " LIKE ? ESCAPE '\\'").toList()) + ")");
                for (int i = 0; i < FUZZY_COLUMNS.size(); i++) {
                    predicate.values.add(QueryPredicates.literalPattern(fuzzy));
                }
            }
        }
        var undatedClauses = new ArrayList<>(predicate.clauses);
        undatedClauses.add("time<=0");
        long undated = count(conn, "SELECT COUNT(*) FROM windows_event WHERE " + String.join(" AND ", undatedClauses),
                predicate.values);
        predicate.timeRange(filters.timeStart(), filters.timeEnd(), filters.timeMode());
        String from = " FROM windows_event" + predicate.where();
        boolean grouped = Boolean.TRUE.equals(filters.group());
        String groups = " GROUP BY " + GROUP_KEYS;
        long total = count(conn, "SELECT COUNT(*)" + (grouped ? " FROM (SELECT 1" + from + groups + ")" : from),
                predicate.values);
        predicate.values.add(perPage);
        predicate.values.add(offset);
        String select = grouped
                ? "SELECT " + GROUP_KEYS + ", COUNT(*), MIN(time), MAX(time)" + from + groups
                        + " ORDER BY 4 DESC, 1, 2, 3"
                : "SELECT " + COLUMNS + from + " ORDER BY time DESC, id DESC";
        var data = new ArrayList<Map<String, Object>>();
        try (var stmt = prepare(conn, select + " LIMIT ? OFFSET ?", predicate.values);
             var rows = stmt.executeQuery()) {
            while (rows.next()) data.add(grouped ? groupRow(rows) : eventRow(rows));
        }
        return grouped ? Map.of("total", total, "undatedCount", undated, "data", data, "grouped", true)
                : Map.of("total", total, "undatedCount", undated, "data", data);
    }

    private static boolean supportsFts(Connection conn, String filter, String phrase) {
        try {
            if (count(conn, "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='win_fts'", List.of()) == 0) {
                return false;
            }
            count(conn, "SELECT COUNT(*) FROM windows_event WHERE " + filter, List.of(phrase));
            return true;
        } catch (SQLException unavailable) {
            return false;
        }
    }

    private static long count(Connection conn, String sql, List<?> values) throws SQLException {
        try (var stmt = prepare(conn, sql, values); var rows = stmt.executeQuery()) {
            if (!rows.next()) throw new SQLException("Missing count row");
            return rows.getLong(1);
        }
    }

    private static PreparedStatement prepare(Connection conn, String sql, List<?> values) throws SQLException {
        var stmt = conn.prepareStatement(sql);
        try {
            for (int i = 0; i < values.size(); i++) stmt.setObject(i + 1, values.get(i));
            return stmt;
        } catch (SQLException ex) {
            try { stmt.close(); } catch (SQLException close) { ex.addSuppressed(close); }
            throw ex;
        }
    }

    private static Map<String, Object> eventRow(ResultSet row) throws SQLException {
        var result = new LinkedHashMap<String, Object>();
        result.put("id", row.getLong(1));
        result.put("sourceFile", row.getString(2));
        result.put("recordId", nullableLong(row, 3));
        result.put("time", row.getLong(4));
        result.put("eventId", nullableLong(row, 5));
        result.put("provider", row.getString(6));
        result.put("channel", row.getString(7));
        result.put("level", nullableLong(row, 8));
        result.put("loginType", nullableLong(row, 9));
        result.put("user", row.getString(10));
        result.put("ip", row.getString(11));
        result.put("summary", row.getString(12));
        return result;
    }

    private static Map<String, Object> groupRow(ResultSet row) throws SQLException {
        var result = new LinkedHashMap<String, Object>();
        result.put("eventId", nullableLong(row, 1));
        result.put("ip", row.getString(2));
        result.put("key", row.getString(3));
        result.put("count", row.getLong(4));
        result.put("t0", row.getLong(5));
        result.put("t1", row.getLong(6));
        return result;
    }

    private static Long nullableLong(ResultSet row, int column) throws SQLException {
        long value = row.getLong(column);
        return row.wasNull() ? null : value;
    }

    private static WindowsQueryService.Filters filters(JsonNode args, boolean fuzzy) {
        long page = requiredLong(args, "page");
        long perPage = requiredLong(args, "perPage");
        if (fuzzy) {
            String query = text(args, "q");
            if (query == null) throw badRequest();
            return new WindowsQueryService.Filters(page, perPage, null, null, null, null, null, null, null, false, query);
        }
        return new WindowsQueryService.Filters(page, perPage, text(args, "sourceFile"), number(args, "eventId"),
                text(args, "ip"), text(args, "user"), number(args, "timeStart"), number(args, "timeEnd"),
                text(args, "keyword"), grouped(args), null, text(args, "timeMode"));
    }

    private static JsonNode field(JsonNode args, String key) {
        String snake = key.replaceAll("([A-Z])", "_$1").toLowerCase(java.util.Locale.ROOT);
        if (args == null) return com.fasterxml.jackson.databind.node.MissingNode.getInstance();
        return args.hasNonNull(key) ? args.path(key) : args.path(snake);
    }

    private static String text(JsonNode args, String key) { return field(args, key).textValue(); }

    private static boolean grouped(JsonNode args) {
        JsonNode value = field(args, "group");
        return value.isBoolean() ? value.booleanValue()
                : value.isIntegralNumber() && value.canConvertToLong() && value.longValue() != 0;
    }

    private static Long number(JsonNode args, String key) {
        JsonNode value = field(args, key);
        if (value.isIntegralNumber() && value.canConvertToLong()) return value.longValue();
        if (value.isTextual()) {
            try { return Long.parseLong(value.textValue()); } catch (NumberFormatException ignored) {}
        }
        return null;
    }

    private static long requiredLong(JsonNode args, String key) {
        Long value = number(args, key);
        if (value == null) throw badRequest();
        return value;
    }

    private static String nonempty(String value) { return value == null || value.isEmpty() ? null : value; }

    private static String identityKey(String id) {
        UUID normalized = uuid(id);
        return normalized == null ? id : normalized.toString();
    }

    private static UUID uuid(String id) {
        if (UUID_TEXT.matcher(id).matches()) return UUID.fromString(id);
        if (!UUID_COMPACT.matcher(id).matches()) return null;
        return UUID.fromString(id.substring(0, 8) + "-" + id.substring(8, 12) + "-"
                + id.substring(12, 16) + "-" + id.substring(16, 20) + "-" + id.substring(20));
    }

    private static ResponseStatusException badRequest() { return new ResponseStatusException(HttpStatus.BAD_REQUEST); }
    private static ResponseStatusException notFound() { return new ResponseStatusException(HttpStatus.NOT_FOUND); }

    private static final class LegacyPredicates {
        final List<String> clauses = new ArrayList<>();
        final List<Object> values = new ArrayList<>();

        void add(String clause, Object value) {
            if (value == null) return;
            clauses.add(clause);
            values.add(value);
        }

        void like(String column, String value) {
            if (nonempty(value) != null) add(column + " LIKE ? ESCAPE '\\'", QueryPredicates.literalPattern(value));
        }

        void timeRange(Long start, Long end, String mode) {
            if ("undated".equals(mode)) {
                clauses.add("time<=0");
                return;
            }
            if ("include_undated".equals(mode)) {
                var range = new ArrayList<String>();
                if (start != null) { range.add("time>=?"); values.add(start); }
                if (end != null) { range.add("time<=?"); values.add(end); }
                if (!range.isEmpty()) clauses.add("(time<=0 OR (" + String.join(" AND ", range) + "))");
                return;
            }
            add("time>=?", start);
            add("time<=?", end);
        }

        String where() { return clauses.isEmpty() ? "" : " WHERE " + String.join(" AND ", clauses); }
    }
}
