package io.tracelens.importer;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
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
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.SingleConnectionDataSource;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;
import org.sqlite.SQLiteConfig;

@Service
@ConditionalOnProperty(name = "TL_PILOT_ENABLED", havingValue = "true")
class PilotEdr {
    private static final Pattern ID = Pattern.compile("[A-Za-z0-9-]{1,64}");
    private static final Pattern UUID_ID = Pattern.compile("(?i)[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}|[0-9a-f]{32}");
    private static final LinkOption NO_LINKS = LinkOption.NOFOLLOW_LINKS;
    private static final String CATALOG = """
            SELECT b.id,b.name,b.meta::text,
                COALESCE(e.status='ready' AND b.status IN ('ready','archived'),false)
            FROM batches b LEFT JOIN batch_events e ON e.batch_id=b.id AND e.module='edr'
            WHERE b.module='edr'
            """;
    private static final String SQLITE_TABLES =
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'";

    private record Published(UUID id, String name, String metadata, boolean ready) {}
    private record Local(Path db, ObjectNode meta) {}

    private final JdbcTemplate pg;
    private final ObjectMapper json;
    private final EdrQueryService edr;
    private final Path root;

    PilotEdr(JdbcTemplate pg, ObjectMapper json, EdrQueryService edr, @Value("${TL_PILOT_DATA}") Path root) {
        this.pg = pg;
        this.json = json;
        this.edr = edr;
        this.root = root.toAbsolutePath().normalize().resolve("data/edr");
    }

    List<JsonNode> batches() throws IOException {
        var locals = localBatches();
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
            Local local = locals.get(key);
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

    Map<String, ?> query(String id, boolean tables, JsonNode args) throws IOException {
        return query(id, tables, args, false);
    }

    Map<String, ?> query(String id, boolean tables, JsonNode args, boolean includeIds) throws IOException {
        if (!ID.matcher(id).matches()) throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        EdrQueryService.Filters filters = tables ? null : new EdrQueryService.Filters(
                PilotIdentity.requiredText(args, "table", 512), args.path("page").asLong(1),
                args.path("perPage").asLong(50), args.path("q").asText(""));
        if (UUID_ID.matcher(id).matches()) {
            UUID batch = UUID.fromString(identity(id));
            var rows = published(CATALOG + " AND b.id=?", batch);
            if (!rows.isEmpty()) {
                if (rows.get(0).ready()) {
                    return tables ? edr.tables(batch)
                            : display(includeIds ? edr.rowsWithReferences(batch, filters) : edr.rows(batch, filters));
                }
                if ("spring".equals(metadata(rows.get(0).metadata()).path("importer").asText())) throw notFound();
            }
        }
        Local local = localBatches().get(identity(id));
        if (local == null) throw notFound();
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
            var db = new JdbcTemplate(new SingleConnectionDataSource(connection, true));
            return tables ? Map.of("tables", legacyTables(db)) : legacyRows(db, filters);
        } catch (SQLException e) {
            throw new IOException("Unable to read the legacy EDR batch", e);
        }
    }

    private static List<EdrQueryService.Table> legacyTables(JdbcTemplate db) {
        return db.queryForList(SQLITE_TABLES + " ORDER BY name", String.class).stream()
                .map(name -> new EdrQueryService.Table(name,
                        db.queryForObject("SELECT COUNT(*) FROM " + quote(name), Long.class))).toList();
    }

    private static Map<String, Object> legacyRows(JdbcTemplate db, EdrQueryService.Filters filters) {
        String table = filters.table();
        if (db.queryForList(SQLITE_TABLES + " AND name=?", String.class, table).isEmpty()) throw notFound();
        var columns = db.queryForList("SELECT name FROM pragma_table_info(?) ORDER BY cid", String.class, table);
        if (columns.isEmpty()) throw notFound();
        var dataColumns = columns.stream().filter(name -> !name.equals("id")).toList();
        var fields = dataColumns.stream().map(PilotEdr::quote).toList();
        var bindings = new ArrayList<Object>();
        String clause = "";
        if (!filters.q().isEmpty()) {
            if (fields.isEmpty()) return Map.of("total", 0L, "columns", dataColumns, "data", List.of());
            clause = " WHERE " + String.join(" OR ", fields.stream().map(name -> "CAST(" + name
                    + " AS TEXT) LIKE ? ESCAPE '\\'").toList());
            fields.forEach(name -> bindings.add(QueryPredicates.literalPattern(filters.q())));
        }
        String from = " FROM " + quote(table) + clause;
        Long count = db.queryForObject("SELECT COUNT(*)" + from, Long.class, bindings.toArray());
        long size = Math.min(500, Math.max(1, filters.perPage()));
        long page = Math.max(1, filters.page()) - 1;
        bindings.add(size);
        bindings.add(page > Long.MAX_VALUE / size ? Long.MAX_VALUE : page * size);
        String order = columns.contains("id") ? " ORDER BY rowid DESC" : "";
        var rows = db.query("SELECT " + (fields.isEmpty() ? "1" : String.join(",", fields))
                        + from + order + " LIMIT ? OFFSET ?", (row, index) -> {
                    var cells = new LinkedHashMap<String, Object>();
                    for (int i = 0; i < dataColumns.size(); ++i) {
                        Object value = row.getObject(i + 1);
                        cells.put(dataColumns.get(i), value instanceof byte[] bytes
                                ? new String(bytes, StandardCharsets.UTF_8) : value);
                    }
                    return cells;
                }, bindings.toArray());
        return Map.of("total", count, "columns", dataColumns, "data", rows);
    }

    private static Map<String, Object> display(Map<String, Object> result) {
        if (result.get("data") instanceof List<?> data) {
            for (Object row : data) {
                if (!(row instanceof ObjectNode cells)) continue;
                for (var field : cells.properties()) {
                    JsonNode value = field.getValue();
                    var bytes = value.path("bytes");
                    if (!value.isObject() || value.size() != 2 || !"blob".equals(value.path("type").asText())
                            || !bytes.isArray()) continue;
                    byte[] buffer = new byte[bytes.size()];
                    boolean valid = true;
                    for (int i = 0; i < buffer.length; i++) {
                        JsonNode element = bytes.get(i);
                        if (!element.isIntegralNumber() || !element.canConvertToInt()
                                || element.intValue() < 0 || element.intValue() > 255) {
                            valid = false;
                            break;
                        }
                        buffer[i] = (byte) element.intValue();
                    }
                    if (valid) cells.put(field.getKey(), new String(buffer, StandardCharsets.UTF_8));
                }
            }
        }
        return result;
    }

    private Map<String, Local> localBatches() throws IOException {
        var result = new LinkedHashMap<String, Local>();
        var ambiguous = new HashSet<String>();
        if (!Files.isDirectory(root.getParent(), NO_LINKS) || !Files.isDirectory(root, NO_LINKS)) return result;
        try (var entries = Files.list(root)) {
            for (Path folder : entries.sorted().toList()) {
                String id = folder.getFileName().toString(), key = identity(id);
                if (!ID.matcher(id).matches() || ambiguous.contains(key) || !Files.isDirectory(folder, NO_LINKS)) continue;
                Path db = folder.resolve("edr.db"), file = folder.resolve("meta.json");
                if (!Files.isRegularFile(db, NO_LINKS) || !Files.isRegularFile(file, NO_LINKS)) continue;
                if (List.of("-wal", "-shm", "-journal").stream()
                        .anyMatch(suffix -> Files.isSymbolicLink(folder.resolve("edr.db" + suffix)))) continue;
                JsonNode value;
                try {
                    value = json.readTree(file.toFile());
                } catch (com.fasterxml.jackson.core.JsonProcessingException malformed) {
                    continue;
                }
                if (!(value instanceof ObjectNode meta) || "spring".equals(meta.path("importer").asText())
                        || !key.equals(identity(meta.path("id").asText(id)))) continue;
                meta.put("id", id);
                if (result.putIfAbsent(key, new Local(db, meta)) != null) {
                    result.remove(key);
                    ambiguous.add(key);
                }
            }
        }
        return result;
    }

    private List<Published> published(String query, Object... args) {
        return pg.query(query, (row, index) -> new Published(row.getObject(1, UUID.class), row.getString(2),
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

    private static String quote(String identifier) {
        return "\"" + identifier.replace("\"", "\"\"") + "\"";
    }

    private static ResponseStatusException notFound() {
        return new ResponseStatusException(HttpStatus.NOT_FOUND);
    }
}
