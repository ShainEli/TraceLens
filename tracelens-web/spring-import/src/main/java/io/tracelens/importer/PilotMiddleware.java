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
class PilotMiddleware {
    private static final Pattern ID = Pattern.compile("[A-Za-z0-9-]{1,64}");
    private static final Pattern UUID_ID = Pattern.compile("(?i)[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}|[0-9a-f]{32}");
    private static final LinkOption NO_LINKS = LinkOption.NOFOLLOW_LINKS;
    private static final String CATALOG = """
            SELECT b.id,b.name,b.meta::text,
                COALESCE(e.status='ready' AND b.status IN ('ready','archived'),false)
            FROM batches b LEFT JOIN batch_events e ON e.batch_id=b.id AND e.module='middleware'
            WHERE b.module='middleware'
            """;

    private record Published(UUID id, String name, String metadata, boolean ready) {}
    private record Local(Path db, ObjectNode meta) {}

    private final JdbcTemplate pg;
    private final ObjectMapper json;
    private final MiddlewareQueryService middleware;
    private final Path root;

    PilotMiddleware(JdbcTemplate pg, ObjectMapper json, MiddlewareQueryService middleware,
                    @Value("${TL_PILOT_DATA}") Path root) {
        this.pg = pg;
        this.json = json;
        this.middleware = middleware;
        this.root = root.toAbsolutePath().normalize().resolve("data/web");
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

    Map<String, Object> query(String id, String command, JsonNode args) throws IOException {
        if (!ID.matcher(id).matches()) throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        long page = args.path("page").asLong(1), perPage = args.path("perPage").asLong(25);
        boolean errors = command.equals("middleware_get_errors");
        boolean fuzzy = command.equals("middleware_fuzzy_search");
        String q = args.path("q").textValue();
        var filters = fuzzy
                ? new MiddlewareQueryService.Filters(page, perPage, null, null, null, null, null, null, false, q)
                : new MiddlewareQueryService.Filters(page, perPage, args.path("sourceIp").textValue(),
                        args.path("method").textValue(), number(args, "status"), number(args, "timeStart"),
                        number(args, "timeEnd"), args.path("keyword").textValue(), args.path("group").asBoolean(), null);
        var errorFilters = new MiddlewareQueryService.ErrorFilters(page, perPage, args.path("kind").textValue(),
                args.path("ip").textValue(), q);
        if (UUID_ID.matcher(id).matches()) {
            UUID batch = UUID.fromString(identity(id));
            var rows = published(CATALOG + " AND b.id=?", batch);
            if (!rows.isEmpty()) {
                if (rows.get(0).ready()) {
                    return errors ? middleware.errors(batch, errorFilters) : middleware.events(batch, filters);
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
            var database = new JdbcTemplate(new SingleConnectionDataSource(connection, true));
            return errors ? MiddlewareQueryService.legacyErrors(database, errorFilters)
                    : MiddlewareQueryService.legacyEvents(database, filters);
        } catch (SQLException e) {
            throw new IOException("Unable to read the legacy middleware batch", e);
        }
    }

    private Map<String, Local> localBatches() throws IOException {
        var result = new LinkedHashMap<String, Local>();
        var ambiguous = new HashSet<String>();
        if (!Files.isDirectory(root.getParent(), NO_LINKS) || !Files.isDirectory(root, NO_LINKS)) return result;
        try (var entries = Files.list(root)) {
            for (Path folder : entries.sorted().toList()) {
                String id = folder.getFileName().toString(), key = identity(id);
                if (!ID.matcher(id).matches() || ambiguous.contains(key) || !Files.isDirectory(folder, NO_LINKS)) continue;
                Path database = folder.resolve("log.db"), file = folder.resolve("meta.json");
                if (!Files.isRegularFile(database, NO_LINKS) || !Files.isRegularFile(file, NO_LINKS)) continue;
                if (List.of("-wal", "-shm", "-journal").stream()
                        .anyMatch(suffix -> Files.isSymbolicLink(folder.resolve("log.db" + suffix)))) continue;
                JsonNode value;
                try {
                    value = json.readTree(file.toFile());
                } catch (com.fasterxml.jackson.core.JsonProcessingException malformed) {
                    continue;
                }
                if (!(value instanceof ObjectNode meta) || "spring".equals(meta.path("importer").asText())
                        || !key.equals(identity(meta.path("id").asText(id)))) continue;
                meta.put("id", id);
                if (result.putIfAbsent(key, new Local(database, meta)) != null) {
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

    private static Long number(JsonNode args, String name) {
        JsonNode value = args.path(name);
        if (value.isIntegralNumber() && value.canConvertToLong()) return value.longValue();
        if (value.isTextual()) {
            try { return Long.parseLong(value.textValue()); } catch (NumberFormatException ignored) {}
        }
        return null;
    }

    private static ResponseStatusException notFound() {
        return new ResponseStatusException(HttpStatus.NOT_FOUND);
    }
}
