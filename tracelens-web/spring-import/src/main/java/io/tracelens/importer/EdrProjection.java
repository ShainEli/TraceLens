package io.tracelens.importer;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

@Service
@ConditionalOnProperty(name = "TL_WORKBENCH_ENABLED", havingValue = "true")
class EdrProjection {
    private static final int ANALYSIS_MAX_ROWS = 250_000;
    private static final int ANALYSIS_MAX_BYTES = 64 * 1024 * 1024;
    private static final int ANALYSIS_MAX_ROW_BYTES = 1024 * 1024;
    private static final int ANALYSIS_MAX_TABLES = 4096;
    private static final int ANALYSIS_BUFFER_ROWS = 8;
    private static final Map<String, List<String>> ANALYSIS_COLUMNS = Map.of(
            "processes", List.of("hash", "pid", "p_path_hash", "md5", "sha256", "signature", "sign_status",
                    "icon_spoof_flag", "file_hide_flag", "proc_time", "proc_file_ctime", "user_hash", "cmd_hash"),
            "files", List.of("hash", "file"),
            "cmds", List.of("hash", "cmd_line"),
            "dns_operator", List.of("name", "results", "c_time"),
            "net_connect_operator", List.of("src_hash", "src_ip", "dst_ip", "dst_port", "c_time"),
            "processes_create", List.of("des_hash", "src_hash"),
            "gen_processes_create", List.of("des_hash", "src_hash"));
    private final JdbcTemplate pg;
    private final ObjectMapper json;

    EdrProjection(JdbcTemplate pg, ObjectMapper json) {
        this.pg = pg;
        this.json = json;
    }

    private record Column(String name, String type) {}
    private record Table(String name, long rows, String columns, String definitions) {}

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ, timeout = 25)
    public void materialize(UUID batch, String operation, Path scratch) throws SQLException, IOException {
        Set<String> tables = switch (operation) {
            case "dns_records" -> Set.of("dns_operator", "processes", "files", "cmds");
            case "net_connections" -> Set.of("net_connect_operator", "processes", "files", "cmds");
            case "process_tree" -> Set.of("processes", "files", "cmds", "processes_create", "gen_processes_create");
            case "fileline" -> Set.of("processes", "files");
            case "risk" -> Set.<String>of();
            default -> throw new IllegalArgumentException("Unsupported EDR operation");
        };
        var structures = pg.query("""
                SELECT table_name,rows,columns::text,column_defs::text
                FROM ev_edr_tables WHERE batch_id=? ORDER BY table_name
                """, (row, index) -> new Table(row.getString(1), row.getLong(2), row.getString(3), row.getString(4)), batch);
        try (var sqlite = DriverManager.getConnection("jdbc:sqlite:" + scratch.resolve("edr.db"))) {
            try (var setup = sqlite.createStatement()) {
                setup.execute("PRAGMA journal_mode=OFF");
            }
            sqlite.setAutoCommit(false);
            for (Table table : structures) {
                if ("risk".equals(operation) || tables.contains(table.name())) copy(sqlite, batch, table);
            }
            sqlite.commit();
        }
    }

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ, timeout = 25,
            rollbackFor = {SQLException.class, IOException.class})
    public JsonNode materializeAnalysis(UUID batch, Path scratch) throws SQLException, IOException {
        var ready = pg.queryForObject("""
                SELECT EXISTS (SELECT 1 FROM batch_events WHERE batch_id=? AND module='edr' AND status='ready')
                """, Boolean.class, batch);
        if (!Boolean.TRUE.equals(ready)) throw new IOException("EDR batch is not ready");
        var catalog = pg.query("""
                SELECT table_name,rows,columns::text,column_defs::text
                FROM ev_edr_tables WHERE batch_id=? ORDER BY table_name COLLATE "C" LIMIT ?
                """, (row, index) -> new Table(row.getString(1), row.getLong(2), row.getString(3), row.getString(4)),
                batch, ANALYSIS_MAX_TABLES + 1);
        if (catalog.size() > ANALYSIS_MAX_TABLES) throw new IOException("EDR analysis table limit exceeded");
        var counts = json.createArrayNode();
        int remainingRows = ANALYSIS_MAX_ROWS;
        long remainingBytes = ANALYSIS_MAX_BYTES;
        try (var sqlite = DriverManager.getConnection("jdbc:sqlite:" + scratch.resolve("edr.db"))) {
            try (var setup = sqlite.createStatement()) {
                setup.execute("PRAGMA journal_mode=OFF");
            }
            sqlite.setAutoCommit(false);
            for (Table table : catalog) {
                if (table.rows() < 0) throw new IOException("Invalid EDR table count");
                counts.addObject().put("table", table.name()).put("rows", table.rows());
                var allowed = ANALYSIS_COLUMNS.get(table.name());
                if (allowed == null) continue;
                if (table.rows() > remainingRows) throw new IOException("EDR analysis row limit exceeded");
                var mapped = new ArrayList<Column>();
                var source = columns(table);
                for (String name : allowed) {
                    source.stream().filter(column -> column.name().equalsIgnoreCase(name)).findFirst()
                            .ifPresent(column -> mapped.add(new Column(name, column.name())));
                }
                remainingBytes -= copyAnalysis(sqlite, batch, table, mapped, remainingBytes, remainingRows);
                remainingRows -= (int) table.rows();
            }
            sqlite.commit();
        }
        return counts;
    }

    private long copyAnalysis(Connection sqlite, UUID batch, Table table, List<Column> mapped, long byteLimit,
                              int rowLimit) throws SQLException, IOException {
        var definitions = mapped.stream().map(column -> quote(column.name()) + " TEXT").toList();
        try (var setup = sqlite.createStatement()) {
            setup.execute("CREATE TABLE " + quote(table.name()) + " (id INTEGER PRIMARY KEY"
                    + (definitions.isEmpty() ? "" : ", " + String.join(", ", definitions)) + ")");
        }
        String bindings = "?, ".repeat(mapped.size()) + "?";
        try (var insert = sqlite.prepareStatement("INSERT INTO " + quote(table.name()) + " VALUES (" + bindings + ")")) {
            var fields = mapped.stream().map(Column::type).toArray(String[]::new);
            Long bytes = pg.query(connection -> {
                var select = connection.prepareStatement("""
                        SELECT size, CASE WHEN size<=? THEN payload::text END
                        FROM ev_edr_rows e
                        CROSS JOIN LATERAL (
                          SELECT COALESCE(jsonb_object_agg(key,value),'{}'::jsonb) AS payload
                          FROM jsonb_each(e.row) WHERE key=ANY(?::text[])
                        ) projected
                        CROSS JOIN LATERAL (SELECT octet_length(payload::text) AS size) measured
                        WHERE batch_id=? AND table_name=? ORDER BY id LIMIT ?
                        """);
                select.setInt(1, ANALYSIS_MAX_ROW_BYTES);
                select.setArray(2, connection.createArrayOf("text", fields));
                select.setObject(3, batch);
                select.setString(4, table.name());
                select.setInt(5, rowLimit + 1);
                select.setFetchSize(ANALYSIS_BUFFER_ROWS);
                return select;
            }, rows -> {
                long written = 0;
                int count = 0;
                while (rows.next()) {
                    written += rows.getInt(1);
                    String payload = rows.getString(2);
                    if (payload == null || written > byteLimit || count >= table.rows()) {
                        throw new SQLException("EDR analysis projection limit or catalog mismatch");
                    }
                    insert.setInt(1, ++count);
                    try {
                        JsonNode row = json.readTree(payload);
                        for (int index = 0; index < mapped.size(); index++) {
                            insert.setObject(index + 2, value(row.path(mapped.get(index).type())));
                        }
                    } catch (IOException error) {
                        throw new SQLException("Invalid projected EDR evidence", error);
                    }
                    insert.addBatch();
                    if (count % ANALYSIS_BUFFER_ROWS == 0) insert.executeBatch();
                }
                if (count != table.rows()) throw new SQLException("EDR analysis projected row count mismatch");
                if (count % ANALYSIS_BUFFER_ROWS != 0) insert.executeBatch();
                return written;
            });
            if (bytes == null) throw new IOException("Missing EDR analysis projection");
            return bytes;
        }
    }

    private void copy(Connection sqlite, UUID batch, Table table) throws SQLException, IOException {
        List<Column> columns = columns(table);
        String target = quote(table.name());
        var definitions = columns.stream().map(column -> quote(column.name()) + " " + affinity(column.type())).toList();
        try (var setup = sqlite.createStatement()) {
            setup.execute("CREATE TABLE " + target + " (id INTEGER PRIMARY KEY"
                    + (definitions.isEmpty() ? "" : ", " + String.join(", ", definitions)) + ")");
        }
        String bindings = "?,".repeat(columns.size()) + "?";
        try (var insert = sqlite.prepareStatement("INSERT INTO " + target + " VALUES (" + bindings + ")")) {
            Long copied = pg.query(connection -> {
                var select = connection.prepareStatement("""
                        SELECT id,row::text FROM ev_edr_rows WHERE batch_id=? AND table_name=? ORDER BY id
                        """);
                select.setFetchSize(1024);
                select.setObject(1, batch);
                select.setString(2, table.name());
                return select;
            }, source -> {
                long count = 0;
                while (source.next()) {
                    insert.setLong(1, source.getLong(1));
                    JsonNode row;
                    try {
                        row = json.readTree(source.getString(2));
                    } catch (IOException e) {
                        throw new SQLException("Invalid EDR row in PostgreSQL", e);
                    }
                    if (!row.isObject()) throw new SQLException("Invalid EDR row in PostgreSQL");
                    for (int i = 0; i < columns.size(); ++i) {
                        insert.setObject(i + 2, value(row.path(columns.get(i).name())));
                    }
                    insert.addBatch();
                    if (++count % 1024 == 0) insert.executeBatch();
                }
                if (count % 1024 != 0) insert.executeBatch();
                return count;
            });
            if (copied == null || copied != table.rows()) throw new SQLException("EDR projected row count mismatch");
        }
    }

    private List<Column> columns(Table table) throws IOException {
        var result = new ArrayList<Column>();
        var seen = new HashSet<>(Set.of("id"));
        if (table.definitions() == null) {
            JsonNode columns = json.readTree(table.columns());
            if (!columns.isArray()) throw new IOException("Invalid EDR columns");
            for (JsonNode name : columns) add(result, seen, name.textValue(), "");
        } else {
            JsonNode definitions = json.readTree(table.definitions());
            if (!definitions.isArray() || definitions.isEmpty()
                    || !"id".equals(definitions.get(0).path("name").textValue())) {
                throw new IOException("Invalid EDR column definitions");
            }
            for (int i = 1; i < definitions.size(); ++i) {
                JsonNode definition = definitions.get(i);
                add(result, seen, definition.path("name").textValue(), definition.path("type").asText(""));
            }
        }
        return result;
    }

    private static void add(List<Column> columns, Set<String> seen, String name, String type) throws IOException {
        if (name == null || name.isBlank() || name.indexOf('\0') >= 0 || !seen.add(name.toLowerCase(Locale.ROOT))) {
            throw new IOException("Invalid EDR column name");
        }
        columns.add(new Column(name, type));
    }

    private static String affinity(String type) {
        String upper = type.toUpperCase(Locale.ROOT);
        if (upper.contains("INT")) return "INTEGER";
        if (upper.contains("CHAR") || upper.contains("CLOB") || upper.contains("TEXT")) return "TEXT";
        if (upper.isBlank() || upper.contains("BLOB")) return "BLOB";
        if (upper.contains("REAL") || upper.contains("FLOA") || upper.contains("DOUB")) return "REAL";
        return "NUMERIC";
    }

    private static Object value(JsonNode cell) throws SQLException {
        if (cell.isNull() || cell.isMissingNode()) return null;
        if (cell.isTextual()) return cell.textValue();
        if (cell.isIntegralNumber() && cell.canConvertToLong()) return cell.longValue();
        if (cell.isFloatingPointNumber()) return cell.doubleValue();
        JsonNode bytes = cell.path("bytes");
        if (!cell.isObject() || cell.size() != 2 || !"blob".equals(cell.path("type").textValue()) || !bytes.isArray()) {
            throw new SQLException("Invalid EDR cell");
        }
        byte[] raw = new byte[bytes.size()];
        for (int i = 0; i < raw.length; ++i) {
            JsonNode item = bytes.get(i);
            if (!item.isIntegralNumber() || !item.canConvertToInt() || item.intValue() < 0 || item.intValue() > 255) {
                throw new SQLException("Invalid EDR BLOB byte");
            }
            raw[i] = (byte) item.intValue();
        }
        return raw;
    }

    private static String quote(String identifier) {
        return "\"" + identifier.replace("\"", "\"\"") + "\"";
    }
}
