package io.tracelens.importer;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.StringJoiner;
import java.util.UUID;
import static io.tracelens.importer.BatchImportService.integer;
import static io.tracelens.importer.BatchImportService.string;

final class EdrArtifactImport {
    private static final int BATCH_SIZE = 512;

    private static final class Table {
        final JsonNode columns;
        final long expected;
        long observed;
        long lastId;

        Table(JsonNode columns, long expected) {
            this.columns = columns;
            this.expected = expected;
        }
    }

    static long write(Connection connection, ObjectMapper json, UUID id, JsonNode manifest,
                      Path events, Set<String> evidence, long expected) throws IOException, SQLException {
        Set<String> sources = reportedSources(manifest, evidence);
        Map<String, Table> tables = writeTables(connection, json, id, manifest.path("tables"), expected);
        var readerJson = json.reader().with(DeserializationFeature.FAIL_ON_TRAILING_TOKENS,
                DeserializationFeature.FAIL_ON_READING_DUP_TREE_KEY, DeserializationFeature.USE_BIG_DECIMAL_FOR_FLOATS);
        long count = 0;
        try (var reader = Files.newBufferedReader(events); var row = connection.prepareStatement("""
                INSERT INTO ev_edr_rows(batch_id,table_name,id,row,vals_text,source_path)
                VALUES (?,?,?,?::jsonb,?,?)
                """)) {
            String line;
            while ((line = reader.readLine()) != null) {
                JsonNode event = readerJson.readTree(line);
                if (event == null || !event.isObject()) throw new IOException("Invalid EDR row");
                String name = string(event, "table", false);
                String source = string(event, "source_path", false);
                Table table = tables.get(name);
                JsonNode values = event.path("values");
                if (table == null || !sources.contains(source) || !values.isArray()
                        || values.size() != table.columns.size()) {
                    throw new IOException("Invalid EDR table, source, or row width");
                }
                JsonNode key = values.get(0);
                // The CLI emits each table in increasing generated id order.
                if (!key.isIntegralNumber() || !key.canConvertToLong() || key.longValue() <= table.lastId) {
                    throw new IOException("Invalid or duplicate EDR row id");
                }
                table.lastId = key.longValue();
                if (++table.observed > table.expected) throw new IOException("EDR table row count mismatch");
                var payload = json.createObjectNode();
                var search = new StringJoiner(" ");
                for (int index = 1; index < values.size(); index++) {
                    JsonNode value = values.get(index);
                    String display = display(value);
                    if (display != null) search.add(display);
                    payload.set(table.columns.get(index).get("name").textValue(), value);
                }
                row.setObject(1, id);
                row.setString(2, name);
                row.setLong(3, table.lastId);
                row.setString(4, payload.toString());
                row.setString(5, search.toString());
                row.setString(6, source);
                row.addBatch();
                if (++count % BATCH_SIZE == 0) row.executeBatch();
            }
            if (count % BATCH_SIZE != 0) row.executeBatch();
        }
        if (count != expected || tables.values().stream().anyMatch(table -> table.observed != table.expected)) {
            throw new IOException("EDR table row count mismatch");
        }
        return count;
    }

    private static Set<String> reportedSources(JsonNode manifest, Set<String> evidence) throws IOException {
        JsonNode files = manifest.path("files");
        JsonNode time = manifest.path("timeRange");
        string(manifest, "name", false);
        if (!files.isArray() || !time.isArray() || time.size() != 2
                || !time.get(0).isIntegralNumber() || !time.get(0).canConvertToLong()
                || !time.get(1).isIntegralNumber() || !time.get(1).canConvertToLong()) {
            throw new IOException("Invalid EDR manifest metadata");
        }
        Set<String> sources = new HashSet<>();
        for (JsonNode file : files) {
            String source = string(file, "source_path", false);
            if (!evidence.contains(source) || !sources.add(source)) throw new IOException("Invalid EDR file report source");
        }
        return sources;
    }

    private static Map<String, Table> writeTables(Connection connection, ObjectMapper json, UUID batch,
                                                 JsonNode manifestTables, long total) throws IOException, SQLException {
        if (!manifestTables.isArray()) throw new IOException("Invalid EDR table definitions");
        Map<String, Table> tables = new HashMap<>();
        long declared = 0;
        try (var statement = connection.prepareStatement("""
                INSERT INTO ev_edr_tables(batch_id,table_name,columns,rows,column_defs) VALUES (?,?,?::jsonb,?,?::jsonb)
                """)) {
            for (JsonNode entry : manifestTables) {
                String name = string(entry, "table", false);
                JsonNode columns = entry.path("columns");
                long rows = integer(entry, "rows");
                if (name.isBlank() || !columns.isArray() || columns.isEmpty() || rows < 0 || rows > total - declared
                        || tables.putIfAbsent(name, new Table(columns, rows)) != null) {
                    throw new IOException("Invalid or duplicate EDR table definition");
                }
                if (!"id".equals(columns.get(0).path("name").textValue())
                        || !"INTEGER".equals(columns.get(0).path("type").textValue())) {
                    throw new IOException("Invalid EDR generated id column");
                }
                Set<String> names = new HashSet<>();
                var ordered = json.createArrayNode();
                for (JsonNode column : columns) {
                    String columnName = string(column, "name", false);
                    string(column, "type", false);
                    if (!names.add(columnName)) throw new IOException("Duplicate EDR column definition");
                    if (!"id".equals(columnName)) ordered.add(columnName);
                }
                declared += rows;
                statement.setObject(1, batch);
                statement.setString(2, name);
                statement.setString(3, ordered.toString());
                statement.setLong(4, rows);
                statement.setString(5, columns.toString());
                statement.addBatch();
            }
            if (declared != total) throw new IOException("EDR manifest row count mismatch");
            statement.executeBatch();
        }
        return tables;
    }

    static String display(JsonNode value) throws IOException {
        if (value.isNull()) return null;
        if (value.isTextual() || value.isFloatingPointNumber()
                || (value.isIntegralNumber() && value.canConvertToLong())) return value.asText();
        JsonNode bytes = value.path("bytes");
        if (!value.isObject() || value.size() != 2 || !"blob".equals(value.path("type").textValue())
                || !bytes.isArray()) {
            throw new IOException("Invalid EDR cell type");
        }
        byte[] raw = new byte[bytes.size()];
        for (int i = 0; i < raw.length; i++) {
            JsonNode item = bytes.get(i);
            if (!item.isIntegralNumber() || !item.canConvertToInt() || item.intValue() < 0 || item.intValue() > 255) {
                throw new IOException("Invalid EDR blob byte");
            }
            raw[i] = (byte) item.intValue();
        }
        // PostgreSQL text excludes NUL. The tagged JSONB cell retains every original byte.
        return new String(raw, StandardCharsets.UTF_8).replace('\0', '\ufffd');
    }
}
