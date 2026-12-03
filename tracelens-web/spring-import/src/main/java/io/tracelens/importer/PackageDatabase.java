package io.tracelens.importer;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

@Component
@ConditionalOnExpression("'${TL_EXPORTS:off}' != 'off'")
class PackageDatabase {
    private record Relation(String name, String fields, String order, boolean partition) {
        Set<String> keys() { return Set.of(fields.split(",")); }
        String selections() {
            return java.util.Arrays.stream(fields.split(",")).map(field -> "record." + field).collect(Collectors.joining(","));
        }
    }

    private static List<Relation> relations(String module) {
        return switch (module) {
            case "windows" -> List.of(new Relation("ev_windows",
                    "id,source_file,record_id,time,event_id,provider,channel,level,login_type,username,ip,summary,data_json,source_path,computer",
                    "id", true));
            case "linux" -> List.of(new Relation("ev_linux", "id,source,kind,time,hostname,username,ip,path,content,summary,source_path",
                    "id", true));
            case "middleware" -> List.of(new Relation("ev_middleware",
                    "id,time,source_ip,source_port,method,uri,status,request_size,response_size,response_time,referer,user_agent,middleware_type,xff,source_path",
                    "id", true), new Relation("ev_middleware_errors", "id,file,line_no,kind,ip,content,source_path", "id", true));
            case "database" -> List.of(new Relation("ev_database",
                    "id,source,kind,time,ip,hostname,username,program,service,content,summary,source_path", "id", true));
            case "edr" -> List.of(new Relation("ev_edr_tables", "table_name,columns,rows,column_defs", "table_name", false),
                    new Relation("ev_edr_rows", "table_name,id,row,vals_text,source_path", "table_name,id", true));
            default -> throw new IllegalArgumentException("Invalid package module");
        };
    }

    private final JdbcTemplate pg;
    private final ObjectMapper json;

    PackageDatabase(JdbcTemplate pg, ObjectMapper json) {
        this.pg = pg;
        this.json = json;
    }

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ, timeout = 180)
    public ObjectNode snapshot(String module, UUID id, Path destination) throws IOException {
        ObjectNode counts = json.createObjectNode();
        for (Relation relation : relations(module)) {
            try (var out = Files.newBufferedWriter(destination.resolve(relation.name() + ".jsonl"))) {
                Long count = pg.query(connection -> {
                    var query = connection.prepareStatement("SELECT to_jsonb(r)::text FROM (SELECT " + relation.fields()
                            + " FROM " + relation.name() + " WHERE batch_id=? ORDER BY " + relation.order() + ") r");
                    query.setFetchSize(1024);
                    query.setObject(1, id);
                    return query;
                }, result -> {
                    long rows = 0;
                    try {
                        while (result.next()) {
                            out.write(result.getString(1));
                            out.newLine();
                            rows++;
                        }
                    } catch (IOException error) {
                        throw new UncheckedIOException(error);
                    }
                    return rows;
                });
                counts.put(relation.name(), count);
            } catch (UncheckedIOException error) {
                throw error.getCause();
            }
        }
        Long registered = pg.queryForObject("SELECT rows FROM batch_events WHERE batch_id=? AND module=? AND status='ready'",
                Long.class, id, module);
        if (registered != eventRows(module, counts)) throw new IOException("Published counts do not match captured rows");
        return counts;
    }

    long eventRows(String module, JsonNode counts) throws IOException {
        if (!counts.isObject() || counts.size() != relations(module).size()) throw new IOException("Invalid stream counts");
        long total = 0;
        for (Relation relation : relations(module)) {
            JsonNode count = counts.path(relation.name());
            if (!count.isIntegralNumber() || !count.canConvertToLong() || count.longValue() < 0) {
                throw new IOException("Invalid relation row count");
            }
            if (relation.partition()) total = Math.addExact(total, count.longValue());
        }
        return total;
    }

    void validate(String module, Path directory, JsonNode counts, Set<String> evidence) throws IOException {
        eventRows(module, counts);
        try (var files = Files.list(directory)) {
            var expected = relations(module).stream().map(relation -> relation.name() + ".jsonl").collect(Collectors.toSet());
            var actual = files.map(path -> path.getFileName().toString()).collect(Collectors.toSet());
            if (!actual.equals(expected)) throw new IOException("Invalid package streams");
        }
        var definitions = new java.util.HashMap<String, List<String>>();
        for (Relation relation : relations(module)) {
            long rows = 0;
            try (var reader = Files.newBufferedReader(directory.resolve(relation.name() + ".jsonl"))) {
                for (String line; (line = next(reader)) != null;) {
                    JsonNode row = json.readTree(line);
                    if (row == null || !row.isObject()
                            || !row.properties().stream().map(java.util.Map.Entry::getKey).collect(Collectors.toSet()).equals(relation.keys())) {
                        throw new IOException("Invalid package row");
                    }
                    JsonNode source = row.path("source_path");
                    if (!source.isMissingNode() && !source.isNull() && !source.isTextual()) {
                        throw new IOException("Invalid evidence reference type");
                    }
                    if (source.isTextual() && !source.asText().isBlank() && !evidence.contains(source.asText())) {
                        throw new IOException("Source path absent from retained evidence");
                    }
                    if (relation.name().equals("ev_edr_tables")) validateTable(row, definitions);
                    if (relation.name().equals("ev_edr_rows")) validateEdrRow(row, definitions);
                    rows++;
                }
            }
            if (rows != counts.path(relation.name()).longValue()) throw new IOException("Package rows do not match inventory");
        }
    }

    private static void validateTable(JsonNode row, java.util.Map<String, List<String>> definitions) throws IOException {
        String table = row.path("table_name").textValue();
        JsonNode columns = row.path("columns"), count = row.path("rows");
        if (table == null || table.isBlank() || !columns.isArray() || columns.size() > 16_384
                || !count.isIntegralNumber() || !count.canConvertToLong() || count.longValue() < 0) {
            throw new IOException("Invalid EDR table inventory");
        }
        var ordered = new java.util.ArrayList<String>();
        var unique = new java.util.HashSet<String>();
        unique.add("id");
        for (JsonNode column : columns) {
            String name = column.textValue();
            if (name == null || name.isBlank() || !unique.add(name.toLowerCase(java.util.Locale.ROOT))) {
                throw new IOException("Invalid EDR column inventory");
            }
            ordered.add(name);
        }
        JsonNode types = row.path("column_defs");
        if (!types.isNull()) {
            if (!types.isArray() || types.size() != ordered.size() + 1
                    || !"id".equals(types.path(0).path("name").asText())
                    || !"INTEGER".equals(types.path(0).path("type").asText())) {
                throw new IOException("Invalid EDR table definition");
            }
            for (int i = 0; i < ordered.size(); i++) {
                JsonNode column = types.get(i + 1);
                if (!ordered.get(i).equals(column.path("name").asText()) || !column.path("type").isTextual()) {
                    throw new IOException("Invalid EDR column definitions");
                }
            }
        }
        if (definitions.putIfAbsent(table, ordered) != null) throw new IOException("Duplicate EDR table");
    }

    private static void validateEdrRow(JsonNode row, java.util.Map<String, List<String>> definitions) throws IOException {
        var columns = definitions.get(row.path("table_name").textValue());
        JsonNode values = row.path("row"), id = row.path("id");
        if (columns == null || !values.isObject() || values.size() != columns.size()
                || !id.isIntegralNumber() || !id.canConvertToLong() || id.longValue() <= 0) {
            throw new IOException("Invalid EDR package row");
        }
        for (String column : columns) {
            JsonNode cell = values.get(column);
            if (cell == null) throw new IOException("Missing EDR column");
            EdrArtifactImport.display(cell);
        }
    }

    void restore(String module, UUID id, Path directory, JsonNode counts) throws IOException {
        for (Relation relation : relations(module)) {
            if (relation.partition()) {
                pg.execute("CREATE TABLE " + relation.name() + "_" + id.toString().replace('-', '_')
                        + " PARTITION OF " + relation.name() + " FOR VALUES IN ('" + id + "')");
            }
            String insert = "INSERT INTO " + relation.name() + "(batch_id," + relation.fields() + ") SELECT ?,"
                    + relation.selections() + " FROM jsonb_populate_record(NULL::" + relation.name() + ",?::jsonb) record";
            try (var reader = Files.newBufferedReader(directory.resolve(relation.name() + ".jsonl"))) {
                var pending = new java.util.ArrayList<Object[]>(256);
                for (String line; (line = next(reader)) != null;) {
                    pending.add(new Object[]{id, line});
                    if (pending.size() == 256) {
                        pg.batchUpdate(insert, pending);
                        pending.clear();
                    }
                }
                if (!pending.isEmpty()) pg.batchUpdate(insert, pending);
            }
        }
        if ("edr".equals(module)) {
            Boolean mismatch = pg.queryForObject("""
                    SELECT EXISTS (
                      SELECT 1 FROM (SELECT table_name,rows FROM ev_edr_tables WHERE batch_id=?) t
                      FULL JOIN (SELECT table_name,count(*) n FROM ev_edr_rows WHERE batch_id=? GROUP BY table_name) r
                      USING (table_name) WHERE t.rows IS NULL OR t.rows<>COALESCE(r.n,0))
                    """, Boolean.class, id, id);
            if (Boolean.TRUE.equals(mismatch)) throw new IOException("EDR table row inventory mismatch");
        }
        pg.update("INSERT INTO batch_events(batch_id,module,rows,status) VALUES (?,?,?,'ready')",
                id, module, eventRows(module, counts));
    }

    private static String next(BufferedReader reader) throws IOException {
        StringBuilder line = new StringBuilder();
        int c;
        while ((c = reader.read()) != -1 && c != '\n') {
            if (line.length() == 8 * 1024 * 1024) throw new IOException("Package row exceeds size limit");
            line.append((char) c);
        }
        if (c == -1 && line.isEmpty()) return null;
        if (line.isEmpty()) throw new IOException("Empty package row");
        return line.toString();
    }
}
