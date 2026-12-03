package io.tracelens.importer;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.web.server.ResponseStatusException;

@Component
@org.springframework.boot.autoconfigure.condition.ConditionalOnExpression(
        "${TL_WINDOWS_FUSION:false} or ${TL_WINDOWS_TIERED:false}")
class FusionEvidence {
    private static final List<String> MODULES = List.of("edr", "middleware", "database");
    private static final Map<String, String> LINKS = Map.of(
            "edr", "edrBatch", "middleware", "middlewareBatch", "database", "dbBatch");
    private static final Map<String, String> DATABASES = Map.of(
            "windows", "win.db", "edr", "edr.db", "middleware", "log.db", "database", "db.db");
    private static final String WINDOWS_PRIORITIES = "21,39,1102,1149,4104,4624,4625,4688,4697,4698,4720,4722,4724,4726,4732,4740,7045";
    private static final Map<String, List<String>> EDR_FIELDS = Map.of(
            "processes", List.of("pid", "sha256", "proc_time"),
            "dns_operator", List.of("src_hash", "name", "c_time"),
            "net_connect_operator", List.of("src_hash", "dst_ip", "dst_port", "src_ip", "proto", "c_time"),
            "processes_create", List.of("src_hash", "des_hash", "c_time"));
    private static final Map<String, Map<String, String>> ARTIFACT_FIELDS = Map.of(
            "process", Map.of("pid","PID","ppid","PPID","name","Name","exe","Path"),
            "network", Map.of("proto","Protocol","local_addr","LocalAddress","local_port","LocalPort",
                    "remote_addr","RemoteAddress","remote_port","RemotePort","state","State","pid","PID"),
            "service", Map.of("name","Name","display","DisplayName","service_type","ServiceType","start","StartType"));

    record Source(String module, String id) {}
    record Snapshot(String prompt, String sha256, long eventCount, String storage, JsonNode coverage, List<Source> sources) {}
    private record Sample(ObjectNode coverage, List<ObjectNode> rows) {}

    private final PilotIdentity identity;
    private final Governance governance;
    private final GovernanceCustody custody;
    private final Workbench workbench;
    private final NamedParameterJdbcTemplate pg;
    private final ObjectMapper json;

    FusionEvidence(PilotIdentity identity, Governance governance, GovernanceCustody custody,
                         Workbench workbench, JdbcTemplate pg, ObjectMapper json) {
        this.identity = identity;
        this.governance = governance;
        this.custody = custody;
        this.workbench = workbench;
        this.pg = new NamedParameterJdbcTemplate(pg);
        this.json = json;
    }

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ, timeout = 35)
    public Snapshot read(String actor, String batch, boolean write) throws IOException {
        return read(actor, batch, write, false);
    }

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ, timeout = 35)
    public Snapshot readTiered(String actor, String batch, boolean write) throws IOException {
        return read(actor, batch, write, true);
    }

    private Snapshot read(String actor, String batch, boolean write, boolean tiered) throws IOException {
        var user = actor(actor, write);
        String anchorId = normalize(batch);
        var anchor = visible(user, "windows", anchorId);
        var samples = new ArrayList<Sample>();
        var sources = new ArrayList<Source>();
        samples.add(windows(anchor));
        samples.add(artifacts(anchor.local()));
        for (String module : tiered ? List.of("edr") : MODULES) {
            JsonNode requested = anchor.meta().path(LINKS.get(module));
            if (anchor.meta().isObject() && (requested.isNull() || requested.isMissingNode())) {
                samples.add(absent(module, 16, "not_linked"));
                continue;
            }
            String raw = requested.textValue();
            if (!Catalog.validId(raw)) {
                samples.add(absent(module, 16, "unavailable"));
                continue;
            }
            try {
                String id = normalize(raw);
                if (tiered && !identity.sameCustomer("windows", anchorId, module, id)) throw denied();
                var target = visible(user, module, id);
                var sample = module.equals("edr") ? edr(target) : linked(module, target);
                samples.add(sample);
                if (!"unavailable".equals(sample.coverage().path("status").asText())) {
                    sources.add(new Source(module, id));
                }
            } catch (IOException | ResponseStatusException | DataAccessException error) {
                samples.add(absent(module, 16, "unavailable"));
            }
        }
        var coverage = json.createObjectNode();
        var publicSources = coverage.putArray("sources");
        for (Sample sample : samples) publicSources.add(sample.coverage());
        var markdown = new StringBuilder(json.writeValueAsString(coverage)).append("\n\n");
        int index = 0;
        for (Sample sample : samples) {
            for (ObjectNode row : sample.rows()) {
                markdown.append(String.format(Locale.ROOT, "[E%03d] ", ++index))
                        .append(sample.coverage().path("module").asText()).append(' ')
                        .append(json.writeValueAsString(row)).append('\n');
            }
        }
        byte[] input = markdown.toString().getBytes(StandardCharsets.UTF_8);
        if (index > 114 || input.length > Evidence.LIMIT) throw new IOException("Fusion evidence exceeds limit");
        authorize(actor, anchorId, sources, write);
        return new Snapshot(markdown.toString(), digest(input), samples.get(0).coverage().path("totalRows").longValue(),
                anchor.pg() ? "pg" : "sqlite", coverage, List.copyOf(sources));
    }

    void authorize(String actor, String batch, List<Source> sources, boolean write) {
        var user = actor(actor, write);
        String anchorId = normalize(batch);
        if (!identity.scope(user, "windows").allows(anchorId)) throw denied();
        if (write && TransactionSynchronizationManager.isActualTransactionActive()
                && !TransactionSynchronizationManager.isCurrentTransactionReadOnly()) {
            var key = GovernanceCustody.uuid(anchorId);
            if (key != null) pg.query("SELECT id FROM batches WHERE id=:id AND module='windows' FOR SHARE",
                    Map.of("id", key), (row, index) -> row.getObject(1));
        }
        var anchor = visible(user, "windows", anchorId);
        var seen = new java.util.HashSet<String>();
        for (Source source : sources) {
            if (!LINKS.containsKey(source.module()) || !seen.add(source.module())) throw denied();
            String id = normalize(source.id());
            if (write) {
                String linked = anchor.meta().path(LINKS.get(source.module())).textValue();
                if (!Catalog.validId(linked) || !id.equals(normalize(linked))) throw denied();
            }
            visible(user, source.module(), id);
        }
    }

    private PilotIdentity.Actor actor(String name, boolean write) {
        var actor = identity.active(name, false);
        if (write && !actor.isAdmin() && !"responder".equals(actor.role())) throw denied();
        return actor;
    }

    private GovernanceCustody.Target visible(PilotIdentity.Actor actor, String module, String id) {
        if (!identity.scope(actor, module).allows(id)) throw denied();
        governance.requireVisible(module, id);
        return custody.target(module, id);
    }

    private Sample windows(GovernanceCustody.Target target) throws IOException {
        String scope = target.pg() ? "ev_windows WHERE batch_id=:batch" : "windows_event";
        String user = target.pg() ? "e.username" : "e.user";
        String path = target.pg() ? "COALESCE(e.source_path,e.source_file)" : "e.source_file";
        long total = count("windows", target, "SELECT count(*) FROM " + scope);
        String sql = """
                WITH scoped AS %s(SELECT id,record_id,event_id,time,channel,source_file,%s,
                                            %s,ip,login_type,summary FROM %s),
                priority AS (SELECT id FROM (
                    SELECT id,row_number() OVER(PARTITION BY event_id ORDER BY time DESC,id DESC) AS n
                    FROM scoped WHERE event_id IN (%s)) p WHERE n<=2),
                recent AS (SELECT id FROM scoped ORDER BY time DESC,id DESC LIMIT 48),
                selected AS (SELECT id,min(rank) AS rank FROM
                    (SELECT id,0 AS rank FROM priority UNION ALL SELECT id,1 FROM recent) ids GROUP BY id)
                SELECT e.id AS id,e.record_id AS "recordId",e.event_id AS "eventId",e.time,
                       substr(e.channel,1,40) AS channel,substr(%s,1,100) AS source,
                       substr(%s,1,40) AS "user",substr(e.ip,1,48) AS ip,e.login_type AS "loginType",
                       substr(e.summary,1,100) AS summary
                FROM selected s JOIN scoped e ON e.id=s.id ORDER BY s.rank,e.time DESC,e.id DESC LIMIT 48
                """.formatted(target.pg() ? "NOT MATERIALIZED " : "", target.pg() ? "source_path" : "NULL AS source_path",
                target.pg() ? "username" : "user", scope, WINDOWS_PRIORITIES, path, user);
        return known("windows", 48, total, query("windows", target, sql, this::row));
    }

    private Sample linked(String module, GovernanceCustody.Target target) throws IOException {
        boolean published = target.pg();
        String table = published ? "ev_" + module : module.equals("middleware") ? "MiddlewareAccessLog" : "database_event";
        String scoped = table + (published ? " WHERE batch_id=:batch" : "");
        long total = count(module, target, "SELECT count(*) FROM " + scoped);
        String order = module.equals("middleware") && !published ? "时间" : "time";
        String fields = switch (module) {
            case "middleware" -> published
                    ? "id,time,substr(source_ip,1,48) AS ip,substr(method,1,12) AS method,substr(uri,1,1024) AS path,status"
                    : "id,时间 AS time,substr(源IP,1,48) AS ip,substr(方法,1,12) AS method,CAST(substr(URI,1,1024) AS TEXT) AS path,状态码 AS status";
            case "database" -> "id,time,substr(source,1,45) AS source,substr(kind,1,30) AS kind,substr(ip,1,48) AS ip,"
                    + (published ? "substr(username,1,40)" : "substr(user,1,40)")
                    + " AS \"user\",substr(program,1,55) AS program,substr(service,1,55) AS service";
            default -> throw new IllegalArgumentException("Unsupported fusion source");
        };
        return known(module, 16, total, query(module, target, "SELECT " + fields + " FROM " + scoped
                + " ORDER BY " + order + " DESC,id DESC LIMIT 16", this::row));
    }

    private Sample edr(GovernanceCustody.Target target) throws IOException {
        var rows = new ArrayList<ObjectNode>();
        long total = 0;
        boolean observed = false;
        for (String table : EDR_FIELDS.keySet().stream().sorted().toList()) {
            var fields = EDR_FIELDS.get(table);
            if (target.pg()) {
                var counts = pg.query("SELECT rows FROM ev_edr_tables WHERE batch_id=:batch AND table_name=:table",
                        Map.of("batch", target.uuid(), "table", table), (rs, position) -> rs.getLong(1));
                if (counts.isEmpty()) continue;
                observed = true;
                total += counts.get(0);
                String projection = fields.stream().map(field -> ",left(row->>'" + field + "',100) AS " + field)
                        .collect(java.util.stream.Collectors.joining());
                rows.addAll(pg.query("SELECT table_name AS \"table\",id" + projection
                                + " FROM ev_edr_rows WHERE batch_id=:batch AND table_name=:table ORDER BY id DESC LIMIT 4",
                        Map.of("batch", target.uuid(), "table", table), (rs, position) -> omitNulls(row(rs))));
            } else {
                var columns = query("edr", target, "SELECT name FROM pragma_table_info('" + table + "')", rs -> rs.getString(1));
                if (columns.isEmpty()) continue;
                observed = true;
                total += count("edr", target, "SELECT count(*) FROM " + table);
                String projection = fields.stream().filter(columns::contains)
                        .map(field -> ",substr(CAST(" + field + " AS TEXT),1,100) AS " + field)
                        .collect(java.util.stream.Collectors.joining());
                String identity = columns.contains("id") ? "id" : "rowid";
                rows.addAll(query("edr", target, "SELECT '" + table + "' AS \"table\"," + identity + " AS id"
                        + projection + " FROM " + table + " ORDER BY " + identity + " DESC LIMIT 4",
                        rs -> omitNulls(row(rs))));
            }
        }
        if (!observed) throw new IOException("No supported EDR observations");
        return known("edr", 16, total, rows);
    }

    private Sample artifacts(Path directory) {
        var result = json.createObjectNode();
        var parts = result.putArray("parts");
        var rows = new ArrayList<ObjectNode>();
        long total = 0;
        int knownParts = 0;
        for (String kind : List.of("process", "network", "service")) {
            var sample = artifact(directory, kind);
            parts.add(sample.coverage());
            rows.addAll(sample.rows());
            if (!sample.coverage().path("totalRows").isNull()) {
                knownParts++;
                total += sample.coverage().path("totalRows").longValue();
            }
        }
        var sample = rows.isEmpty() && knownParts < 3 ? absent("artifacts", 18, "unavailable")
                : known("artifacts", 18, total, rows);
        if (knownParts < 3) sample.coverage().putNull("totalRows");
        sample.coverage().set("parts", parts);
        return sample;
    }

    JsonNode tieredProcess(Path directory) {
        var sample = artifact(directory, "process");
        return json.createObjectNode().set("rows", json.valueToTree(sample.rows()));
    }

    private Sample artifact(Path directory, String kind) {
        if (directory == null) return absent(kind, 6, "unavailable");
        try {
            if (kind.equals("process")) {
                var raw = processSnapshot(directory);
                if (raw != null) return raw;
            }
            var response = workbench.run("windows", directory, "artifact",
                    json.createObjectNode().put("kind", kind).put("page", 1).put("perPage", 6));
            if ("empty".equals(response.path("status").asText())) return known(kind, 6, 0, List.of());
            if (!"ready".equals(response.path("status").asText())) return absent(kind, 6, "unavailable");
            var content = response.path("data");
            long total = content.path("total").asLong(-1);
            String path = response.path("sourcePath").asText("");
            var rows = new ArrayList<ObjectNode>();
            for (JsonNode input : content.path("data")) {
                var row = json.createObjectNode().put("kind", kind).put("source", path).put("row", rows.size() + 1);
                ARTIFACT_FIELDS.get(kind).entrySet().stream().sorted(Map.Entry.comparingByKey()).forEach(field -> {
                    var value = input.has(field.getKey()) ? input.get(field.getKey()) : input.path(field.getValue());
                    if (value.isValueNode() && !value.isNull()) row.set(field.getKey(), value);
                });
                rows.add(row);
            }
            return known(kind, 6, total, rows);
        } catch (IOException | RuntimeException unavailable) {
            return absent(kind, 6, "unavailable");
        }
    }

    private Sample processSnapshot(Path directory) throws IOException {
        String relative = "snapshots/sys_process.jsonl";
        Path root = directory;
        Path manifest = directory.resolve("manifest.json");
        if (Files.isRegularFile(manifest, LinkOption.NOFOLLOW_LINKS)) {
            try (var input = Files.newInputStream(manifest, LinkOption.NOFOLLOW_LINKS)) {
                byte[] data = input.readNBytes(4 * 1024 * 1024 + 1);
                if (data.length > 4 * 1024 * 1024) throw new IOException("Fusion manifest exceeds limit");
                var body = json.readTree(data);
                if (body != null && body.path("schemaVersion").asInt() == 1
                        && "windows".equals(body.path("module").asText())
                        && "windows.ndjson".equals(body.path("eventsFile").asText())) {
                    root = directory.resolve("evidence");
                }
            }
        }
        Path file = root.resolve(relative);
        if (Files.isSymbolicLink(root) || Files.isSymbolicLink(file.getParent())
                || Files.isSymbolicLink(file)) throw new IOException("Invalid fusion snapshot location");
        if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) return null;
        var rows = new ArrayList<ObjectNode>();
        int total = 0, ordinal = 0;
        try (var input = Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS)) {
            byte[] data = input.readNBytes(8 * 1024 * 1024 + 1);
            if (data.length > 8 * 1024 * 1024) throw new IOException("Fusion artifact exceeds limit");
            String text = StandardCharsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(data)).toString();
            var lines = text.lines().iterator();
            while (lines.hasNext()) {
                String line = lines.next();
                ordinal++;
                if (line.isBlank()) continue;
                var item = json.readTree(line).path("data");
                if (!item.isObject()) throw new IOException("Invalid fusion process snapshot row");
                total++;
                if (rows.size() < 6) {
                    var row = json.createObjectNode().put("kind", "process").put("source", relative).put("row", ordinal);
                    for (String field : List.of("pid", "ppid", "name", "exe")) {
                        JsonNode value = item.path(field);
                        if (value.isNumber() || value.isBoolean() || value.isTextual()) row.set(field, value);
                    }
                    rows.add(row);
                }
            }
        }
        return known("process", 6, total, rows);
    }

    private Sample known(String module, int max, long total, List<ObjectNode> rows) {
        if (total < 0 || total < rows.size() || rows.size() > max || total > 0 && rows.isEmpty()) {
            return absent(module, max, "unavailable");
        }
        for (var row : rows) {
            if (module.equals("middleware") && row.path("path").isTextual()) {
                row.put("path", safePath(row.path("path").asText()));
            }
            for (var key : java.util.List.copyOf(row.properties())) {
                if (key.getValue().isTextual()) row.put(key.getKey(), bounded(key.getValue().asText()));
            }
        }
        return new Sample(base(module, max, rows.isEmpty() ? "empty" : "available", rows.size()).put("totalRows", total), rows);
    }

    private Sample absent(String module, int max, String status) {
        return new Sample(base(module, max, status, 0).putNull("totalRows"), List.of());
    }

    private ObjectNode base(String module, int limit, String status, int size) {
        return json.createObjectNode().put("module", module).put("status", status).put("sampledRows", size).put("maxRows", limit);
    }

    static String safePath(String value) {
        int end = value.length();
        for (char marker : new char[]{'?', '#'}) {
            int position = value.indexOf(marker);
            if (position >= 0) end = Math.min(end, position);
        }
        String path = value.substring(0, end);
        if (path.contains("://") || path.startsWith("//") || path.matches("^[A-Za-z][A-Za-z0-9+.-]*:.*")) {
            try {
                URI uri = URI.create(path.startsWith("//") ? "http:" + path : path);
                return uri.getRawAuthority() == null || uri.getRawPath() == null || uri.getRawPath().isEmpty()
                        ? "/" : uri.getRawPath();
            } catch (IllegalArgumentException invalid) {
                return "/";
            }
        }
        return path;
    }

    private static String bounded(String value) {
        var clean = new StringBuilder();
        int bytes = 0;
        var points = value.codePoints().iterator();
        while (points.hasNext()) {
            int point = points.nextInt();
            if (Character.isISOControl(point)) continue;
            int length = point <= 0x7f ? 1 : point <= 0x7ff ? 2 : point <= 0xffff ? 3 : 4;
            if (bytes + length > 60) break;
            bytes += length;
            clean.appendCodePoint(point);
        }
        return clean.toString();
    }

    private ObjectNode row(ResultSet result) throws SQLException {
        var output = json.createObjectNode();
        var columns = result.getMetaData();
        for (int index = 1; index <= columns.getColumnCount(); index++) {
            output.set(columns.getColumnLabel(index), json.valueToTree(result.getObject(index)));
        }
        return output;
    }

    private static ObjectNode omitNulls(ObjectNode row) {
        java.util.List.copyOf(row.properties()).forEach(field -> {
            if (field.getValue().isNull()) row.remove(field.getKey());
        });
        return row;
    }

    private long count(String module, GovernanceCustody.Target target, String sql) throws IOException {
        return query(module, target, sql, result -> result.getLong(1)).get(0);
    }

    @FunctionalInterface
    private interface ReadRow<T> { T read(ResultSet row) throws SQLException; }

    private <T> List<T> query(String module, GovernanceCustody.Target target, String sql, ReadRow<T> reader)
            throws IOException {
        if (target.pg()) {
            return pg.query(sql, Map.of("batch", target.uuid()), (row, index) -> reader.read(row));
        }
        Path db = target.local().resolve(DATABASES.get(module));
        for (String suffix : List.of("-wal", "-shm", "-journal")) {
            if (Files.exists(db.resolveSibling(db.getFileName() + suffix), LinkOption.NOFOLLOW_LINKS)) {
                throw new IOException("Fusion SQLite snapshot has unresolved sidecars");
            }
        }
        try (var connection = DriverManager.getConnection("jdbc:sqlite:" + db.toUri().toASCIIString() + "?mode=ro");
             var query = connection.createStatement()) {
            query.execute("PRAGMA query_only=ON");
            query.execute("PRAGMA trusted_schema=OFF");
            query.setQueryTimeout(12);
            try (var result = query.executeQuery(sql)) {
                var rows = new ArrayList<T>();
                while (result.next()) rows.add(reader.read(result));
                return rows;
            }
        } catch (SQLException invalid) {
            throw new IOException("Fusion SQLite snapshot unavailable", invalid);
        }
    }

    private static String normalize(String raw) {
        if (!Catalog.validId(raw)) throw denied();
        return Workbench.identity(raw);
    }

    private static ResponseStatusException denied() {
        return new ResponseStatusException(HttpStatus.FORBIDDEN, "Fusion evidence unavailable");
    }

    private static String digest(byte[] input) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(input));
        } catch (NoSuchAlgorithmException missing) {
            throw new IllegalStateException(missing);
        }
    }
}
