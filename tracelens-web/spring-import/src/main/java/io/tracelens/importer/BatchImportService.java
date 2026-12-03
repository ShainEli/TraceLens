package io.tracelens.importer;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.nio.file.*;
import java.nio.file.attribute.BasicFileAttributes;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.ConnectionCallback;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;

@Service
class BatchImportService {
    enum Module {
        WINDOWS("windows", "Windows", "NO_WINDOWS_SOURCE"),
        LINUX("linux", "Linux", "NO_LINUX_SOURCE"),
        MIDDLEWARE("middleware", "中间件", "NO_MIDDLEWARE_SOURCE"),
        DATABASE("database", "数据库", "NO_DATABASE_SOURCE"),
        EDR("edr", "EDR", "NO_EDR_SOURCE");

        final String key;
        final String label;
        final String noSource;

        Module(String key, String label, String noSource) {
            this.key = key;
            this.label = label;
            this.noSource = noSource;
        }
    }

    private enum EventStream {
        WINDOWS("ev_windows", """
                INSERT INTO ev_windows(batch_id,id,source_file,record_id,time,event_id,provider,channel,level,
                    login_type,username,ip,summary,data_json,source_path,computer)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?::jsonb,?,?)
                """),
        LINUX("ev_linux", """
                INSERT INTO ev_linux(batch_id,id,source,kind,time,hostname,username,ip,path,content,summary,source_path)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
                """),
        MIDDLEWARE_ACCESS("ev_middleware", """
                INSERT INTO ev_middleware(batch_id,id,time,source_ip,source_port,method,uri,status,
                    request_size,response_size,response_time,referer,user_agent,middleware_type,xff,source_path)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """),
        MIDDLEWARE_ERRORS("ev_middleware_errors", """
                INSERT INTO ev_middleware_errors(batch_id,id,file,line_no,kind,ip,content,source_path)
                VALUES (?,?,?,?,?,?,?,?)
                """),
        DATABASE("ev_database", """
                INSERT INTO ev_database(batch_id,id,source,kind,time,ip,hostname,username,program,service,
                    content,summary,source_path)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
                """);

        final String table;
        final String sql;

        EventStream(String table, String sql) {
            this.table = table;
            this.sql = sql;
        }
    }

    private final JdbcTemplate jdbc;
    private final TransactionTemplate transaction;
    private final ObjectMapper json;
    private final Path root;
    private final String parser;
    private final int parserTimeoutSeconds;

    BatchImportService(JdbcTemplate jdbc, TransactionTemplate transaction, ObjectMapper json,
                       Path root, String parser) {
        this(jdbc, transaction, json, root, parser, ParserRunner.DEFAULT_TIMEOUT_SECONDS);
    }

    @Autowired
    BatchImportService(JdbcTemplate jdbc, TransactionTemplate transaction, ObjectMapper json,
                       @Value("${TL_ROOT_DIR}") Path root, @Value("${TL_PARSER_BIN}") String parser,
                       @Value("${TL_PARSER_TIMEOUT_SECONDS:3600}") int parserTimeoutSeconds) {
        if (parserTimeoutSeconds < 1) throw new IllegalArgumentException("Import parser timeout must be positive");
        this.jdbc = jdbc;
        this.transaction = transaction;
        this.json = json;
        this.root = root.toAbsolutePath().normalize();
        this.parser = parser;
        this.parserTimeoutSeconds = parserTimeoutSeconds;
    }

    record Task(String status, String owner, String claim, String path, String result) {}
    record ImportTask(String owner, LocalDateTime createdAt, int attempts, String ruleSnapshot) {}

    private Task task(Module module, UUID id, String claim, boolean lock) {
        var rows = jdbc.query("""
                SELECT status,created_by,claimed_by,src_path,result::text FROM tasks
                WHERE id=? AND module=? AND kind='upload'
                """ + (lock ? " FOR UPDATE" : ""), (rs, n) -> new Task(rs.getString(1), rs.getString(2),
                rs.getString(3), rs.getString(4), rs.getString(5)), id, module.key);
        if (rows.isEmpty()) throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        var task = rows.get(0);
        if (claim == null || !claim.equals(task.claim()) ||
                !Set.of("running", "done").contains(task.status())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Task claim expired");
        }
        return task;
    }

    JsonNode run(Module module, UUID id, ImportController.Request request) throws Exception {
        Task task = task(module, id, request.claim(), false);
        if ("done".equals(task.status())) return json.readTree(task.result());
        Path source = inputPath(id, task.path(), request.source());
        Path stagingRoot = Files.createDirectories(root.resolve("import-staging"));
        Path attempt = Files.createTempDirectory(stagingRoot, id + "-");
        try {
            Path output = attempt.resolve("output");
            parse(module, id, task.owner(), task.claim(), false, source, output);
            String batchDirectory = switch (module) {
                case MIDDLEWARE -> "web";
                case DATABASE -> "db";
                default -> module.key;
            };
            Path destination = Files.createDirectories(root.resolve("data").resolve(batchDirectory)).resolve(id.toString());
            return transaction.execute(status -> {
                try {
                    Task current = task(module, id, request.claim(), true);
                    if ("done".equals(current.status())) return json.readTree(current.result());
                    // A worker may have died between the atomic rename and the database commit.
                    // The task row lock serializes recovery; only our task's marked result can be reused.
                    Path artifacts = Files.exists(destination) ? destination : output;
                    if (artifacts.equals(destination) &&
                            !id.toString().equals(Files.readString(destination.resolve(".import-task")))) {
                        throw new IOException("Batch directory already in use");
                    }
                    ObjectNode summary = ingest(module, id, current.owner(), artifacts, LocalDateTime.now(), false, null);
                    if (artifacts.equals(output)) {
                        Files.writeString(output.resolve(".import-task"), id.toString(), StandardOpenOption.CREATE_NEW);
                        json.writeValue(output.resolve("meta.json").toFile(), summary);
                        Files.move(output, destination, StandardCopyOption.ATOMIC_MOVE);
                    }
                    return summary;
                } catch (IOException e) {
                    throw new java.io.UncheckedIOException(e);
                }
            });
        } finally {
            deleteTree(attempt);
        }
    }

    void runImport(Module module, UUID id, UUID claim, Path source, Storage storage) throws Exception {
        ImportTask task = importTask(module, id, claim, false);
        Path attempt = Files.createTempDirectory(source.toAbsolutePath().getParent(), "parse-");
        try {
            Path output = attempt.resolve("output");
            Path snapshot = null;
            if (task.ruleSnapshot() != null) {
                if (module != Module.MIDDLEWARE) throw new IOException("Unexpected rule snapshot");
                snapshot = attempt.resolve("rules.json");
                Files.writeString(snapshot, task.ruleSnapshot(), StandardOpenOption.CREATE_NEW);
            }
            parse(module, id, task.owner(), claim.toString(), true, source, output, snapshot);
            if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
            transaction.executeWithoutResult(status -> {
                // Lease handoff skips a row locked by its live publisher through transaction commit.
                ImportTask current = importTask(module, id, claim, true);
                try {
                    // A crash before commit can leave an archive from the previous claim.
                    if (current.attempts() > 1) storage.removeArchive(id);
                    if (!java.util.Objects.equals(task.ruleSnapshot(), current.ruleSnapshot())) {
                        throw new IOException("Task rule snapshot changed");
                    }
                    ObjectNode summary = ingest(module, id, current.owner(), output, current.createdAt(), true,
                            current.ruleSnapshot());
                    Files.writeString(output.resolve(".import-task"), id.toString(), StandardOpenOption.CREATE_NEW);
                    json.writeValue(output.resolve("meta.json").toFile(), summary);
                    storage.archive(id, output);
                    jdbc.update("UPDATE batches SET object_key=?,status='archived' WHERE id=? AND module=?",
                            Storage.batchKey(id), id, module.key);
                    jdbc.update("UPDATE tasks SET spring2_lease_until=NULL WHERE id=? AND module=?", id, module.key);
                } catch (IOException error) {
                    throw new java.io.UncheckedIOException(error);
                }
            });
        } finally {
            deleteTree(attempt);
        }
    }

    private ImportTask importTask(Module module, UUID id, UUID claim, boolean lock) {
        var tasks = jdbc.query("""
                SELECT created_by,created_at AT TIME ZONE 'UTC',spring2_attempt_count,spring2_rule_snapshot FROM tasks
                WHERE id=? AND kind='spring2' AND module=? AND status='running'
                  AND claimed_by=? AND spring2_lease_until > clock_timestamp()
                  AND NOT EXISTS (SELECT 1 FROM batches WHERE batches.id=tasks.id)
                """ + (lock ? " FOR UPDATE" : ""), (row, index) ->
                new ImportTask(row.getString(1), row.getObject(2, LocalDateTime.class), row.getInt(3), row.getString(4)),
                id, module.key, claim.toString());
        if (tasks.isEmpty()) throw new ResponseStatusException(HttpStatus.CONFLICT, "Task claim expired");
        return tasks.get(0);
    }

    private void parse(Module module, UUID id, String owner, String claim, boolean upload, Path source, Path output)
            throws Exception {
        parse(module, id, owner, claim, upload, source, output, null);
    }

    private void parse(Module module, UUID id, String owner, String claim, boolean upload, Path source, Path output,
                       Path ruleSnapshot) throws Exception {
        int[] previous = {-1};
        java.util.function.BiConsumer<String, Integer> progress = (stage, percent) -> {
            int pct = Math.max(1, Math.min(95, percent));
            if (pct <= previous[0]) return;
            String message = switch (stage) {
                case "decompress" -> "正在解包 " + module.label + " 证据";
                case "parse" -> "正在解析 " + module.label + " 事件";
                case "export" -> "正在导出 " + module.label + " 记录";
                case "done" -> "解析完成，正在导入 PostgreSQL";
                default -> null;
            };
            if (message == null) return;
            previous[0] = pct;
            report(module, id, owner, claim, upload, stage, pct, message);
        };
        if (upload && ruleSnapshot != null) {
            ParserRunner.run(parser, module, source, output, json, progress, parserTimeoutSeconds, ruleSnapshot);
        } else if (upload) ParserRunner.run(parser, module, source, output, json, progress, parserTimeoutSeconds);
        else ParserRunner.run(parser, module, source, output, json, progress);
    }

    private void report(Module module, UUID id, String owner, String claim, boolean upload,
                        String stage, int percent, String message) {
        transaction.executeWithoutResult(status -> {
            int updated = jdbc.update("""
                    UPDATE tasks SET progress=?,message=? WHERE id=? AND module=? AND status='running' AND claimed_by=?
                    """ + (upload ? " AND kind='spring2' AND spring2_lease_until > clock_timestamp()" : ""),
                    percent, message, id, module.key, claim);
            if (updated == 0) return;
            var payload = json.createObjectNode().put("taskId", id.toString()).put("progress", percent)
                    .put("percent", percent).put("status", "running").put("stage", stage).put("message", message);
            var event = json.createObjectNode().put("origin", "spring-import").put("taskOwner", owner);
            event.set("payload", payload);
            for (String type : new String[]{module.key + "-upload-progress", "task-progress"}) {
                jdbc.query("SELECT pg_notify('tl_events', ?)", rs -> {}, event.put("event", type).toString());
            }
        });
    }

    private Path inputPath(UUID id, String stored, String supplied) throws IOException {
        Path storedPath = Path.of(stored.replace('\\', '/'));
        String original = storedPath.getFileName().toString();
        int dot = original.lastIndexOf('.');
        String restored = id + (dot < 0 ? "" : original.substring(dot));
        String expected = storedPath.getParent() != null && storedPath.getParent().endsWith(id.toString())
                ? id + "/" + original : original;
        if (supplied == null || !(expected.equals(supplied) || restored.equals(supplied))) {
            throw new IOException("Upload filename does not match task");
        }
        return regularFile(root.resolve("inbox"), supplied);
    }

    static Path regularFile(Path base, String relative) throws IOException {
        Path path = Path.of(relative);
        if (relative.isBlank() || path.isAbsolute() || relative.contains("\\") || relative.contains(":")
                || !path.normalize().equals(path) || path.startsWith("..")) {
            throw new IOException("Invalid relative parser path");
        }
        Path realBase = base.toRealPath();
        Path realFile = realBase.resolve(path).toRealPath();
        if (!realFile.startsWith(realBase) || !Files.isRegularFile(realFile)) throw new IOException("Invalid parser file");
        return realFile;
    }

    private ObjectNode ingest(Module module, UUID id, String owner, Path artifacts, LocalDateTime uploadedAt,
                              boolean upload, String ruleSnapshot)
            throws IOException {
        boolean middleware = module == Module.MIDDLEWARE;
        String eventFile = middleware ? "access.ndjson" : module.key + ".ndjson";
        JsonNode manifest;
        try (var input = Files.newInputStream(regularFile(artifacts, "manifest.json"))) {
            manifest = json.reader().with(DeserializationFeature.FAIL_ON_TRAILING_TOKENS,
                    DeserializationFeature.FAIL_ON_READING_DUP_TREE_KEY).readTree(input);
        }
        if (!(manifest instanceof ObjectNode summary) || !manifest.path("schemaVersion").isIntegralNumber()
                || !manifest.path("schemaVersion").canConvertToLong() || manifest.path("schemaVersion").longValue() != 1
                || !module.key.equals(manifest.path("module").textValue())
                || !manifest.path("evidenceFiles").isArray()) {
            throw new IOException("Unsupported " + module.label + " parser manifest");
        }
        long expectedEvents = integer(manifest, switch (module) {
            case MIDDLEWARE -> "totalLogs";
            case EDR -> "totalRows";
            default -> "totalEvents";
        });
        JsonNode derivedSources = manifest.path("derivedSources");
        boolean validDerivedSources = derivedSources.isArray()
                || ((module == Module.DATABASE || module == Module.EDR) && derivedSources.isMissingNode());
        long expectedErrors = 0;
        Path errors = null;
        if (middleware) {
            expectedErrors = integer(manifest, "totalErrors");
            if (!matchesMiddlewareRules(manifest, ruleSnapshot)
                    || !eventFile.equals(manifest.path("accessFile").textValue())
                    || !"errors.ndjson".equals(manifest.path("errorsFile").textValue())
                    || expectedEvents < 0 || expectedErrors < 0) {
                throw new IOException("Unsupported middleware parser manifest");
            }
            errors = regularFile(artifacts, "errors.ndjson");
        } else if (!eventFile.equals(manifest.path("eventsFile").textValue())
                || !validDerivedSources || expectedEvents < 0) {
            throw new IOException("Unsupported " + module.label + " parser manifest");
        }
        Path events = regularFile(artifacts, eventFile);
        Set<String> evidence = new HashSet<>();
        for (JsonNode file : manifest.get("evidenceFiles")) {
            if (!file.isTextual() || !file.asText().startsWith("evidence/")) throw new IOException("Invalid evidence path");
            Path retained = regularFile(artifacts, file.asText());
            boolean added = evidence.add(file.asText());
            if (module == Module.EDR && (!added || !retained.startsWith(artifacts.toRealPath().resolve("evidence")))) {
                throw new IOException("Invalid EDR evidence path");
            }
        }
        for (JsonNode derived : derivedSources) {
            if (!derived.path("sources").isArray()) throw new IOException("Invalid derived sources");
            for (JsonNode file : derived.get("sources")) {
                if (!evidence.contains(file.asText())) throw new IOException("Unlisted derived evidence");
            }
        }
        if (module == Module.DATABASE) {
            JsonNode files = manifest.path("files");
            if (!files.isArray()) throw new IOException("Invalid database file reports");
            for (JsonNode file : files) {
                if (!evidence.contains(file.path("source_path").textValue())) {
                    throw new IOException("Unlisted database file report evidence");
                }
            }
        }
        long rows = switch (module) {
            case WINDOWS -> ingestStream(EventStream.WINDOWS, id, events, evidence);
            case LINUX -> ingestStream(EventStream.LINUX, id, events, evidence);
            case MIDDLEWARE -> ingestStream(EventStream.MIDDLEWARE_ACCESS, id, events, evidence);
            case DATABASE -> ingestStream(EventStream.DATABASE, id, events, evidence);
            case EDR -> {
                createPartition("ev_edr_rows", id);
                yield jdbc.execute((ConnectionCallback<Long>) connection -> {
                    try {
                        return EdrArtifactImport.write(connection, json, id, manifest, events, evidence, expectedEvents);
                    } catch (IOException e) {
                        throw new java.io.UncheckedIOException(e);
                    }
                });
            }
        };
        if (expectedEvents != rows) throw new IOException("Parser event count mismatch");
        if (errors != null) {
            long errorRows = ingestStream(EventStream.MIDDLEWARE_ERRORS, id, errors, evidence);
            if (expectedErrors != errorRows) throw new IOException("Parser error count mismatch");
            rows = Math.addExact(rows, errorRows);
        }
        summary.put("id", id.toString());
        summary.put("importer", "spring");
        summary.put("uploadedAt", uploadedAt.format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")));
        String result = json.writeValueAsString(summary);
        jdbc.update("INSERT INTO batches(id,module,name,hostname,uploaded_by,meta) VALUES (?,?,?,?,?,?::jsonb)",
                id, module.key, summary.path("name").asText(), summary.path("hostname").asText(null), owner, result);
        jdbc.update("INSERT INTO batch_events(batch_id,module,rows) VALUES (?,?,?)", id, module.key, rows);
        jdbc.update("""
                UPDATE tasks SET status='done',batch_id=?,progress=100,message=?,
                    result=?::jsonb,error=NULL,finished_at=now() WHERE id=? AND module=?
                """, id, module.label + " 导入完成", result, id, module.key);
        if (upload) {
            jdbc.update("""
                    INSERT INTO audit_log(username,action,target,detail)
                    VALUES (?,'upload',?,jsonb_build_object('taskId',?::text))
                    """, owner, module.key, id.toString());
        } else {
            jdbc.update("INSERT INTO audit_log(username,action,target) VALUES (?,'upload',?)", owner, module.key);
        }
        return summary;
    }

    private boolean matchesMiddlewareRules(JsonNode manifest, String ruleSnapshot) throws IOException {
        if (ruleSnapshot == null) return "builtin-v1".equals(manifest.path("ruleset").textValue());
        byte[] frozen = ruleSnapshot.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        String sha = Storage.copy(new java.io.ByteArrayInputStream(frozen),
                java.io.OutputStream.nullOutputStream(), frozen.length).sha();
        JsonNode snapshot = json.readTree(frozen);
        boolean custom = false;
        for (JsonNode rule : snapshot.path("rules")) custom |= rule.path("enabled").asBoolean(false);
        return (custom ? "snapshot-v1" : "builtin-v1").equals(manifest.path("ruleset").textValue())
                && snapshot.path("version").asText().equals(manifest.path("ruleVersion").textValue())
                && sha.equals(manifest.path("ruleSha256").textValue());
    }

    private void createPartition(String parent, UUID id) {
        // The identifiers and SQL literal come from a fixed table name and a typed UUID.
        jdbc.execute("CREATE TABLE " + parent + "_" + id.toString().replace('-', '_')
                + " PARTITION OF " + parent + " FOR VALUES IN ('" + id + "')");
    }

    private long ingestStream(EventStream stream, UUID id, Path file, Set<String> evidence) {
        createPartition(stream.table, id);
        return jdbc.execute((ConnectionCallback<Long>) connection -> {
            try {
                return writeEvents(stream, connection, id, file, evidence);
            } catch (IOException e) {
                throw new java.io.UncheckedIOException(e);
            }
        });
    }

    private long writeEvents(EventStream stream, Connection connection, UUID id, Path file, Set<String> evidence)
            throws IOException, SQLException {
        var readerJson = json.reader().with(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);
        long count = 0;
        try (var reader = Files.newBufferedReader(file); PreparedStatement row = connection.prepareStatement(stream.sql)) {
            String line;
            while ((line = reader.readLine()) != null) {
                JsonNode e = readerJson.readTree(line);
                if (e == null || !e.isObject() || !evidence.contains(e.path("source_path").textValue())) {
                    throw new IOException("Invalid " + stream.table + " event at row " + (count + 1));
                }
                row.setObject(1, id);
                row.setLong(2, ++count);
                switch (stream) {
                    case WINDOWS -> bindWindows(row, e);
                    case LINUX -> bindLinux(row, e);
                    case MIDDLEWARE_ACCESS -> bindMiddlewareAccess(row, e);
                    case MIDDLEWARE_ERRORS -> bindMiddlewareError(row, e);
                    case DATABASE -> bindDatabase(row, e);
                }
                row.addBatch();
                if (count % 512 == 0) row.executeBatch();
            }
            if (count % 512 != 0) row.executeBatch();
        }
        return count;
    }

    private void bindWindows(PreparedStatement row, JsonNode event) throws IOException, SQLException {
        row.setString(3, event.required("source_file").textValue());
        row.setLong(4, integer(event, "record_id"));
        row.setLong(5, integer(event, "time"));
        row.setLong(6, integer(event, "event_id"));
        row.setString(7, event.required("provider").textValue());
        row.setString(8, event.required("channel").textValue());
        row.setLong(9, integer(event, "level"));
        row.setObject(10, event.path("login_type").isNumber() ? integer(event, "login_type") : null);
        row.setString(11, event.path("user").asText(null));
        row.setString(12, event.path("ip").asText(null));
        row.setString(13, event.required("summary").textValue());
        row.setString(14, dataJson(json, event.required("data_json").textValue()));
        row.setString(15, event.required("source_path").textValue());
        row.setString(16, event.required("computer").textValue());
    }

    private static void bindLinux(PreparedStatement row, JsonNode event) throws IOException, SQLException {
        row.setString(3, string(event, "source", false));
        row.setString(4, string(event, "kind", false));
        row.setLong(5, integer(event, "time"));
        row.setString(6, string(event, "hostname", false));
        row.setString(7, string(event, "user", true));
        row.setString(8, string(event, "ip", true));
        row.setString(9, string(event, "path", false));
        row.setString(10, string(event, "content", false));
        row.setString(11, string(event, "summary", false));
        row.setString(12, string(event, "source_path", false));
    }

    private static void bindMiddlewareAccess(PreparedStatement row, JsonNode event) throws IOException, SQLException {
        row.setLong(3, integer(event, "time"));
        row.setString(4, string(event, "source_ip", false));
        row.setObject(5, nullableInteger(event, "source_port"));
        row.setString(6, string(event, "method", false));
        row.setString(7, string(event, "uri", false));
        row.setObject(8, nullableInteger(event, "status"));
        row.setObject(9, nullableInteger(event, "request_size"));
        row.setObject(10, nullableInteger(event, "response_size"));
        row.setObject(11, nullableInteger(event, "response_time"));
        row.setString(12, string(event, "refer", true));
        row.setString(13, string(event, "user_agent", true));
        row.setString(14, string(event, "middleware_type", false));
        row.setString(15, string(event, "xff", true));
        row.setString(16, string(event, "source_path", false));
    }

    private static void bindMiddlewareError(PreparedStatement row, JsonNode event) throws IOException, SQLException {
        row.setString(3, string(event, "file", false));
        row.setLong(4, integer(event, "line_no"));
        row.setString(5, string(event, "kind", false));
        row.setString(6, string(event, "ip", true));
        row.setString(7, string(event, "content", false));
        row.setString(8, string(event, "source_path", false));
    }

    private static void bindDatabase(PreparedStatement row, JsonNode event) throws IOException, SQLException {
        row.setString(3, string(event, "source", false));
        row.setString(4, string(event, "kind", false));
        row.setLong(5, integer(event, "time"));
        row.setString(6, string(event, "ip", true));
        row.setString(7, string(event, "hostname", true));
        row.setString(8, string(event, "user", true));
        row.setString(9, string(event, "program", true));
        row.setString(10, string(event, "service", true));
        row.setString(11, string(event, "content", false));
        row.setString(12, string(event, "summary", false));
        row.setString(13, string(event, "source_path", false));
    }

    private static Long nullableInteger(JsonNode row, String key) throws IOException {
        return row.path(key).isNull() ? null : integer(row, key);
    }

    static String string(JsonNode row, String key, boolean nullable) throws IOException {
        JsonNode value = row.path(key);
        if (!value.isTextual() && !(nullable && value.isNull())) throw new IOException("Invalid string: " + key);
        return value.textValue();
    }

    static String dataJson(ObjectMapper mapper, String data) {
        if (data == null || data.isBlank()) return null;
        try {
            mapper.reader().with(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
                    .readTree(data);
            return data;
        } catch (com.fasterxml.jackson.core.JsonProcessingException invalid) {
            return null;
        }
    }

    static long integer(JsonNode row, String key) throws IOException {
        JsonNode value = row.path(key);
        if (!value.isIntegralNumber() || !value.canConvertToLong()) throw new IOException("Invalid integer: " + key);
        return value.longValue();
    }

    private static void deleteTree(Path dir) throws IOException {
        Files.walkFileTree(dir, new SimpleFileVisitor<>() {
            @Override public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) throws IOException {
                Files.delete(file);
                return FileVisitResult.CONTINUE;
            }
            @Override public FileVisitResult postVisitDirectory(Path path, IOException error) throws IOException {
                if (error != null) throw error;
                Files.delete(path);
                return FileVisitResult.CONTINUE;
            }
        });
    }
}
