package io.tracelens.importer;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

@Component
@ConditionalOnExpression("'${TL_GOVERNANCE:off}' != 'off'")
class GovernanceCustody {
    private static final LinkOption NO_LINKS = LinkOption.NOFOLLOW_LINKS;
    private final JdbcTemplate pg;
    private final ObjectMapper json;
    private final Storage storage;
    private final Cache cache;
    private final Path root;

    GovernanceCustody(JdbcTemplate pg, ObjectMapper json, Storage storage, Cache cache,
                           @Value("${TL_PILOT_DATA}") Path root) {
        this.pg = pg;
        this.json = json;
        this.storage = storage;
        this.cache = cache;
        this.root = root.toAbsolutePath().normalize();
    }

    record Target(UUID uuid, boolean pg, String archive, String status, Path local, JsonNode meta) {}

    Target target(String module, String key) {
        Path parent = dataDirectory(module);
        Path local = null;
        try {
            if (Files.isDirectory(parent, NO_LINKS)) {
                try (var entries = Files.list(parent)) {
                    var matches = entries.filter(path -> key.equals(Workbench.identity(path.getFileName().toString())))
                            .limit(2).toList();
                    if (matches.size() > 1 || (!matches.isEmpty() && !Files.isDirectory(matches.get(0), NO_LINKS))) {
                        throw new ResponseStatusException(HttpStatus.CONFLICT, "Ambiguous batch location");
                    }
                    if (matches.size() == 1) local = matches.get(0);
                }
            }
            UUID uuid = uuid(key);
            Path directory = local;
            if (uuid != null) {
                var published = pg.query("""
                        SELECT b.object_key,b.status,b.meta::text, e.status FROM batches b LEFT JOIN batch_events e
                        ON e.batch_id=b.id AND e.module=b.module WHERE b.id=? AND b.module=?
                        """, (rs, index) -> {
                    boolean ready = List.of("ready", "archived").contains(rs.getString(2)) && "ready".equals(rs.getString(4));
                    return new Target(uuid, ready, rs.getString(1), rs.getString(2), directory, parse(rs.getString(3)));
                }, uuid, module);
                if (!published.isEmpty() && (published.get(0).pg() || local == null)) {
                    if (!published.get(0).pg()) throw new ResponseStatusException(HttpStatus.CONFLICT, "Batch is not ready");
                    return published.get(0);
                }
            }
            if (local == null || !Files.isRegularFile(local.resolve(database(module)), NO_LINKS)) {
                throw new ResponseStatusException(HttpStatus.NOT_FOUND);
            }
            Path metadata = local.resolve("meta.json");
            return new Target(uuid, false, null, null, local,
                    Files.isRegularFile(metadata, NO_LINKS) ? parse(Files.readString(metadata)) : json.nullNode());
        } catch (IOException error) {
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Batch storage unavailable", error);
        }
    }

    ObjectNode prepare(String module, String key, Target target) throws IOException {
        ObjectNode snapshot = json.createObjectNode();
        if (target.uuid() != null && Boolean.TRUE.equals(pg.queryForObject("SELECT to_regclass('public.tasks') IS NOT NULL", Boolean.class))
                && Boolean.TRUE.equals(pg.queryForObject("""
                SELECT EXISTS (SELECT 1 FROM tasks WHERE (id=? OR batch_id=?) AND module=?
                    AND status IN ('receiving','pending','running'))
                """, Boolean.class, target.uuid(), target.uuid(), module))) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Batch intake is active");
        }
        if (target.pg()) {
            if (!Storage.validArchiveKey(target.uuid(), target.archive())) {
                throw new IOException("Verified archive unavailable");
            }
            snapshot.put("status", target.status());
            snapshot.put("archiveKey", target.archive());
            snapshot.put("archiveSha256", archiveDigest(target.uuid(), target.archive(), true));
            String prefix = target.archive().substring(0, target.archive().indexOf('/') + 1);
            String originalKey = Storage.rawKey(target.uuid());
            var original = storage.governanceRaw(target.uuid(), originalKey);
            if (original == null && !originalKey.equals(prefix + "upload")) {
                originalKey = prefix + "upload";
                original = storage.governanceRaw(target.uuid(), originalKey);
            }
            if (original == null) {
                originalKey = prefix + "orig";
                original = storage.governanceRaw(target.uuid(), originalKey);
            }
            if (original != null) {
                snapshot.put("originalKey", originalKey);
                snapshot.put("originalSha256", original.sha());
            }
            else if ("spring".equals(target.meta().path("importer").asText()) &&
                    Boolean.TRUE.equals(pg.queryForObject("SELECT to_regclass('public.tasks') IS NOT NULL", Boolean.class))
                    && Boolean.TRUE.equals(pg.queryForObject("SELECT EXISTS (SELECT 1 FROM tasks WHERE id=? AND src_key<>'')",
                           Boolean.class, target.uuid()))) throw new IOException("Committed original is missing");
            snapshot.set("events", parse(pg.queryForObject("""
                    SELECT to_jsonb(e)::text FROM batch_events e WHERE batch_id=? AND module=?
                    """, String.class, target.uuid(), module)));
        }
        if (target.local() != null) {
            snapshot.put("directory", target.local().getFileName().toString());
            snapshot.put("localSha256", fingerprint(target.local()));
        }
        try (var connection = DriverManager.getConnection(noteUri(true));
             var query = connection.prepareStatement("SELECT batch_id,customer_id FROM batch_ref WHERE module=?")) {
            query.setString(1, module);
            var customers = snapshot.putArray("customers");
            try (var rows = query.executeQuery()) {
                while (rows.next()) {
                    if (key.equals(Workbench.identity(rows.getString(1)))) customers.add(rows.getLong(2));
                }
            }
        } catch (SQLException error) {
            throw new IOException("Batch references unavailable", error);
        }
        return snapshot;
    }

    void remove(String module, String key, JsonNode snapshot) throws IOException {
        Path retained = quarantine(module, key, snapshot, false);
        if (retained != null && !fingerprint(retained).equals(snapshot.path("localSha256").asText())) {
            throw new IOException("Retained evidence digest mismatch");
        }
        UUID id = uuid(key);
        if (snapshot.has("events")) {
            for (String parent : partitions(module)) {
                String child = child(parent, id);
                var attached = pg.queryForList("""
                        SELECT child.relname FROM pg_inherits i JOIN pg_class child ON child.oid=i.inhrelid
                        JOIN pg_namespace schema ON schema.oid=child.relnamespace
                        WHERE i.inhparent=to_regclass(?) AND schema.nspname='public'
                        AND pg_get_expr(child.relpartbound,child.oid)=?
                        """, String.class, "public." + parent, "FOR VALUES IN ('" + id + "')");
                if (attached.size() != 1 || !attached.get(0).matches("[a-z0-9_]{1,63}")) {
                    throw new IOException("Published partition could not be identified");
                }
                String name = attached.get(0);
                pg.execute("ALTER TABLE public." + parent + " DETACH PARTITION public." + name);
                pg.execute("ALTER TABLE public." + name + " SET SCHEMA retained");
                if (!name.equals(child)) pg.execute("ALTER TABLE retained." + name + " RENAME TO " + child);
            }
            if ("edr".equals(module)) {
                pg.update("INSERT INTO retained.edr_tables SELECT * FROM public.ev_edr_tables WHERE batch_id=?", id);
                pg.update("DELETE FROM public.ev_edr_tables WHERE batch_id=?", id);
            }
            pg.update("DELETE FROM batch_events WHERE batch_id=? AND module=?", id, module);
            pg.update("UPDATE batches SET status='governance_deleted' WHERE id=? AND module=?", id, module);
            cache.evict(module, id);
        }
        clearReferences(module, key);
    }

    void restore(String module, String key, JsonNode snapshot) throws IOException {
        if (snapshot.has("events")) {
            UUID id = uuid(key);
            if (!snapshot.path("archiveSha256").asText().equals(archiveDigest(id, snapshot.path("archiveKey").asText(), false))) {
                throw new IOException("Archive changed");
            }
            if (snapshot.has("originalSha256")) {
                var original = storage.governanceRaw(id, snapshot.path("originalKey").asText());
                if (original == null || !snapshot.path("originalSha256").asText().equals(original.sha())) {
                    throw new IOException("Original changed");
                }
            }
            if (Boolean.TRUE.equals(pg.queryForObject("SELECT EXISTS (SELECT 1 FROM batch_events WHERE batch_id=?)",
                    Boolean.class, id))) throw new ResponseStatusException(HttpStatus.CONFLICT);
            for (String parent : partitions(module)) {
                String child = child(parent, id);
                pg.execute("ALTER TABLE retained." + child + " SET SCHEMA public");
                pg.execute("ALTER TABLE public." + parent + " ATTACH PARTITION public." + child + " FOR VALUES IN ('" + id + "')");
            }
            if ("edr".equals(module)) {
                pg.update("INSERT INTO ev_edr_tables SELECT * FROM retained.edr_tables WHERE batch_id=?", id);
                pg.update("DELETE FROM retained.edr_tables WHERE batch_id=?", id);
            }
            pg.update("INSERT INTO batch_events SELECT * FROM jsonb_populate_record(NULL::batch_events,?::jsonb)",
                    snapshot.path("events").toString());
            pg.update("UPDATE batches SET status=? WHERE id=? AND module=?", snapshot.path("status").asText(), id, module);
        }
        clearReferences(module, key);
        quarantine(module, key, snapshot, true);
    }

    private Path quarantine(String module, String key, JsonNode snapshot, boolean restore) throws IOException {
        if (!snapshot.has("directory")) return null;
        String name = snapshot.path("directory").asText();
        if (!name.matches("[A-Za-z0-9-]{1,64}") || !key.equals(Workbench.identity(name))) {
            throw new IOException("Invalid retained path");
        }
        Path work = dataDirectory(module).resolve(name);
        Path retainedRoot = root.resolve("retained-batches");
        Files.createDirectories(retainedRoot);
        Path parent = retainedRoot.resolve(module);
        if (!Files.isDirectory(retainedRoot, NO_LINKS)) throw new IOException("Invalid retention root");
        Files.createDirectories(parent);
        if (!Files.isDirectory(parent, NO_LINKS)) throw new IOException("Invalid retention directory");
        Path retained = parent.resolve(key);
        Path from = restore ? retained : work;
        Path to = restore ? work : retained;
        if (Files.exists(from, NO_LINKS)) {
            if (Files.exists(to, NO_LINKS)) throw new ResponseStatusException(HttpStatus.CONFLICT);
            if (!fingerprint(from).equals(snapshot.path("localSha256").asText())) throw new IOException("Evidence changed");
            Files.move(from, to, StandardCopyOption.ATOMIC_MOVE);
        }
        if (!Files.isDirectory(to, NO_LINKS) || !fingerprint(to).equals(snapshot.path("localSha256").asText())) {
            throw new IOException("Retained evidence missing or changed");
        }
        return to;
    }

    private String archiveDigest(UUID id, String key, boolean validateMembers) throws IOException {
        Path scratch = Files.createTempDirectory("tracelens-custody-");
        try {
            Path zip = scratch.resolve("archive.zip");
            var digest = storage.fetchArchive(id, key, zip);
            if (validateMembers) {
                Path files = Files.createDirectory(scratch.resolve("contents"));
                Cache.unpack(zip, files);
                Cache.verifyTask(files, id);
                if (!Files.isRegularFile(files.resolve("manifest.json"), NO_LINKS)) {
                    throw new IOException("Retained archive has no manifest");
                }
            }
            return digest.sha();
        } finally {
            Cache.cleanup(scratch);
        }
    }

    void clearReferences(String module, String key) throws IOException {
        try (var connection = DriverManager.getConnection(noteUri(false))) {
            connection.setAutoCommit(false);
            for (String table : List.of("batch_ref", "host_batch")) {
                try (var select = connection.prepareStatement("SELECT batch_id FROM " + table + " WHERE module=?");
                     var delete = connection.prepareStatement("DELETE FROM " + table + " WHERE module=? AND batch_id=?")) {
                    select.setString(1, module);
                    try (var rows = select.executeQuery()) {
                        while (rows.next()) {
                            String id = rows.getString(1);
                            if (!key.equals(Workbench.identity(id))) continue;
                            delete.setString(1, module);
                            delete.setString(2, id);
                            delete.addBatch();
                        }
                    }
                    delete.executeBatch();
                }
            }
            connection.commit();
        } catch (SQLException error) {
            throw new IOException("Batch reference cleanup failed", error);
        }
    }

    void assignUnclaimed(String module, String key, long customer) throws IOException {
        try (var connection = DriverManager.getConnection(noteUri(false))) {
            connection.setAutoCommit(false);
            try (var exists = connection.prepareStatement("SELECT 1 FROM customer WHERE id=?");
                 var existing = connection.prepareStatement("SELECT batch_id FROM batch_ref WHERE module=?");
                 var insert = connection.prepareStatement("INSERT INTO batch_ref(module,batch_id,customer_id) VALUES (?,?,?)")) {
                exists.setLong(1, customer);
                try (var row = exists.executeQuery()) {
                    if (!row.next()) throw new ResponseStatusException(HttpStatus.NOT_FOUND);
                }
                existing.setString(1, module);
                try (var rows = existing.executeQuery()) {
                    while (rows.next()) {
                        if (key.equals(Workbench.identity(rows.getString(1)))) {
                            throw new ResponseStatusException(HttpStatus.CONFLICT, "Batch already assigned");
                        }
                    }
                }
                insert.setString(1, module);
                insert.setString(2, key);
                insert.setLong(3, customer);
                insert.executeUpdate();
                connection.commit();
            }
        } catch (SQLException error) {
            throw new IOException("Batch assignment failed", error);
        }
    }

    void undoNewAssignment(String module, String key, long customer) throws IOException {
        try (var connection = DriverManager.getConnection(noteUri(false));
             var delete = connection.prepareStatement("DELETE FROM batch_ref WHERE module=? AND batch_id=? AND customer_id=?")) {
            delete.setString(1, module);
            delete.setString(2, key);
            delete.setLong(3, customer);
            delete.executeUpdate();
        } catch (SQLException error) {
            throw new IOException("Batch assignment cleanup failed", error);
        }
    }

    private String noteUri(boolean readOnly) throws IOException {
        Path note = root.resolve("db/note.db");
        if (!Files.isDirectory(note.getParent(), NO_LINKS) || !Files.isRegularFile(note, NO_LINKS)) {
            throw new IOException("Batch reference store absent");
        }
        for (String suffix : List.of("-wal", "-shm", "-journal")) {
            if (Files.isSymbolicLink(note.resolveSibling("note.db" + suffix))) throw new IOException("Invalid SQLite sidecar");
        }
        return "jdbc:sqlite:" + note.toUri().toASCIIString() + "?mode=" + (readOnly ? "ro" : "rw");
    }

    private Path dataDirectory(String module) {
        return root.resolve("data").resolve(switch (module) {
            case "middleware" -> "web";
            case "database" -> "db";
            default -> module;
        });
    }

    static UUID uuid(String key) {
        if (!key.matches("[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")) return null;
        return UUID.fromString(key);
    }

    private static String database(String module) {
        return switch (module) {
            case "windows" -> "win.db";
            case "linux" -> "linux.db";
            case "middleware" -> "log.db";
            case "database" -> "db.db";
            case "edr" -> "edr.db";
            default -> throw new IllegalArgumentException("Unsupported module");
        };
    }

    private static List<String> partitions(String module) {
        return switch (module) {
            case "windows" -> List.of("ev_windows");
            case "linux" -> List.of("ev_linux");
            case "middleware" -> List.of("ev_middleware", "ev_middleware_errors");
            case "database" -> List.of("ev_database");
            case "edr" -> List.of("ev_edr_rows");
            default -> throw new IllegalArgumentException("Unsupported module");
        };
    }

    private static String child(String parent, UUID id) {
        return parent + "_" + id.toString().replace('-', '_');
    }

    private JsonNode parse(String raw) {
        try {
            var result = json.readTree(raw);
            return result != null && result.isObject() ? result : json.nullNode();
        } catch (IOException error) {
            return json.nullNode();
        }
    }

    private static String fingerprint(Path start) throws IOException {
        if (!Files.isDirectory(start, NO_LINKS)) throw new IOException("Invalid evidence directory");
        MessageDigest digest;
        try {
            digest = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException error) {
            throw new IllegalStateException(error);
        }
        try (var walk = Files.walk(start)) {
            for (Path path : walk.sorted().toList()) {
                if (Files.isDirectory(path, NO_LINKS)) continue;
                if (!Files.isRegularFile(path, NO_LINKS)) throw new IOException("Invalid evidence file");
                digest.update(start.relativize(path).toString().getBytes(StandardCharsets.UTF_8));
                digest.update((byte) 0);
                try (var source = Files.newInputStream(path)) {
                    var result = Storage.copy(source, OutputStream.nullOutputStream(), Long.MAX_VALUE);
                    digest.update(result.sha().getBytes(StandardCharsets.US_ASCII));
                }
            }
        }
        return HexFormat.of().formatHex(digest.digest());
    }
}
