package io.tracelens.importer;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

@Component
@ConditionalOnExpression("'${TL_EXPORTS:off}' != 'off'")
class BatchPackage {
    private static final String MANIFEST = "tracelens-package.json";
    private static final String FORMAT = "tracelens-batch/1";
    private static final LinkOption NO_LINKS = LinkOption.NOFOLLOW_LINKS;
    static final long MAX_FILE = 2L * 1024 * 1024 * 1024;
    private final ObjectMapper json;
    private final JdbcTemplate pg;
    private final Storage storage;
    private final PackageDatabase data;

    BatchPackage(ObjectMapper json, JdbcTemplate pg, Storage storage, PackageDatabase data) {
        this.json = json;
        this.pg = pg;
        this.storage = storage;
        this.data = data;
    }

    record Package(String id, UUID uuid, boolean published, Path directory, ObjectNode metadata,
                   JsonNode counts, String archiveKey, String originalKey, Path tree) {}

    JsonNode write(String module, String requested, GovernanceCustody.Target target,
                   Path stage, Path destination) throws IOException {
        Path contents = Files.createDirectory(stage.resolve("contents"));
        String id = target.pg() ? target.meta().path("id").asText(target.uuid().toString())
                : target.local().getFileName().toString();
        if (!Workbench.identity(requested).equals(Workbench.identity(id))) {
            throw new IOException("Stored batch identifier mismatch");
        }
        ObjectNode manifest = json.createObjectNode().put("format", FORMAT).put("module", module)
                .put("id", id).put("canonicalId", Workbench.identity(id))
                .put("storage", target.pg() ? "pg" : "sqlite");
        manifest.put("original", "historically-unavailable");
        if (target.pg()) {
            manifest.set("metadata", sanitized(target.meta(), id));
            if (target.archive() == null) throw new IOException("Published batch archive unavailable");
            Path archive = contents.resolve("archive.zip");
            storage.fetchArchive(target.uuid(), target.archive(), archive);
            manifest.put("archiveKey", target.archive());
            copyOriginal(target, contents, manifest);
            Path normalized = Files.createDirectory(contents.resolve("events"));
            JsonNode counts = data.snapshot(module, target.uuid(), normalized);
            manifest.set("counts", counts);
            Path archiveMembers = Files.createDirectory(stage.resolve("archive-members"));
            JsonNode members = inventoryArchive(archive, archiveMembers, target.uuid());
            manifest.set("evidenceMembers", members);
            data.validate(module, normalized, counts, names(members));
        } else {
            Path legacy = Files.createDirectory(contents.resolve("legacy"));
            JsonNode before = inventory(target.local());
            copyTree(target.local(), legacy);
            if (!before.equals(inventory(legacy)) || !before.equals(inventory(target.local()))) {
                throw new IOException("Legacy evidence changed during snapshot");
            }
            manifest.set("metadata", sanitized(readObject(legacy.resolve("meta.json")), id));
            manifest.set("counts", legacyCounts(module, legacy));
        }
        manifest.set("files", inventory(contents));
        json.writeValue(contents.resolve(MANIFEST).toFile(), manifest);
        try (var zip = new ZipOutputStream(Files.newOutputStream(destination, StandardOpenOption.CREATE_NEW))) {
            for (Path file : regular(contents)) {
                var entry = new ZipEntry(relative(contents, file));
                entry.setTime(0);
                zip.putNextEntry(entry);
                Files.copy(file, zip);
                zip.closeEntry();
            }
        }
        if (Files.size(destination) > MAX_FILE) throw new IOException("Batch package exceeds limit");
        return manifest.path("counts");
    }

    private void copyOriginal(GovernanceCustody.Target target, Path contents, ObjectNode manifest) throws IOException {
        String prefix = target.archive().substring(0, target.archive().indexOf('/') + 1);
        Set<String> candidate = new LinkedHashSet<>(List.of(Storage.rawKey(target.uuid()), prefix + "upload", prefix + "orig"));
        Path file = contents.resolve("original.upload");
        for (String key : candidate) {
            try (var out = Files.newOutputStream(file)) {
                if (storage.copyOriginal(target.uuid(), key, out) != null) {
                    manifest.put("original", "retained").put("originalKey", key);
                    return;
                }
            }
        }
        Files.deleteIfExists(file);
        if (Boolean.TRUE.equals(pg.queryForObject("SELECT to_regclass('public.tasks') IS NOT NULL", Boolean.class))
                && Boolean.TRUE.equals(pg.queryForObject(
                        "SELECT EXISTS (SELECT 1 FROM tasks WHERE id=? AND src_key<>'')", Boolean.class, target.uuid()))) {
            throw new IOException("Registered original unavailable");
        }
    }

    Package read(String module, Path zip, Path stage) throws IOException {
        Path root = Files.createDirectory(stage.resolve("unpacked"));
        Cache.unpack(zip, root);
        Path description = root.resolve(MANIFEST);
        if (!Files.exists(description, NO_LINKS)) {
            ObjectNode meta = readObject(root.resolve("meta.json"));
            String id = requireId(meta.path("id"), module);
            return new Package(id, uuid(id), false, root, sanitized(meta, id), legacyCounts(module, root), null, null, root);
        }
        ObjectNode manifest = readObject(description);
        if (!FORMAT.equals(manifest.path("format").asText()) || !module.equals(manifest.path("module").asText())) {
            throw new IOException("Package format or module mismatch");
        }
        String id = requireId(manifest.path("id"), module);
        UUID uuid = uuid(id);
        if (!Workbench.identity(id).equals(manifest.path("canonicalId").asText())) {
            throw new IOException("Package identifier mismatch");
        }
        ObjectNode inventory = inventory(root);
        inventory.remove(MANIFEST);
        if (!sameInventory(inventory, manifest.path("files"))) throw new IOException("Package inventory mismatch");
        JsonNode metadata = manifest.path("metadata");
        if (!metadata.isObject() || !id.equals(metadata.path("id").asText())) throw new IOException("Package metadata mismatch");
        String mode = manifest.path("storage").asText();
        String archiveKey = manifest.path("archiveKey").textValue();
        String originalKey = manifest.path("originalKey").textValue();
        JsonNode counts = manifest.path("counts");
        if ("pg".equals(mode)) {
            if (uuid == null || !Storage.validArchiveKey(uuid, archiveKey)
                    || !Files.isRegularFile(root.resolve("archive.zip"), NO_LINKS)) throw new IOException("Invalid retained archive");
            boolean original = "retained".equals(manifest.path("original").asText());
            if (original != Files.isRegularFile(root.resolve("original.upload"), NO_LINKS)
                    || (original && !Storage.validOriginalKey(uuid, originalKey))
                    || (!original && (!"historically-unavailable".equals(manifest.path("original").asText()) || originalKey != null))) {
                throw new IOException("Invalid original inventory");
            }
            for (String name : names(inventory)) {
                if (!name.equals("archive.zip") && !(original && name.equals("original.upload")) && !name.startsWith("events/")) {
                    throw new IOException("Unexpected package file");
                }
            }
            Path members = Files.createDirectory(stage.resolve("unpacked-archive"));
            JsonNode actual = inventoryArchive(root.resolve("archive.zip"), members, uuid);
            if (!sameInventory(actual, manifest.path("evidenceMembers"))) throw new IOException("Archive member inventory mismatch");
            data.validate(module, root.resolve("events"), counts, names(actual));
            return new Package(id, uuid, true, root, sanitized(metadata, id), counts, archiveKey, originalKey, members);
        }
        if (!"sqlite".equals(mode) || names(inventory).stream().anyMatch(name -> !name.startsWith("legacy/"))
                || !sameInventory(counts, legacyCounts(module, root.resolve("legacy")))) {
            throw new IOException("Invalid SQLite package");
        }
        ObjectNode local = readObject(root.resolve("legacy/meta.json"));
        if (!id.equals(local.path("id").asText())) throw new IOException("Legacy metadata identifier mismatch");
        return new Package(id, uuid, false, root, sanitized(metadata, id), counts, null, null, root.resolve("legacy"));
    }

    private JsonNode inventoryArchive(Path zip, Path members, UUID uuid) throws IOException {
        Cache.unpack(zip, members);
        Cache.verifyTask(members, uuid);
        if (!Files.isRegularFile(members.resolve("manifest.json"), NO_LINKS)) throw new IOException("Missing evidence manifest");
        return inventory(members);
    }

    private ObjectNode inventory(Path root) throws IOException {
        ObjectNode list = json.createObjectNode();
        for (Path path : regular(root)) {
            var digest = digest(path);
            list.putObject(relative(root, path)).put("bytes", digest.size()).put("sha256", digest.sha());
        }
        return list;
    }

    static Storage.Digest digest(Path path) throws IOException {
        try (var in = Files.newInputStream(path)) {
            return Storage.copy(in, OutputStream.nullOutputStream(), MAX_FILE);
        }
    }

    private ObjectNode sanitized(JsonNode metadata, String id) throws IOException {
        if (!(metadata instanceof ObjectNode object)) throw new IOException("Missing batch metadata");
        ObjectNode clean = object.deepCopy();
        clean.remove(List.of("customer", "customers", "customerId", "customerName", "customerAssignment", "owner", "uploadedBy",
                "permissions", "authorization", "edrBatch", "dbBatch", "middlewareBatch"));
        return clean.put("id", id);
    }

    static String database(String module) {
        return switch (module) {
            case "windows" -> "win.db";
            case "linux" -> "linux.db";
            case "middleware" -> "log.db";
            case "database" -> "db.db";
            case "edr" -> "edr.db";
            default -> throw new IllegalArgumentException("Invalid package module");
        };
    }

    private ObjectNode legacyCounts(String module, Path root) throws IOException {
        Path file = root.resolve(database(module));
        if (!Files.isRegularFile(file, NO_LINKS)) throw new IOException("Missing batch SQLite");
        for (String candidate : List.of("windows", "linux", "middleware", "database", "edr")) {
            if (!module.equals(candidate) && Files.exists(root.resolve(database(candidate)), NO_LINKS)) {
                throw new IOException("Package contains a different module database");
            }
        }
        try (var db = DriverManager.getConnection("jdbc:sqlite:" + file.toUri().toASCIIString() + "?mode=ro");
             var statement = db.createStatement()) {
            statement.execute("PRAGMA query_only=ON");
            statement.execute("PRAGMA trusted_schema=OFF");
            try (var check = statement.executeQuery("PRAGMA quick_check")) {
                if (!check.next() || !"ok".equals(check.getString(1))) throw new IOException("Invalid batch SQLite");
            }
            var tables = new java.util.TreeSet<String>();
            try (var rows = statement.executeQuery("SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%'")) {
                while (rows.next()) tables.add(rows.getString(1));
            }
            List<String> expected = switch (module) {
                case "windows" -> List.of("windows_event");
                case "linux" -> List.of("linux_event");
                case "middleware" -> List.of("MiddlewareAccessLog", "MiddlewareErrorEvent");
                case "database" -> List.of("database_event");
                default -> List.copyOf(tables);
            };
            if (expected.isEmpty() || !tables.contains(expected.get(0))) throw new IOException("Incompatible batch SQLite");
            ObjectNode result = json.createObjectNode();
            for (String table : expected) {
                if (!tables.contains(table)) {
                    result.put(table, 0);
                    continue;
                }
                try (var count = statement.executeQuery("SELECT count(*) FROM \"" + table.replace("\"", "\"\"") + "\"")) {
                    result.put(table, count.getLong(1));
                }
            }
            return result;
        } catch (SQLException error) {
            throw new IOException("Invalid batch SQLite", error);
        }
    }

    private ObjectNode readObject(Path path) throws IOException {
        if (!Files.isRegularFile(path, NO_LINKS) || Files.size(path) > 16 * 1024 * 1024) {
            throw new IOException("Missing or oversized manifest");
        }
        if (!(json.readTree(path.toFile()) instanceof ObjectNode result)) throw new IOException("Invalid manifest");
        return result;
    }

    private static List<Path> regular(Path root) throws IOException {
        try (var entries = Files.walk(root)) {
            var files = new java.util.ArrayList<Path>();
            for (Path path : entries.sorted().toList()) {
                if (Files.isDirectory(path, NO_LINKS)) continue;
                if (!Files.isRegularFile(path, NO_LINKS) || files.size() >= 100_000) throw new IOException("Invalid package entry");
                files.add(path);
            }
            return files;
        }
    }

    static void copyTree(Path from, Path to) throws IOException {
        for (Path path : regular(from)) {
            Path output = to.resolve(from.relativize(path));
            Files.createDirectories(output.getParent());
            Files.copy(path, output);
        }
    }

    private static String relative(Path root, Path file) {
        return root.relativize(file).toString().replace('\\', '/');
    }

    private static Set<String> names(JsonNode object) {
        var result = new LinkedHashSet<String>();
        object.properties().forEach(entry -> result.add(entry.getKey()));
        return result;
    }

    private static boolean sameInventory(JsonNode actual, JsonNode expected) {
        // JSON integers may be parsed into a narrower Java type than the file size
        // or row count used to construct the inventory.
        return actual.equals((left, right) -> left.isIntegralNumber() && right.isIntegralNumber()
                ? left.bigIntegerValue().compareTo(right.bigIntegerValue()) : left.equals(right) ? 0 : 1, expected);
    }

    private static String requireId(JsonNode value, String module) throws IOException {
        if (!Workbench.canOpen(module) || !value.isTextual() || !value.asText().matches("[A-Za-z0-9-]{1,64}")) {
            throw new IOException("Invalid package identity");
        }
        return value.asText();
    }

    private static UUID uuid(String value) {
        return GovernanceCustody.uuid(Workbench.identity(value));
    }
}
