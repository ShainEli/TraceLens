package io.tracelens.importer;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.Comparator;
import java.util.UUID;
import java.util.zip.ZipInputStream;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

@Component
@ConditionalOnProperty(name = "TL_WORKBENCH_ENABLED", havingValue = "true")
class Cache {
    private static final LinkOption NO_LINKS = LinkOption.NOFOLLOW_LINKS;
    private static final String RECEIPT = LegacyNamingMigration.ARCHIVE_RECEIPT;
    private static final String MEMBERS = LegacyNamingMigration.VERIFIED_MEMBERS;
    private static final long MAX_UNPACKED = 8L * 1024 * 1024 * 1024;

    private final Storage storage;
    private final Path root;
    private final boolean verifyMembers;
    private final Object[] locks = new Object[32];

    Cache(Storage storage, @Value("${TL_WORKBENCH_CACHE}") Path root,
                @Value("${TL_CROSS_PHASE:off}") String crossPhase) throws IOException {
        this.storage = storage;
        this.root = Files.createDirectories(root).toRealPath();
        this.verifyMembers = !"off".equals(crossPhase);
        for (int i = 0; i < locks.length; ++i) locks[i] = new Object();
    }

    Path batch(String module, UUID id, String objectKey, Runnable beforeCache) throws IOException {
        if (!Workbench.canOpen(module)
                || !Storage.validArchiveKey(id, objectKey)) throw new IOException("Invalid batch archive key");
        Path directory = Files.createDirectories(root.resolve(module));
        if (!Files.isDirectory(directory, NO_LINKS)) throw new IOException("Invalid cache directory");
        Path target = directory.resolve(id.toString());
        synchronized (locks[Math.floorMod(id.hashCode(), locks.length)]) {
            beforeCache.run();
            LegacyNamingMigration.migrateCacheMarkers(target);
            if (Files.isDirectory(target, NO_LINKS) && Files.isRegularFile(target.resolve(RECEIPT), NO_LINKS)) {
                if (!verifyMembers || Files.isRegularFile(target.resolve(MEMBERS), NO_LINKS)) return target;
                cleanup(target);
            }
            Path attempt = Files.createTempDirectory(directory, ".fetch-");
            try {
                Path zip = attempt.resolve("archive.zip");
                var digest = storage.fetchArchive(id, objectKey, zip);
                Path destination = Files.createDirectory(attempt.resolve("contents"));
                unpack(zip, destination);
                verifyTask(destination, id);
                if (verifyMembers) sealMembers(destination);
                Files.writeString(destination.resolve(RECEIPT), digest.sha(), StandardOpenOption.CREATE_NEW);
                Files.move(destination, target, StandardCopyOption.ATOMIC_MOVE);
                return target;
            } finally {
                cleanup(attempt);
            }
        }
    }

    private static void sealMembers(Path directory) throws IOException {
        var hashes = new java.util.Properties();
        try (var paths = Files.walk(directory)) {
            for (Path path : paths.filter(p -> Files.isRegularFile(p, NO_LINKS)).toList()) {
                try (var source = Files.newInputStream(path)) {
                    var digest = Storage.copy(source, OutputStream.nullOutputStream(), MAX_UNPACKED);
                    hashes.setProperty(directory.relativize(path).toString().replace('\\', '/'), digest.sha());
                }
            }
        }
        try (var index = Files.newOutputStream(directory.resolve(MEMBERS), StandardOpenOption.CREATE_NEW)) {
            hashes.store(index, null);
        }
    }

    static java.util.Properties memberHashes(Path directory) throws IOException {
        LegacyNamingMigration.migrateCacheMarkers(directory);
        Path index = directory.resolve(MEMBERS);
        if (!Files.isRegularFile(index, NO_LINKS) || Files.size(index) > 32L * 1024 * 1024) {
            throw new IOException("Missing archive member fingerprints");
        }
        var hashes = new java.util.Properties();
        try (var source = Files.newInputStream(index)) {
            hashes.load(source);
        }
        return hashes;
    }

    static void verifyTask(Path directory, UUID id) throws IOException {
        Path marker = directory.resolve(".import-task");
        if (Files.exists(marker, NO_LINKS) && (!Files.isRegularFile(marker, NO_LINKS)
                || Files.size(marker) > 64 || !id.toString().equals(Files.readString(marker).strip()))) {
            throw new IOException("Archive task ID mismatch");
        }
    }

    void evict(String module, UUID id) throws IOException {
        if (!Workbench.canOpen(module)) throw new IOException("Invalid module");
        Path parent = root.resolve(module);
        if (!Files.exists(parent, NO_LINKS)) return;
        if (!Files.isDirectory(parent, NO_LINKS)) throw new IOException("Invalid cache directory");
        synchronized (locks[Math.floorMod(id.hashCode(), locks.length)]) {
            Path target = parent.resolve(id.toString());
            if (Files.exists(target, NO_LINKS)) cleanup(target);
            if (Files.exists(target, NO_LINKS)) throw new IOException("Cache eviction failed");
        }
    }

    static void unpack(Path zip, Path root) throws IOException {
        long total = 0;
        int entries = 0;
        byte[] buffer = new byte[64 * 1024];
        try (var stream = new ZipInputStream(Files.newInputStream(zip))) {
            for (var entry = stream.getNextEntry(); entry != null; entry = stream.getNextEntry()) {
                String name = entry.getName();
                if (++entries > 100_000 || name.isBlank() || name.contains("\\") || name.contains(":")
                        || LegacyNamingMigration.reservedArchiveEntry(name)) throw new IOException("Invalid archive entry");
                Path relative = Path.of(name);
                Path target = root.resolve(relative).normalize();
                if (relative.isAbsolute() || !relative.normalize().equals(relative)
                        || target.equals(root) || !target.startsWith(root)) throw new IOException("Invalid archive path");
                if (entry.isDirectory()) {
                    Files.createDirectories(target);
                } else {
                    Files.createDirectories(target.getParent());
                    try (var output = Files.newOutputStream(target, StandardOpenOption.CREATE_NEW)) {
                        for (int read; (read = stream.read(buffer)) != -1;) {
                            total += read;
                            if (total > MAX_UNPACKED) throw new IOException("Archive expands beyond limit");
                            output.write(buffer, 0, read);
                        }
                    }
                }
                stream.closeEntry();
            }
        }
        if (entries == 0) throw new IOException("Empty evidence archive");
    }

    static void cleanup(Path ownTemporaryDirectory) throws IOException {
        try (var files = Files.walk(ownTemporaryDirectory)) {
            for (Path path : files.sorted(Comparator.reverseOrder()).toList()) Files.deleteIfExists(path);
        }
    }
}
