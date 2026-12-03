package io.tracelens.importer;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.UUID;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class CacheTest {
    @TempDir Path root;

    @Test
    void extractsOnlyRelativeEvidenceMembers() throws Exception {
        byte[] snapshot = {0, 1, (byte) 255};
        var valid = archive("evidence/fixture.bin", snapshot, "valid.zip");
        var cache = Files.createDirectory(root.resolve("valid"));
        Cache.unpack(valid, cache);
        assertArrayEquals(snapshot, Files.readAllBytes(cache.resolve("evidence/fixture.bin")));

        var invalid = archive("../not-a-member", snapshot, "invalid.zip");
        var rejected = Files.createDirectory(root.resolve("rejected"));
        assertThrows(IOException.class, () -> Cache.unpack(invalid, rejected));
        assertFalse(Files.exists(root.resolve("not-a-member")));
    }

    @Test
    void archivedTaskMarkerMustBelongToTheSelectedBatch() throws IOException {
        UUID batch = UUID.randomUUID();
        Path marker = root.resolve(".import-task");
        Files.writeString(marker, UUID.randomUUID().toString());
        assertThrows(IOException.class, () -> Cache.verifyTask(root, batch));
        Files.writeString(marker, batch + "\n");
        Cache.verifyTask(root, batch);
    }

    @Test
    void compactArchiveKeysRetainTheirOriginalSpelling() {
        UUID batch = UUID.randomUUID();
        assertTrue(Storage.validArchiveKey(batch, batch + "/batch.zip"));
        assertTrue(Storage.validArchiveKey(batch, batch.toString().replace("-", "") + "/batch.zip"));
        assertFalse(Storage.validArchiveKey(batch, UUID.randomUUID() + "/batch.zip"));
        assertFalse(Storage.validArchiveKey(batch, batch + "/../batch.zip"));
    }

    private Path archive(String name, byte[] bytes, String filename) throws IOException {
        var path = root.resolve(filename);
        try (var zip = new ZipOutputStream(Files.newOutputStream(path))) {
            zip.putNextEntry(new ZipEntry(name));
            zip.write(bytes);
            zip.closeEntry();
        }
        return path;
    }
}
