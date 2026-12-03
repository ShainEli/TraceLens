package io.tracelens.importer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.DriverManager;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class BatchPackageTest {
    @TempDir Path root;

    @Test
    void roundTripValidForSmallInventoryNumbersAndPreservesEvidenceBytes() throws Exception {
        var json = new ObjectMapper();
        var pack = new BatchPackage(json, null, null, null);
        Path source = legacy("legacy-windows");
        Path stage = Files.createDirectory(root.resolve("export"));
        Path bytes = stage.resolve("output.zip");
        var meta = json.readTree(source.resolve("meta.json").toFile());
        var target = new GovernanceCustody.Target(null, false, null, null, source, meta);
        assertEquals(1, pack.write("windows", "legacy-windows", target, stage, bytes).path("windows_event").asLong());
        var restored = pack.read("windows", bytes, Files.createDirectory(root.resolve("restore")));
        assertEquals("legacy-windows", restored.id());
        assertEquals(BatchPackage.digest(source.resolve("win.db")), BatchPackage.digest(restored.tree().resolve("win.db")));
        assertFalse(restored.metadata().has("customerId"));
        assertThrows(IOException.class, () -> pack.read("linux", bytes, Files.createDirectory(root.resolve("wrong-module"))));
    }

    @Test
    void readsFlatClassicZipAndIgnoresItsCustomerClaim() throws Exception {
        var pack = new BatchPackage(new ObjectMapper(), null, null, null);
        Path source = legacy("classic-windows");
        Path zip = root.resolve("classic.zip");
        try (var out = new ZipOutputStream(Files.newOutputStream(zip))) {
            for (String name : java.util.List.of("meta.json", "win.db")) {
                out.putNextEntry(new ZipEntry(name));
                Files.copy(source.resolve(name), out);
                out.closeEntry();
            }
        }
        var restored = pack.read("windows", zip, Files.createDirectory(root.resolve("restore")));
        assertEquals("classic-windows", restored.id());
        assertEquals(1, restored.counts().path("windows_event").asLong());
        assertFalse(restored.metadata().has("customerId"));
    }

    private Path legacy(String id) throws Exception {
        Path source = Files.createDirectory(root.resolve(id));
        Files.writeString(source.resolve("meta.json"), "{\"id\":\"" + id + "\",\"name\":\"synthetic\",\"customerId\":99}");
        try (var db = DriverManager.getConnection("jdbc:sqlite:" + source.resolve("win.db"));
             var setup = db.createStatement()) {
            setup.execute("CREATE TABLE windows_event(id INTEGER PRIMARY KEY,summary TEXT)");
            setup.execute("INSERT INTO windows_event VALUES (1,'synthetic')");
        }
        return source;
    }
}
