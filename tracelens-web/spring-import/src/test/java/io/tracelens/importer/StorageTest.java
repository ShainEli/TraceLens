package io.tracelens.importer;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

class StorageTest {
    @Test
    void hashesExactBytesAndRejectsOversizeBeforeWriting() throws Exception {
        byte[] expected = "abc".getBytes(StandardCharsets.UTF_8);
        var out = new ByteArrayOutputStream();
        assertEquals(new Storage.Digest(3, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
                Storage.copy(new ByteArrayInputStream(expected), out, 3));
        assertArrayEquals(expected, out.toByteArray());
        assertThrows(IOException.class, () -> Storage.copy(new ByteArrayInputStream(expected), out, 2));
        assertArrayEquals(expected, out.toByteArray());
    }

    @Test
    void preservesOriginalBasenameWithoutAcceptingTraversalComponents() {
        assertEquals("采集.zip", Storage.safeFilename("C:\\fakepath\\采集.zip"));
        assertThrows(IllegalArgumentException.class, () -> Storage.safeFilename("parent/.."));
        assertThrows(IllegalArgumentException.class, () -> Storage.safeFilename("drive:secret"));
        assertThrows(IllegalArgumentException.class, () -> Storage.safeFilename("bad\rfile"));
    }
}
