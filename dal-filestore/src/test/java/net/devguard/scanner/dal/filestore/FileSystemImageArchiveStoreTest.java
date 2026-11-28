package net.devguard.scanner.dal.filestore;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class FileSystemImageArchiveStoreTest {

    @TempDir
    Path dir;

    static byte[] minimalTar() {
        byte[] tar = new byte[1024];
        byte[] magic = "ustar".getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(magic, 0, tar, 257, magic.length);
        return tar;
    }

    @Test
    void tarAndGzipArchivesAreStoredThenDeleted() throws Exception {
        FileSystemImageArchiveStore store = new FileSystemImageArchiveStore(dir.toString());

        String tar = store.store("app.tar", new ByteArrayInputStream(minimalTar()));
        assertTrue(Files.exists(Path.of(tar)));
        assertTrue(tar.endsWith(".tar"));

        String gz = store.store("app.tar.gz", new ByteArrayInputStream(new byte[]{0x1f, (byte) 0x8b, 8, 0}));
        assertTrue(gz.endsWith(".tar.gz"));

        store.delete(tar);
        store.delete(gz);
        assertFalse(Files.exists(Path.of(tar)));
        assertFalse(Files.exists(Path.of(gz)));
    }

    @Test
    void nonArchivesAreRejectedAndNotKept() throws Exception {
        FileSystemImageArchiveStore store = new FileSystemImageArchiveStore(dir.toString());

        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> store.store("notes.txt", new ByteArrayInputStream("hello".getBytes())));
        assertTrue(e.getMessage().contains("docker save"));
        assertThrows(IllegalArgumentException.class,
                () -> store.store("empty.tar", new ByteArrayInputStream(new byte[0])));
        try (var files = Files.list(dir)) {
            assertEquals(0, files.count());
        }
    }

    @Test
    void deleteNeverTouchesFilesOutsideTheArchiveDirectory() throws Exception {
        Path outside = Files.createTempFile("devguard-outside", ".tar");
        try {
            new FileSystemImageArchiveStore(dir.toString()).delete(outside.toString());
            assertTrue(Files.exists(outside));
        } finally {
            Files.deleteIfExists(outside);
        }
    }
}
