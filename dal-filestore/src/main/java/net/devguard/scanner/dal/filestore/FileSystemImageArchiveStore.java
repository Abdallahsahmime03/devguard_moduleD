package net.devguard.scanner.dal.filestore;

import lombok.extern.slf4j.Slf4j;
import net.devguard.scanner.dal.api.ImageArchiveStore;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Locale;
import java.util.UUID;

/**
 * Stores uploaded image archives under {@code devguard.archive.dir} so the
 * Trivy engine can read them with {@code --input}.
 *
 * Accepted formats are the ones {@code docker save} / OCI tooling produce:
 * a plain tar (detected by the {@code ustar} magic at offset 257) or a gzip
 * compressed tar (magic {@code 1f 8b}). Anything else is rejected and removed.
 */
@Component
@Slf4j
public class FileSystemImageArchiveStore implements ImageArchiveStore {

    private static final int TAR_MAGIC_OFFSET = 257;
    private static final byte[] TAR_MAGIC = "ustar".getBytes(StandardCharsets.US_ASCII);

    private final Path root;

    public FileSystemImageArchiveStore(
            @Value("${devguard.archive.dir:${java.io.tmpdir}/devguard-archives}") String dir) {
        this.root = Path.of(dir).toAbsolutePath().normalize();
    }

    @Override
    public String store(String originalFilename, InputStream content) throws IOException {
        Files.createDirectories(root);
        Path target = root.resolve(UUID.randomUUID() + extensionOf(originalFilename));
        try (InputStream in = content) {
            Files.copy(in, target, StandardCopyOption.REPLACE_EXISTING);
        }
        try {
            checkFormat(target);
        } catch (IllegalArgumentException invalid) {
            Files.deleteIfExists(target);
            throw invalid;
        }
        log.info("Stored image archive {} ({} bytes) as {}", originalFilename, Files.size(target), target);
        return target.toString();
    }

    @Override
    public void delete(String archivePath) {
        if (archivePath == null || archivePath.isBlank()) {
            return;
        }
        Path path = Path.of(archivePath).toAbsolutePath().normalize();
        if (!path.startsWith(root)) {
            log.warn("Refusing to delete {} outside the archive directory {}", path, root);
            return;
        }
        try {
            if (Files.deleteIfExists(path)) {
                log.debug("Deleted image archive {}", path);
            }
        } catch (IOException e) {
            log.warn("Could not delete image archive {}: {}", path, e.getMessage());
        }
    }

    static void checkFormat(Path file) throws IOException {
        byte[] head = new byte[TAR_MAGIC_OFFSET + TAR_MAGIC.length];
        int read;
        try (InputStream in = Files.newInputStream(file)) {
            read = in.readNBytes(head, 0, head.length);
        }
        if (read == 0) {
            throw new IllegalArgumentException("The uploaded archive is empty");
        }
        boolean gzip = read >= 2 && (head[0] & 0xff) == 0x1f && (head[1] & 0xff) == 0x8b;
        boolean tar = read == head.length && regionMatches(head, TAR_MAGIC_OFFSET, TAR_MAGIC);
        if (!gzip && !tar) {
            throw new IllegalArgumentException(
                    "Not an image archive: expected the .tar produced by 'docker save' (or .tar.gz)");
        }
    }

    private static boolean regionMatches(byte[] data, int offset, byte[] expected) {
        for (int i = 0; i < expected.length; i++) {
            if (data[offset + i] != expected[i]) {
                return false;
            }
        }
        return true;
    }

    private static String extensionOf(String filename) {
        String name = filename == null ? "" : filename.toLowerCase(Locale.ROOT);
        if (name.endsWith(".tar.gz") || name.endsWith(".tgz")) {
            return ".tar.gz";
        }
        return ".tar";
    }
}
