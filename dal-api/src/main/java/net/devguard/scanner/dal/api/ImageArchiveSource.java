package net.devguard.scanner.dal.api;

import java.io.IOException;
import java.io.InputStream;

/**
 * Outbound capability contract: fetch the archive of an image owned by
 * Module A ({@code GET /api/internal/images/{imageId}/archive}).
 */
public interface ImageArchiveSource {

    /**
     * Opens the archive bytes of one image. The caller closes the stream.
     *
     * @throws IOException when Module A is unreachable, rejects the scanner
     *                     token or does not know the image
     */
    InputStream openArchive(Long imageId) throws IOException;
}
