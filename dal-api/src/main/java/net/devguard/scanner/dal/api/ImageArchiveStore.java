package net.devguard.scanner.dal.api;

import java.io.IOException;
import java.io.InputStream;

/**
 * Outbound capability contract: keep an uploaded image archive on local disk
 * long enough for the scanner to read it.
 */
public interface ImageArchiveStore {

    /**
     * Stores the archive and checks it is a tar or gzip file.
     *
     * @return absolute local path of the stored archive
     * @throws IllegalArgumentException when the content is empty or not a tar/tar.gz archive
     * @throws IOException              when the file cannot be written
     */
    String store(String originalFilename, InputStream content) throws IOException;

    /** Removes a stored archive; unknown paths are ignored. */
    void delete(String archivePath);
}
