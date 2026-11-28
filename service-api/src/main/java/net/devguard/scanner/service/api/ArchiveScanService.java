package net.devguard.scanner.service.api;

import net.devguard.scanner.infra.ScanJob;

import java.io.IOException;
import java.io.InputStream;

/**
 * Scans of compiled images delivered as archives: the upload module sends the
 * {@code docker save} (or OCI) tarball of the final build stage, this module
 * stores it, scans it with Trivy ({@code --input}) and deletes it afterwards.
 */
public interface ArchiveScanService {

    /**
     * Stores the archive and schedules its scan.
     *
     * @param fileName   original file name, e.g. {@code my-app.tar}
     * @param content    archive bytes (.tar or .tar.gz)
     * @param imageName  display name of the image; defaults to the file name
     * @param imageTag   display tag; defaults to {@code latest}
     * @param projectId  owning project; defaults to {@code default}
     * @param maxRetries retries after a technical failure; defaults to 1
     * @throws IllegalArgumentException when the file is missing or not an image archive
     * @throws IOException              when the archive cannot be stored
     */
    ScanJob submitArchiveScan(String fileName, InputStream content, String imageName, String imageTag,
                              String projectId, Integer maxRetries) throws IOException;
}
