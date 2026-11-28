package net.devguard.scanner.service.impl;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import net.devguard.scanner.dal.api.ImageArchiveStore;
import net.devguard.scanner.infra.ImageSource;
import net.devguard.scanner.infra.ScanJob;
import net.devguard.scanner.infra.ScanStatus;
import net.devguard.scanner.service.api.ArchiveScanService;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.io.InputStream;
import java.time.LocalDateTime;
import java.util.Locale;

/**
 * Accepts an uploaded image archive: stores it through {@link ImageArchiveStore},
 * records an ARCHIVE scan as PENDING and hands it to {@link ScanRunner}, which
 * deletes the archive once the scan reaches a final state.
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class ArchiveScanServiceImpl implements ArchiveScanService {

    private static final int DEFAULT_MAX_RETRIES = 1;
    private static final int MAX_MAX_RETRIES = 10;

    private final ImageArchiveStore archiveStore;
    private final ScanJobCrudService scanJobs;
    private final ScanRunner scanRunner;

    @Override
    public ScanJob submitArchiveScan(String fileName, InputStream content, String imageName, String imageTag,
                                     String projectId, Integer maxRetries) throws IOException {
        if (content == null) {
            throw new IllegalArgumentException("An image archive file is required");
        }
        String name = isBlank(imageName) ? nameFromFile(fileName) : imageName.trim();
        String tag = isBlank(imageTag) ? "latest" : imageTag.trim();
        int retries = maxRetries == null
                ? DEFAULT_MAX_RETRIES : Math.min(Math.max(maxRetries, 0), MAX_MAX_RETRIES);

        String archivePath = archiveStore.store(fileName, content);

        LocalDateTime now = LocalDateTime.now();
        ScanJob created;
        try {
            created = scanJobs.save(ScanJob.builder()
                    .projectId(isBlank(projectId) ? "default" : projectId.trim())
                    .imageName(name)
                    .imageTag(tag)
                    .imageSource(ImageSource.ARCHIVE)
                    .archivePath(archivePath)
                    .status(ScanStatus.PENDING)
                    .attempts(0)
                    .maxRetries(retries)
                    .createdAt(now)
                    .updatedAt(now)
                    .build());
        } catch (RuntimeException e) {
            archiveStore.delete(archivePath);
            throw e;
        }
        log.info("Archive scan accepted: id={}, file={}, image={}", created.getId(), fileName,
                created.getImageReference());
        scanRunner.schedule(created.getId());
        return created;
    }

    /** {@code my-app_1.2.tar.gz -> my-app_1.2}; falls back to {@code uploaded-image}. */
    static String nameFromFile(String fileName) {
        if (isBlank(fileName)) {
            return "uploaded-image";
        }
        String base = fileName.replace('\\', '/');
        base = base.substring(base.lastIndexOf('/') + 1);
        String lower = base.toLowerCase(Locale.ROOT);
        for (String ext : new String[]{".tar.gz", ".tgz", ".tar"}) {
            if (lower.endsWith(ext)) {
                base = base.substring(0, base.length() - ext.length());
                break;
            }
        }
        base = base.replaceAll("[^A-Za-z0-9._/-]", "-");
        return base.isBlank() ? "uploaded-image" : base;
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }
}
