package net.devguard.scanner.service.impl;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import net.devguard.scanner.dal.api.ImageArchiveSource;
import net.devguard.scanner.dal.api.ImageArchiveStore;
import net.devguard.scanner.infra.ScanJob;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.io.InputStream;
import java.security.DigestInputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Locale;

/**
 * Downloads the archive of a Module A scan run, verifies its SHA-256 against
 * the {@code artifactDigest} announced in the request, and stores it locally
 * for the scanner. A mismatching archive is deleted and the attempt fails.
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class RemoteArchiveFetcher {

    private final ImageArchiveSource archiveSource;
    private final ImageArchiveStore archiveStore;
    private final ScanResultWriter writer;

    /** @return the job with its local {@code archivePath} set */
    public ScanJob fetch(ScanJob job) throws IOException {
        MessageDigest sha256 = sha256();
        String path;
        try (InputStream in = new DigestInputStream(archiveSource.openArchive(job.getExternalImageId()), sha256)) {
            path = archiveStore.store(job.getArtifactFileName(), in);
        }
        String actual = HexFormat.of().formatHex(sha256.digest());
        String expected = normalizeDigest(job.getArtifactDigest());
        if (expected == null) {
            log.warn("Scan {}: Module A sent no artifactDigest, archive integrity not verified", job.getId());
        } else if (!expected.equals(actual)) {
            archiveStore.delete(path);
            throw new IOException("Archive digest mismatch for image " + job.getExternalImageId()
                    + ": expected sha256 " + expected + ", downloaded " + actual);
        }
        log.info("Scan {}: archive of image {} downloaded and verified ({})", job.getId(),
                job.getExternalImageId(), actual);
        return writer.attachArchive(job.getId(), path);
    }

    /** Accepts {@code abc...}, {@code ABC...} or {@code sha256:abc...}; null when absent. */
    static String normalizeDigest(String digest) {
        if (digest == null || digest.isBlank()) {
            return null;
        }
        String d = digest.trim().toLowerCase(Locale.ROOT);
        return d.startsWith("sha256:") ? d.substring("sha256:".length()) : d;
    }

    private static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is not available", e);
        }
    }
}
