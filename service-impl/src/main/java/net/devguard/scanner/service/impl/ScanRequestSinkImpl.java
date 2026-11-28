package net.devguard.scanner.service.impl;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import net.devguard.scanner.dal.api.ScanRequestSink;
import net.devguard.scanner.infra.ImageSource;
import net.devguard.scanner.infra.ScanJob;
import net.devguard.scanner.infra.ScanRunRequest;
import net.devguard.scanner.infra.ScanStatus;
import org.springframework.stereotype.Component;

import java.time.LocalDateTime;
import java.util.Optional;

/**
 * Accepts Module A scan requests (received by the Kafka adapter):
 *
 * <ol>
 *   <li>ignores a {@code (scanRunId, attempt)} pair already received (at-least-once delivery);</li>
 *   <li>stores an ARCHIVE scan as PENDING, with the data needed to download and verify the archive;</li>
 *   <li>acknowledges it ({@code EN ATTENTE}) and queues it.</li>
 * </ol>
 *
 * Retries belong to Module A: each attempt arrives as a new request, so these
 * scans run with {@code maxRetries = 0} and a failure is reported at once.
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class ScanRequestSinkImpl implements ScanRequestSink {

    static final String MODULE_A_PROJECT = "module-a";

    private final ScanJobCrudService scanJobs;
    private final ScanRunner scanRunner;

    @Override
    public void accept(ScanRunRequest request) {
        validate(request);

        Optional<ScanJob> known = scanJobs.findByExternalRun(request.getScanRunId(), request.getAttempt());
        if (known.isPresent()) {
            log.info("Duplicate request for run {} attempt {} ignored (already scan {}, {})",
                    request.getScanRunId(), request.getAttempt(), known.get().getId(), known.get().getStatus());
            return;
        }

        LocalDateTime now = LocalDateTime.now();
        ScanJob job = scanJobs.save(ScanJob.builder()
                .projectId(MODULE_A_PROJECT)
                .imageName(isBlank(request.getImageName())
                        ? ArchiveScanServiceImpl.nameFromFile(request.getArtifactFileName())
                        : request.getImageName().trim())
                .imageTag(isBlank(request.getImageTag()) ? "latest" : request.getImageTag().trim())
                .imageSource(ImageSource.ARCHIVE)
                .externalRunId(request.getScanRunId())
                .externalAttempt(request.getAttempt())
                .externalImageId(request.getImageId())
                .artifactDigest(request.getArtifactDigest())
                .artifactFileName(request.getArtifactFileName())
                .status(ScanStatus.PENDING)
                .attempts(0)
                .maxRetries(0)
                .createdAt(now)
                .updatedAt(now)
                .build());
        log.info("Run {} attempt {} accepted as scan {} ({})", request.getScanRunId(), request.getAttempt(),
                job.getId(), job.getImageReference());

        scanRunner.accepted(job);
        scanRunner.schedule(job.getId());
    }

    private static void validate(ScanRunRequest request) {
        if (request == null) {
            throw new IllegalArgumentException("Empty scan request");
        }
        if (request.getScanRunId() == null) {
            throw new IllegalArgumentException("scanRunId is required");
        }
        if (request.getImageId() == null) {
            throw new IllegalArgumentException("imageId is required");
        }
        if (request.getAttempt() == null || request.getAttempt() < 1) {
            throw new IllegalArgumentException("attempt must be 1 or more");
        }
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }
}
