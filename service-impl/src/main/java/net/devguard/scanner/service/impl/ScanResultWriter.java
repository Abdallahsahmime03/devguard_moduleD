package net.devguard.scanner.service.impl;

import lombok.RequiredArgsConstructor;
import net.devguard.scanner.infra.DetectedVulnerability;
import net.devguard.scanner.infra.ScanJob;
import net.devguard.scanner.infra.ScanReport;
import net.devguard.scanner.infra.ScanStatus;
import net.devguard.scanner.infra.Vulnerability;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * Transactional state transitions of a scan execution.
 *
 * Each method is one atomic transition (RUNNING, COMPLETED, PENDING-retry or
 * FAILED). The scanner itself is never called inside these transactions:
 * remote calls happen in {@link ScanRunner} between transitions.
 */
@Component
@RequiredArgsConstructor
public class ScanResultWriter {

    private static final int MAX_ERROR_LENGTH = 2000;

    private final ScanJobCrudService scanJobs;
    private final VulnerabilityCrudService vulnerabilities;

    /**
     * PENDING -> RUNNING and increments the attempt counter.
     *
     * @return the running job, or empty when the scan is not in a runnable
     *         state (unknown id or already finished)
     */
    @Transactional
    public Optional<ScanJob> markRunning(Long scanId) {
        Optional<ScanJob> found = scanJobs.findById(scanId);
        if (found.isEmpty()) {
            return Optional.empty();
        }
        ScanJob job = found.get();
        if (job.getStatus() != ScanStatus.PENDING) {
            return Optional.empty();
        }
        LocalDateTime now = LocalDateTime.now();
        job.setStatus(ScanStatus.RUNNING);
        job.setAttempts(job.getAttempts() + 1);
        job.setStartedAt(now);
        job.setUpdatedAt(now);
        return Optional.of(scanJobs.save(job));
    }

    /**
     * Stores the report and marks the scan COMPLETED. Previous results of an
     * earlier attempt are replaced.
     */
    @Transactional
    public ScanJob complete(Long scanId, ScanReport report) {
        ScanJob job = scanJobs.findById(scanId)
                .orElseThrow(() -> new IllegalArgumentException("Scan not found with id: " + scanId));

        vulnerabilities.deleteByScanId(scanId);
        List<Vulnerability> stored = new ArrayList<>();
        for (DetectedVulnerability detected : report.getVulnerabilities()) {
            stored.add(Vulnerability.builder()
                    .scanId(scanId)
                    .cveId(detected.getCveId())
                    .severity(detected.getSeverity())
                    .packageName(detected.getPackageName())
                    .packageVersion(detected.getPackageVersion())
                    .fixedInVersion(detected.getFixedInVersion())
                    .description(detected.getDescription())
                    .link(detected.getLink())
                    .distribution(detected.getDistribution())
                    .layerOrSource(detected.getLayerOrSource())
                    .build());
        }
        vulnerabilities.saveAll(stored);

        LocalDateTime now = LocalDateTime.now();
        job.setStatus(ScanStatus.COMPLETED);
        job.setScannerVersion(report.getScannerVersion());
        job.setErrorMessage(null);
        job.setCompletedAt(now);
        job.setUpdatedAt(now);
        return scanJobs.save(job);
    }

    /** Records where the downloaded archive of a Module A scan run was stored. */
    @Transactional
    public ScanJob attachArchive(Long scanId, String archivePath) {
        ScanJob job = scanJobs.findById(scanId)
                .orElseThrow(() -> new IllegalArgumentException("Scan not found with id: " + scanId));
        job.setArchivePath(archivePath);
        job.setUpdatedAt(LocalDateTime.now());
        return scanJobs.save(job);
    }

    /**
     * Records a technical failure: back to PENDING while retries remain,
     * FAILED otherwise.
     */
    @Transactional
    public ScanJob markFailed(Long scanId, String error, boolean willRetry) {
        ScanJob job = scanJobs.findById(scanId)
                .orElseThrow(() -> new IllegalArgumentException("Scan not found with id: " + scanId));

        LocalDateTime now = LocalDateTime.now();
        job.setErrorMessage(truncate(error));
        job.setStatus(willRetry ? ScanStatus.PENDING : ScanStatus.FAILED);
        if (!willRetry) {
            job.setCompletedAt(now);
        }
        job.setUpdatedAt(now);
        return scanJobs.save(job);
    }

    private String truncate(String error) {
        if (error == null) {
            return "Unknown error";
        }
        return error.length() <= MAX_ERROR_LENGTH ? error : error.substring(0, MAX_ERROR_LENGTH);
    }
}
