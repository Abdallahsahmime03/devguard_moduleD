package net.devguard.scanner.service.impl;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import net.devguard.scanner.infra.ImageSource;
import net.devguard.scanner.infra.ScanJob;
import net.devguard.scanner.infra.ScanStatus;
import net.devguard.scanner.infra.ScanSummary;
import net.devguard.scanner.infra.Severity;
import net.devguard.scanner.infra.SubmitScanRequest;
import net.devguard.scanner.infra.Vulnerability;
import net.devguard.scanner.service.api.ScanService;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;

/**
 * Business implementation of Module D's facade.
 *
 * Accepting a scan request only validates it, stores it as PENDING and hands
 * execution to {@link ScanRunner}; the remote scanner is never called while
 * a database transaction is open. Each state change is a single repository
 * operation, so no surrounding transaction is required here.
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class ScanServiceImpl implements ScanService {

    private static final int DEFAULT_MAX_RETRIES = 1;
    private static final int MAX_MAX_RETRIES = 10;

    private final ScanJobCrudService scanJobs;
    private final VulnerabilityCrudService vulnerabilities;
    private final ScanRunner scanRunner;

    @Override
    public ScanJob submitScan(SubmitScanRequest request) {
        if (request == null || request.getImageName() == null || request.getImageName().isBlank()) {
            throw new IllegalArgumentException("Image name is required");
        }
        String projectId = request.getProjectId() == null || request.getProjectId().isBlank()
                ? "default" : request.getProjectId().trim();
        String imageTag = request.getImageTag() == null || request.getImageTag().isBlank()
                ? "latest" : request.getImageTag().trim();
        int maxRetries = request.getMaxRetries() == null
                ? DEFAULT_MAX_RETRIES : Math.min(Math.max(request.getMaxRetries(), 0), MAX_MAX_RETRIES);

        ImageSource source = request.getImageSource() == null ? ImageSource.AUTO : request.getImageSource();
        if (source == ImageSource.ARCHIVE) {
            throw new IllegalArgumentException("Archive scans are submitted by uploading the file to /scans/archive");
        }

        LocalDateTime now = LocalDateTime.now();
        ScanJob job = ScanJob.builder()
                .projectId(projectId)
                .imageName(request.getImageName().trim())
                .imageTag(imageTag)
                .imageSource(source)
                .status(ScanStatus.PENDING)
                .attempts(0)
                .maxRetries(maxRetries)
                .createdAt(now)
                .updatedAt(now)
                .build();

        ScanJob created = scanJobs.save(job);
        log.info("Scan request accepted: id={}, image={}, source={}, maxRetries={}",
                created.getId(), created.getImageReference(), source, maxRetries);

        // Execution is out of the request thread when async is enabled; the
        // job is already committed because save() completed on its own.
        if (source == ImageSource.REGISTRY) {
            scanRunner.schedule(created.getId(), request.getRegistryUsername(), request.getRegistryPassword());
        } else {
            scanRunner.schedule(created.getId());
        }
        return created;
    }

    @Override
    public Optional<ScanJob> getScan(Long scanId) {
        return scanJobs.findById(scanId);
    }

    @Override
    public List<ScanJob> listScans() {
        return scanJobs.findAll();
    }

    @Override
    public List<ScanJob> listScansByProject(String projectId) {
        return scanJobs.findByProjectId(projectId);
    }

    @Override
    public List<Vulnerability> listVulnerabilities(Long scanId, Severity severity) {
        List<Vulnerability> found = vulnerabilities.findByScanId(scanId);
        if (severity == null) {
            return found;
        }
        return found.stream()
                .filter(v -> v.getSeverity() == severity)
                .toList();
    }

    @Override
    public ScanSummary getSummary(Long scanId) {
        ScanJob job = scanJobs.findById(scanId)
                .orElseThrow(() -> new IllegalArgumentException("Scan not found with id: " + scanId));
        return ScanSummary.of(job, vulnerabilities.findByScanId(scanId));
    }

    @Override
    public long count() {
        return scanJobs.count();
    }
}
