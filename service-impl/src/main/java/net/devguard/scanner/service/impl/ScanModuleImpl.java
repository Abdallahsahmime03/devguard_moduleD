package net.devguard.scanner.service.impl;

import lombok.RequiredArgsConstructor;
import net.devguard.scanner.infra.ScanJob;
import net.devguard.scanner.infra.ScanSummary;
import net.devguard.scanner.infra.Severity;
import net.devguard.scanner.infra.SubmitScanRequest;
import net.devguard.scanner.infra.Vulnerability;
import net.devguard.scanner.service.api.ArchiveScanService;
import net.devguard.scanner.service.api.RunResultService;
import net.devguard.scanner.service.api.ScanFacadeService;
import net.devguard.scanner.service.api.ScanModule;
import net.devguard.scanner.service.api.ScanService;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.io.InputStream;
import java.util.List;
import java.util.Optional;

/**
 * Module facade: delegation only, no business logic (Pyramid section 8.4).
 */
@Service
@RequiredArgsConstructor
public class ScanModuleImpl implements ScanModule {

    private final ScanService scanService;
    private final ScanFacadeService resultService;
    private final ArchiveScanService archiveScanService;
    private final RunResultService runResultService;

    @Override
    public ScanJob submitScan(SubmitScanRequest request) {
        return scanService.submitScan(request);
    }

    @Override
    public ScanJob submitArchiveScan(String fileName, InputStream content, String imageName, String imageTag,
                                     String projectId, Integer maxRetries) throws IOException {
        return archiveScanService.submitArchiveScan(fileName, content, imageName, imageTag, projectId, maxRetries);
    }

    @Override
    public Optional<ScanJob> getScan(Long scanId) {
        return scanService.getScan(scanId);
    }

    @Override
    public List<ScanJob> listScans() {
        return scanService.listScans();
    }

    @Override
    public List<ScanJob> listScansByProject(String projectId) {
        return scanService.listScansByProject(projectId);
    }

    @Override
    public List<Vulnerability> listVulnerabilities(Long scanId, Severity severity) {
        return scanService.listVulnerabilities(scanId, severity);
    }

    @Override
    public ScanSummary getSummary(Long scanId) {
        return scanService.getSummary(scanId);
    }

    @Override
    public long count() {
        return scanService.count();
    }

    @Override
    public List<ScanFacadeService.ScanSummary> listScanSummaries() {
        return resultService.listScanSummaries();
    }

    @Override
    public Optional<ScanFacadeService.ScanSummary> getScanSummary(String scanId) {
        return resultService.getScanSummary(scanId);
    }

    @Override
    public List<ScanFacadeService.FindingDto> getFindings(String scanId) {
        return resultService.getFindings(scanId);
    }

    @Override
    public List<RunResultService.RunSummary> listRuns() {
        return runResultService.listRuns();
    }

    @Override
    public Optional<RunResultService.RunSummary> getRun(long scanRunId) {
        return runResultService.getRun(scanRunId);
    }

    @Override
    public List<ScanFacadeService.FindingDto> getRunFindings(long scanRunId) {
        return runResultService.getRunFindings(scanRunId);
    }
}
