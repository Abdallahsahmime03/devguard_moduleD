package net.devguard.scanner.service.api;

import net.devguard.scanner.infra.ScanJob;
import net.devguard.scanner.infra.ScanSummary;
import net.devguard.scanner.infra.Severity;
import net.devguard.scanner.infra.SubmitScanRequest;
import net.devguard.scanner.infra.Vulnerability;

import java.io.IOException;
import java.io.InputStream;
import java.util.List;
import java.util.Optional;

/**
 * The single facade (apex) of Module D, Pyramid Architecture section 8.4.
 *
 * Every entry point of the module (the REST controllers, and any future gRPC
 * endpoint or in-process caller from another module) goes through this
 * interface. The implementation only delegates to the internal services
 * ({@link ScanService}, {@link ScanFacadeService}, {@link ArchiveScanService}),
 * which hold the business logic.
 *
 * Kafka scan requests from Module A enter through the messaging adapter and
 * the {@code ScanRequestSink} port instead, because a DAL adapter may not
 * depend on the service layer.
 */
public interface ScanModule {

    // ---- scan submission ---------------------------------------------------

    /** Registry or local image scan (JSON request). */
    ScanJob submitScan(SubmitScanRequest request);

    /** Scan of an uploaded {@code docker save} archive. */
    ScanJob submitArchiveScan(String fileName, InputStream content, String imageName, String imageTag,
                              String projectId, Integer maxRetries) throws IOException;

    // ---- scan jobs and results (internal ids) ------------------------------

    Optional<ScanJob> getScan(Long scanId);

    List<ScanJob> listScans();

    List<ScanJob> listScansByProject(String projectId);

    List<Vulnerability> listVulnerabilities(Long scanId, Severity severity);

    ScanSummary getSummary(Long scanId);

    long count();

    // ---- published results (string ids such as scan-007) -------------------

    List<ScanFacadeService.ScanSummary> listScanSummaries();

    Optional<ScanFacadeService.ScanSummary> getScanSummary(String scanId);

    List<ScanFacadeService.FindingDto> getFindings(String scanId);

    // ---- results by Module A run id ----------------------------------------

    List<RunResultService.RunSummary> listRuns();

    Optional<RunResultService.RunSummary> getRun(long scanRunId);

    List<ScanFacadeService.FindingDto> getRunFindings(long scanRunId);
}
