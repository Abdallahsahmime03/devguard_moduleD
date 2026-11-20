package net.devguard.scanner.service.api;

import net.devguard.scanner.infra.ScanJob;
import net.devguard.scanner.infra.ScanSummary;
import net.devguard.scanner.infra.Severity;
import net.devguard.scanner.infra.SubmitScanRequest;
import net.devguard.scanner.infra.Vulnerability;

import java.util.List;
import java.util.Optional;

/**
 * Published facade of Module D - Container Security and Vulnerability Scanning.
 *
 * Responsible for receiving scan requests, executing them through the
 * scanner (Trivy), keeping the attempt lifecycle and exposing the stored
 * results with their severity classification.
 */
public interface ScanService {

    /**
     * Accepts a scan request, stores it as PENDING and schedules its execution.
     */
    ScanJob submitScan(SubmitScanRequest request);

    Optional<ScanJob> getScan(Long scanId);

    List<ScanJob> listScans();

    List<ScanJob> listScansByProject(String projectId);

    /**
     * Vulnerabilities detected by a scan, optionally filtered by severity.
     */
    List<Vulnerability> listVulnerabilities(Long scanId, Severity severity);

    /**
     * Counts per severity for one scan.
     *
     * @throws IllegalArgumentException when the scan does not exist
     */
    ScanSummary getSummary(Long scanId);

    long count();
}
