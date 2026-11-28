package net.devguard.scanner.service.api;

import java.util.List;
import java.util.Optional;

/**
 * Published scan contract consumed by the {@code analysis} module
 * (see {@code CLAIR_CONTRACT.md}: {@code ScanFacadePort}).
 *
 * Method names, record names and record fields mirror the contract exactly,
 * so the analysis side can map them one-to-one onto its own
 * {@code ScanFacadePort} records - whether it calls this facade in-process or
 * through the {@code /contract/scans} REST endpoints.
 *
 * Contract rules honoured by the implementation:
 * <ul>
 *   <li>{@code scanId} is a string such as {@code scan-001};</li>
 *   <li>{@link #getScanSummary} returns {@link Optional#empty()} for an unknown scan;</li>
 *   <li>{@code severity} is upper-case: CRITICAL | HIGH | MEDIUM | LOW | UNKNOWN;</li>
 *   <li>{@code scanDate} is ISO-8601 UTC, e.g. {@code 2026-11-17T10:00:00Z};</li>
 *   <li>a finished scan reports status {@code TERMINATED}.</li>
 * </ul>
 */
public interface ScanFacadeService {

    /** Summaries of every scan, newest first (helps consumers discover scan ids). */
    List<ScanSummary> listScanSummaries();

    Optional<ScanSummary> getScanSummary(String scanId);

    /**
     * Findings of one scan, in the order the scanner reported them.
     * Empty for an unknown scan or a scan without findings.
     */
    List<FindingDto> getFindings(String scanId);

    record ScanSummary(
            String scanId,           // e.g. "scan-001"
            String image,            // e.g. "nginx:1.24"
            String scannerVersion,   // e.g. "Trivy 0.76.2"
            String scanDate,         // ISO-8601 UTC, e.g. "2026-11-17T10:00:00Z"
            String status            // PENDING | RUNNING | TERMINATED | FAILED
    ) {}

    record FindingDto(
            String cveId,              // e.g. "CVE-2023-44487"
            String packageName,        // e.g. "nginx"
            String installedVersion,   // e.g. "1.24.0"
            String fixedVersion,       // e.g. "1.25.3" (null when unknown)
            String severity,           // CRITICAL | HIGH | MEDIUM | LOW | UNKNOWN
            String scannerDescription, // scanner text (one sentence)
            String layerOrSource       // e.g. "layer:sha256:a1b2c3"
    ) {}
}
