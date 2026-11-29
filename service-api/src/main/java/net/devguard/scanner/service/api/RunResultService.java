package net.devguard.scanner.service.api;

import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Scan results looked up by Module A's {@code scanRunId}.
 *
 * Module A (and its web shell) knows a run id for every scan, from the moment
 * it is requested; this module's {@code scanId} only exists on the Module D
 * side. One run can have several attempts: the latest attempt is the one shown.
 */
public interface RunResultService {

    /** Latest attempt of every Module A run, newest run first. */
    List<RunSummary> listRuns();

    /** Latest attempt of one run; empty when this module never received it. */
    Optional<RunSummary> getRun(long scanRunId);

    /** Findings of the latest attempt (empty until it is TERMINATED). */
    List<ScanFacadeService.FindingDto> getRunFindings(long scanRunId);

    record RunSummary(
            long scanRunId,                     // Module A's run id, e.g. 12
            int attempt,                        // latest attempt received, e.g. 1
            String scanId,                      // this module's id, e.g. "scan-010"
            String image,                       // e.g. "nginx:latest"
            String scannerVersion,              // e.g. "Trivy 0.76.2" (null until completed)
            String scanDate,                    // ISO-8601 UTC
            String status,                      // PENDING | RUNNING | TERMINATED | FAILED
            String error,                       // failure reason when FAILED, else null
            int totalFindings,
            Map<String, Integer> severityCounts // CRITICAL, HIGH, MEDIUM, LOW, UNKNOWN
    ) {}
}
