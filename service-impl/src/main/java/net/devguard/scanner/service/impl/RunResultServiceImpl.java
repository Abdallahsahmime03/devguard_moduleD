package net.devguard.scanner.service.impl;

import lombok.RequiredArgsConstructor;
import net.devguard.scanner.infra.ScanJob;
import net.devguard.scanner.infra.ScanStatus;
import net.devguard.scanner.infra.Severity;
import net.devguard.scanner.infra.Vulnerability;
import net.devguard.scanner.service.api.RunResultService;
import net.devguard.scanner.service.api.ScanFacadeService.FindingDto;
import org.springframework.stereotype.Service;

import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;
import java.util.stream.Collectors;

/**
 * Results by Module A run: picks the latest attempt of each run and reuses the
 * mapping rules of the published result contract (ids, UTC dates, statuses).
 */
@Service
@RequiredArgsConstructor
public class RunResultServiceImpl implements RunResultService {

    private final ScanJobCrudService scanJobs;
    private final VulnerabilityCrudService vulnerabilities;

    @Override
    public List<RunSummary> listRuns() {
        return latestAttempts().values().stream()
                .sorted(Comparator.comparing(ScanJob::getExternalRunId).reversed())
                .map(this::toRunSummary)
                .toList();
    }

    @Override
    public Optional<RunSummary> getRun(long scanRunId) {
        return latestAttempt(scanRunId).map(this::toRunSummary);
    }

    @Override
    public List<FindingDto> getRunFindings(long scanRunId) {
        return latestAttempt(scanRunId)
                .filter(job -> job.getStatus() == ScanStatus.COMPLETED)
                .map(job -> vulnerabilities.findByScanId(job.getId()).stream()
                        .map(ScanFacadeServiceImpl::findingOf).toList())
                .orElse(List.of());
    }

    private Map<Long, ScanJob> latestAttempts() {
        return scanJobs.findAll().stream()
                .filter(job -> job.getExternalRunId() != null)
                .collect(Collectors.toMap(ScanJob::getExternalRunId, Function.identity(),
                        (a, b) -> attemptOf(a) >= attemptOf(b) ? a : b));
    }

    private Optional<ScanJob> latestAttempt(long scanRunId) {
        return Optional.ofNullable(latestAttempts().get(scanRunId));
    }

    private static int attemptOf(ScanJob job) {
        return job.getExternalAttempt() == null ? 0 : job.getExternalAttempt();
    }

    private RunSummary toRunSummary(ScanJob job) {
        Map<String, Integer> counts = new LinkedHashMap<>();
        for (Severity s : Severity.values()) {
            counts.put(s.name(), 0);
        }
        int total = 0;
        if (job.getStatus() == ScanStatus.COMPLETED) {
            List<Vulnerability> found = vulnerabilities.findByScanId(job.getId());
            total = found.size();
            for (Vulnerability v : found) {
                counts.merge(v.getSeverity() == null ? "UNKNOWN" : v.getSeverity().name(), 1, Integer::sum);
            }
        }
        return new RunSummary(
                job.getExternalRunId(),
                attemptOf(job),
                ScanFacadeServiceImpl.toContractId(job.getId()),
                job.getImageReference(),
                job.getScannerVersion(),
                ScanFacadeServiceImpl.toIsoUtc(job.getCompletedAt() != null ? job.getCompletedAt()
                        : job.getStartedAt() != null ? job.getStartedAt() : job.getCreatedAt()),
                ScanFacadeServiceImpl.toContractStatus(job.getStatus()),
                job.getStatus() == ScanStatus.FAILED ? job.getErrorMessage() : null,
                total,
                counts);
    }
}
