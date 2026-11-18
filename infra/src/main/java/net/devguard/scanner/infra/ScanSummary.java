package net.devguard.scanner.infra;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;

/**
 * Aggregated view of a scan: state, attempts and vulnerabilities per severity.
 */
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class ScanSummary {

    private Long scanId;
    private String imageReference;
    private ScanStatus status;
    private int attempts;
    private LocalDateTime startedAt;
    private LocalDateTime completedAt;

    private int totalVulnerabilities;
    private Map<Severity, Integer> bySeverity;

    /**
     * Builds the summary of a scan from its stored vulnerabilities.
     */
    public static ScanSummary of(ScanJob job, List<Vulnerability> vulnerabilities) {
        Map<Severity, Integer> counts = new EnumMap<>(Severity.class);
        for (Severity s : Severity.values()) {
            counts.put(s, 0);
        }
        for (Vulnerability v : vulnerabilities) {
            Severity s = v.getSeverity() == null ? Severity.UNKNOWN : v.getSeverity();
            counts.merge(s, 1, Integer::sum);
        }
        return ScanSummary.builder()
                .scanId(job.getId())
                .imageReference(job.getImageReference())
                .status(job.getStatus())
                .attempts(job.getAttempts())
                .startedAt(job.getStartedAt())
                .completedAt(job.getCompletedAt())
                .totalVulnerabilities(vulnerabilities.size())
                .bySeverity(counts)
                .build();
    }
}
