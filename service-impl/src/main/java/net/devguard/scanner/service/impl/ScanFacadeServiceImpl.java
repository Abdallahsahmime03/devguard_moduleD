package net.devguard.scanner.service.impl;

import lombok.RequiredArgsConstructor;
import net.devguard.scanner.infra.ScanJob;
import net.devguard.scanner.infra.ScanStatus;
import net.devguard.scanner.infra.Vulnerability;
import net.devguard.scanner.service.api.ScanFacadeService;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.temporal.ChronoUnit;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Maps Module D's stored scans onto the analysis contract
 * ({@code CLAIR_CONTRACT.md}). Read-only: it never changes a scan.
 */
@Service
@RequiredArgsConstructor
public class ScanFacadeServiceImpl implements ScanFacadeService {

    /** Contract status of a finished scan. */
    static final String TERMINATED = "TERMINATED";

    private static final Pattern SCAN_ID = Pattern.compile("^(?:scan-)?0*(\\d{1,18})$", Pattern.CASE_INSENSITIVE);
    private static final int MAX_DESCRIPTION_LENGTH = 500;

    private final ScanJobCrudService scanJobs;
    private final VulnerabilityCrudService vulnerabilities;

    /** {@code 7 -> "scan-007"}, {@code 1234 -> "scan-1234"}. */
    public static String toContractId(Long id) {
        return String.format("scan-%03d", id);
    }

    /** Accepts {@code scan-007}, {@code scan-7} or {@code 7}; empty otherwise. */
    static Optional<Long> fromContractId(String scanId) {
        if (scanId == null) {
            return Optional.empty();
        }
        Matcher m = SCAN_ID.matcher(scanId.trim());
        return m.matches() ? Optional.of(Long.parseLong(m.group(1))) : Optional.empty();
    }

    @Override
    public List<ScanSummary> listScanSummaries() {
        return scanJobs.findAll().stream()
                .sorted(Comparator.comparing(ScanJob::getId, Comparator.nullsLast(Comparator.reverseOrder())))
                .map(this::toSummary)
                .toList();
    }

    @Override
    public Optional<ScanSummary> getScanSummary(String scanId) {
        return fromContractId(scanId)
                .flatMap(scanJobs::findById)
                .map(this::toSummary);
    }

    @Override
    public List<FindingDto> getFindings(String scanId) {
        return fromContractId(scanId)
                .filter(scanJobs::existsById)
                .map(id -> vulnerabilities.findByScanId(id).stream().map(this::toFinding).toList())
                .orElse(List.of());
    }

    private ScanSummary toSummary(ScanJob job) {
        return new ScanSummary(
                toContractId(job.getId()),
                job.getImageReference(),
                job.getScannerVersion(),
                toIsoUtc(firstNonNull(job.getCompletedAt(), job.getStartedAt(), job.getCreatedAt())),
                toContractStatus(job.getStatus()));
    }

    private FindingDto toFinding(Vulnerability v) {
        return findingOf(v);
    }

    static FindingDto findingOf(Vulnerability v) {
        return new FindingDto(
                v.getCveId(),
                v.getPackageName(),
                v.getPackageVersion(),
                v.getFixedInVersion(),
                v.getSeverity() == null ? "UNKNOWN" : v.getSeverity().name(),
                firstSentence(v.getDescription()),
                v.getLayerOrSource());
    }

    static String toContractStatus(ScanStatus status) {
        if (status == null) {
            return "UNKNOWN";
        }
        return status == ScanStatus.COMPLETED ? TERMINATED : status.name();
    }

    /** Stored timestamps are local server time; the contract wants UTC with a {@code Z}. */
    static String toIsoUtc(LocalDateTime time) {
        if (time == null) {
            return null;
        }
        return time.atZone(ZoneId.systemDefault()).toInstant().truncatedTo(ChronoUnit.SECONDS).toString();
    }

    /** The contract asks for one sentence; scanners often return whole paragraphs. */
    static String firstSentence(String description) {
        if (description == null || description.isBlank()) {
            return null;
        }
        String text = description.replaceAll("\\s+", " ").trim();
        int end = text.indexOf(". ");
        if (end > 0) {
            text = text.substring(0, end + 1);
        }
        return text.length() <= MAX_DESCRIPTION_LENGTH ? text : text.substring(0, MAX_DESCRIPTION_LENGTH - 3) + "...";
    }

    @SafeVarargs
    private static <T> T firstNonNull(T... values) {
        for (T value : values) {
            if (value != null) {
                return value;
            }
        }
        return null;
    }
}
