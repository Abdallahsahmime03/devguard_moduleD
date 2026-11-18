package net.devguard.scanner.service.impl;

import jakarta.annotation.PreDestroy;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import net.devguard.scanner.dal.api.ScanJobRepository;
import net.devguard.scanner.dal.api.ScanResultPublisher;
import net.devguard.scanner.dal.api.VulnerabilityRepository;
import net.devguard.scanner.dal.api.VulnerabilityScannerPort;
import net.devguard.scanner.infra.ScanJob;
import net.devguard.scanner.infra.ScanReport;
import net.devguard.scanner.infra.ScanSummary;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Optional;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Executes one scan attempt:
 *
 * <pre>PENDING -> RUNNING -> COMPLETED</pre>
 * or, on a technical failure,
 *
 * <pre>PENDING -> RUNNING -> PENDING (retry) ... | FAILED</pre>
 *
 * Retries follow the module rule: while {@code attempts <= maxRetries} a new
 * attempt is scheduled, otherwise the execution is marked FAILED. The remote
 * scanner is called outside any transaction; state changes go through
 * {@link ScanResultWriter}.
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class ScanRunner {

    private final ScanJobRepository scanJobs;
    private final VulnerabilityRepository vulnerabilities;
    private final VulnerabilityScannerPort scanner;
    private final ScanResultWriter writer;

    /**
     * Result publishers are optional: with messaging disabled the list is
     * empty and no publication happens.
     */
    private final List<ScanResultPublisher> resultPublishers;

    /** Runs scans off the request thread; disabled in deterministic tests. */
    @Value("${devguard.scan.async:true}")
    private boolean async;

    private final ExecutorService executor = Executors.newSingleThreadExecutor(r -> {
        Thread thread = new Thread(r, "devguard-scan-runner");
        thread.setDaemon(true);
        return thread;
    });

    /** Queues (or directly runs) the execution of a PENDING scan. */
    public void schedule(Long scanId) {
        if (async) {
            executor.execute(() -> run(scanId));
        } else {
            run(scanId);
        }
    }

    /** One execution attempt of a scan. Safe to call for any scan id. */
    public void run(Long scanId) {
        Optional<ScanJob> started = writer.markRunning(scanId);
        if (started.isEmpty()) {
            log.debug("Scan {} is not runnable, skipping", scanId);
            return;
        }
        ScanJob job = started.get();
        log.info("Scan {} RUNNING: {} (attempt {}/{})",
                job.getId(), job.getImageReference(), job.getAttempts(), job.getMaxRetries() + 1);

        try {
            ScanReport report = scanner.scan(job.getImageName(), job.getImageTag());
            ScanJob completed = writer.complete(scanId, report);
            ScanSummary summary = ScanSummary.of(completed, vulnerabilities.findByScanId(scanId));
            log.info("Scan {} COMPLETED with {} vulnerabilities (critical={}, high={}, medium={}, low={})",
                    completed.getId(), summary.getTotalVulnerabilities(),
                    summary.getBySeverity().get(net.devguard.scanner.infra.Severity.CRITICAL),
                    summary.getBySeverity().get(net.devguard.scanner.infra.Severity.HIGH),
                    summary.getBySeverity().get(net.devguard.scanner.infra.Severity.MEDIUM),
                    summary.getBySeverity().get(net.devguard.scanner.infra.Severity.LOW));
            publish(completed, summary);
        } catch (Exception e) {
            handleFailure(scanId, job, e);
        }
    }

    private void handleFailure(Long scanId, ScanJob job, Exception error) {
        boolean willRetry = job.getAttempts() <= (job.getMaxRetries() == null ? 0 : job.getMaxRetries());
        String message = "Attempt " + job.getAttempts() + " failed: " + error.getMessage();
        ScanJob updated = writer.markFailed(scanId, message, willRetry);

        if (willRetry) {
            log.warn("Scan {} will be retried ({}/{}): {}",
                    scanId, job.getAttempts(), job.getMaxRetries(), error.getMessage());
            schedule(scanId);
        } else {
            log.error("Scan {} FAILED after {} attempts: {}",
                    scanId, updated.getAttempts(), error.getMessage(), error);
        }
    }

    private void publish(ScanJob job, ScanSummary summary) {
        for (ScanResultPublisher publisher : resultPublishers) {
            try {
                publisher.publishScanCompleted(job, summary);
            } catch (Exception e) {
                // A publication problem never invalidates a stored result.
                log.warn("Publishing result of scan {} failed: {}", job.getId(), e.getMessage());
            }
        }
    }

    @PreDestroy
    public void shutdown() {
        executor.shutdown();
    }
}
