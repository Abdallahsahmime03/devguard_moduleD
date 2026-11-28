package net.devguard.scanner.service.impl;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import net.devguard.scanner.dal.api.ScanProgressPublisher;
import net.devguard.scanner.infra.ScanJob;
import net.devguard.scanner.infra.ScanProgressEvent;
import net.devguard.scanner.infra.ScanSummary;
import net.devguard.scanner.infra.Severity;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Map;

/**
 * Reports the progress of Module A scan runs, one event per real state change:
 *
 * <pre>
 * accepted  -> EN ATTENTE   (acknowledges the request right away)
 * running   -> EN COURS
 * completed -> TERMINÉE     with scannerResultId = scan-007
 * failed    -> ÉCHOUÉE      with the technical error (Module A decides the retry)
 * </pre>
 *
 * Scans started through REST have no Module A run and are not reported.
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class ModuleAProgressReporter implements ScanLifecycleListener {

    private static final int MAX_MESSAGE_LENGTH = 2000;

    private final ObjectProvider<ScanProgressPublisher> publisher;

    @Override
    public void onAccepted(ScanJob job) {
        send(job, ScanProgressEvent.WAITING, "scan request accepted, queued", null);
    }

    @Override
    public void onRunning(ScanJob job) {
        send(job, ScanProgressEvent.RUNNING, "scan started", null);
    }

    @Override
    public void onCompleted(ScanJob job, ScanSummary summary) {
        send(job, ScanProgressEvent.COMPLETED, describe(summary), ScanFacadeServiceImpl.toContractId(job.getId()));
    }

    @Override
    public void onFailed(ScanJob job, String error, boolean willRetry) {
        if (!willRetry) {
            send(job, ScanProgressEvent.FAILED, truncate(error), null);
        }
    }

    private void send(ScanJob job, String status, String message, String resultId) {
        if (job.getExternalRunId() == null) {
            return;
        }
        ScanProgressPublisher target = publisher.getIfAvailable();
        if (target == null) {
            log.debug("Messaging disabled: progress {} of run {} not sent", status, job.getExternalRunId());
            return;
        }
        target.publish(ScanProgressEvent.builder()
                .scanRunId(job.getExternalRunId())
                .attempt(job.getExternalAttempt())
                .status(status)
                .message(message)
                .scannerResultId(resultId)
                .reportedAt(Instant.now().truncatedTo(ChronoUnit.SECONDS).toString())
                .build());
    }

    /** e.g. "84 vulnerabilities: critical 1, high 32, medium 40, low 10, unknown 1" */
    static String describe(ScanSummary summary) {
        Map<Severity, Integer> c = summary.getBySeverity();
        return summary.getTotalVulnerabilities() + " vulnerabilities: critical " + c.getOrDefault(Severity.CRITICAL, 0)
                + ", high " + c.getOrDefault(Severity.HIGH, 0)
                + ", medium " + c.getOrDefault(Severity.MEDIUM, 0)
                + ", low " + c.getOrDefault(Severity.LOW, 0)
                + ", unknown " + c.getOrDefault(Severity.UNKNOWN, 0);
    }

    private static String truncate(String text) {
        if (text == null) {
            return "scan failed";
        }
        return text.length() <= MAX_MESSAGE_LENGTH ? text : text.substring(0, MAX_MESSAGE_LENGTH);
    }
}
