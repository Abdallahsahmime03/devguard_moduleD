package net.devguard.scanner.service.impl;

import jakarta.annotation.PreDestroy;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import net.devguard.scanner.dal.api.ImageArchiveStore;
import net.devguard.scanner.dal.api.ScanResultPublisher;
import net.devguard.scanner.dal.api.VulnerabilityScannerPort;
import net.devguard.scanner.infra.ImageSource;
import net.devguard.scanner.infra.ScanJob;
import net.devguard.scanner.infra.ScanReport;
import net.devguard.scanner.infra.ScanSummary;
import net.devguard.scanner.infra.ScanTarget;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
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

    private final ScanJobCrudService scanJobs;
    private final VulnerabilityCrudService vulnerabilities;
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

    /** Keep uploaded archives on disk after the scan (diagnostics); deleted by default. */
    @Value("${devguard.archive.keep-after-scan:false}")
    private boolean keepArchives;

    /** Optional: absent when no archive storage adapter is assembled. */
    private ImageArchiveStore archiveStore;

    /**
     * Private-registry credentials, held in memory only until the scan
     * reaches a final state (they are needed again for retries).
     */
    private final Map<Long, RegistryCredentials> credentials = new ConcurrentHashMap<>();

    private record RegistryCredentials(String username, String password) {
        @Override
        public String toString() {
            return "RegistryCredentials[username=" + username + "]";
        }
    }

    @Autowired(required = false)
    public void setArchiveStore(ImageArchiveStore archiveStore) {
        this.archiveStore = archiveStore;
    }

    /** Optional: downloads archives of Module A scan runs before scanning them. */
    private RemoteArchiveFetcher archiveFetcher;

    /** Optional observers of the scan lifecycle (e.g. Module A progress reporting). */
    private List<ScanLifecycleListener> lifecycleListeners = List.of();

    @Autowired(required = false)
    public void setArchiveFetcher(RemoteArchiveFetcher archiveFetcher) {
        this.archiveFetcher = archiveFetcher;
    }

    @Autowired(required = false)
    public void setLifecycleListeners(List<ScanLifecycleListener> lifecycleListeners) {
        this.lifecycleListeners = lifecycleListeners == null ? List.of() : List.copyOf(lifecycleListeners);
    }

    /** A new scan was stored and is about to be queued. */
    public void accepted(ScanJob job) {
        notifyListeners(job, l -> l.onAccepted(job));
    }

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

    /** Queues a registry scan that needs private-registry credentials. */
    public void schedule(Long scanId, String registryUsername, String registryPassword) {
        if (registryUsername != null && !registryUsername.isBlank()
                && registryPassword != null && !registryPassword.isEmpty()) {
            credentials.put(scanId, new RegistryCredentials(registryUsername.trim(), registryPassword));
        }
        schedule(scanId);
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
        notifyListeners(job, l -> l.onRunning(job));

        try {
            ScanJob ready = job;
            if (needsDownload(job)) {
                if (archiveFetcher == null) {
                    throw new IllegalStateException("No archive download adapter is assembled");
                }
                ready = archiveFetcher.fetch(job);
            }
            ScanReport report = scanner.scan(targetOf(ready));
            ScanJob completed = writer.complete(scanId, report);
            ScanSummary summary = ScanSummary.of(completed, vulnerabilities.findByScanId(scanId));
            log.info("Scan {} COMPLETED with {} vulnerabilities (critical={}, high={}, medium={}, low={})",
                    completed.getId(), summary.getTotalVulnerabilities(),
                    summary.getBySeverity().get(net.devguard.scanner.infra.Severity.CRITICAL),
                    summary.getBySeverity().get(net.devguard.scanner.infra.Severity.HIGH),
                    summary.getBySeverity().get(net.devguard.scanner.infra.Severity.MEDIUM),
                    summary.getBySeverity().get(net.devguard.scanner.infra.Severity.LOW));
            finish(completed);
            notifyListeners(completed, l -> l.onCompleted(completed, summary));
            publish(completed, summary);
        } catch (Exception e) {
            handleFailure(scanId, job, e);
        }
    }

    private void handleFailure(Long scanId, ScanJob job, Exception error) {
        boolean willRetry = job.getAttempts() <= (job.getMaxRetries() == null ? 0 : job.getMaxRetries());
        // Module A runs are numbered by Module A (each attempt is its own scan here).
        int attemptNo = job.getExternalAttempt() != null ? job.getExternalAttempt() : job.getAttempts();
        String message = "Attempt " + attemptNo + " failed: " + error.getMessage();
        ScanJob updated = writer.markFailed(scanId, message, willRetry);

        if (willRetry) {
            log.warn("Scan {} will be retried ({}/{}): {}",
                    scanId, job.getAttempts(), job.getMaxRetries(), error.getMessage());
            notifyListeners(updated, l -> l.onFailed(updated, message, true));
            schedule(scanId);
        } else {
            log.error("Scan {} FAILED after {} attempts: {}",
                    scanId, updated.getAttempts(), error.getMessage(), error);
            finish(updated);
            notifyListeners(updated, l -> l.onFailed(updated, message, false));
        }
    }

    /** Module A scan runs arrive without a file: the archive is downloaded on the first run. */
    private static boolean needsDownload(ScanJob job) {
        return job.getImageSource() == ImageSource.ARCHIVE
                && (job.getArchivePath() == null || job.getArchivePath().isBlank())
                && job.getExternalImageId() != null;
    }

    private void notifyListeners(ScanJob job, java.util.function.Consumer<ScanLifecycleListener> event) {
        for (ScanLifecycleListener listener : lifecycleListeners) {
            try {
                event.accept(listener);
            } catch (Exception e) {
                // An observer problem never changes the outcome of a scan.
                log.warn("Lifecycle listener {} failed for scan {}: {}",
                        listener.getClass().getSimpleName(), job.getId(), e.getMessage());
            }
        }
    }

    private ScanTarget targetOf(ScanJob job) {
        RegistryCredentials creds = credentials.get(job.getId());
        return ScanTarget.builder()
                .imageName(job.getImageName())
                .imageTag(job.getImageTag())
                .source(job.getImageSource() == null ? ImageSource.AUTO : job.getImageSource())
                .archivePath(job.getArchivePath())
                .registryUsername(creds == null ? null : creds.username())
                .registryPassword(creds == null ? null : creds.password())
                .build();
    }

    /** Final state reached: forget credentials and remove the uploaded archive. */
    private void finish(ScanJob job) {
        credentials.remove(job.getId());
        if (job.getImageSource() == ImageSource.ARCHIVE && job.getArchivePath() != null
                && archiveStore != null && !keepArchives) {
            archiveStore.delete(job.getArchivePath());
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
