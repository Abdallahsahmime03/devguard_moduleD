package net.devguard.scanner.service.impl;

import net.devguard.scanner.dal.api.ImageArchiveStore;
import net.devguard.scanner.dal.api.ScanProgressPublisher;
import net.devguard.scanner.dal.api.ScannerException;
import net.devguard.scanner.dal.api.VulnerabilityScannerPort;
import net.devguard.scanner.infra.DetectedVulnerability;
import net.devguard.scanner.infra.ScanJob;
import net.devguard.scanner.infra.ScanProgressEvent;
import net.devguard.scanner.infra.ScanReport;
import net.devguard.scanner.infra.ScanRunRequest;
import net.devguard.scanner.infra.ScanStatus;
import net.devguard.scanner.infra.ScanTarget;
import net.devguard.scanner.infra.Severity;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.support.DefaultListableBeanFactory;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Module A scan runs end to end, with fakes for Kafka, HTTP, disk and Trivy:
 * request -> EN ATTENTE -> download + SHA-256 -> EN COURS -> TERMINÉE / ÉCHOUÉE.
 */
class ModuleAScanRunTest {

    private static final byte[] ARCHIVE = "fake docker save tarball".getBytes(StandardCharsets.UTF_8);

    private ScanJobCrudService jobs;
    private final List<ScanProgressEvent> events = new ArrayList<>();
    private final Map<String, byte[]> disk = new HashMap<>();
    private final List<String> deleted = new ArrayList<>();
    private final List<ScanTarget> scanned = new ArrayList<>();
    private boolean scannerFails;
    private ScanRequestSinkImpl sink;

    @BeforeEach
    void setUp() {
        jobs = new ScanJobCrudService(new ScanWorkflowTest.InMemoryScanJobRepository());
        VulnerabilityCrudService vulns = new VulnerabilityCrudService(new ScanWorkflowTest.InMemoryVulnerabilityRepository());
        ScanResultWriter writer = new ScanResultWriter(jobs, vulns);

        ImageArchiveStore store = new ImageArchiveStore() {
            @Override
            public String store(String name, InputStream content) throws IOException {
                String path = "/archives/" + disk.size() + "-" + name;
                disk.put(path, content.readAllBytes());
                return path;
            }

            @Override
            public void delete(String path) {
                deleted.add(path);
            }
        };
        VulnerabilityScannerPort scanner = new VulnerabilityScannerPort() {
            @Override
            public ScanReport scan(String name, String tag) {
                throw new UnsupportedOperationException();
            }

            @Override
            public ScanReport scan(ScanTarget target) throws ScannerException {
                scanned.add(target);
                if (scannerFails) {
                    throw new ScannerException("trivy exploded");
                }
                return ScanReport.builder().imageName(target.getImageName()).imageTag(target.getImageTag())
                        .scanner("fake").scannerVersion("Fake 1").scannedAt(LocalDateTime.now())
                        .vulnerabilities(List.of(DetectedVulnerability.builder().cveId("CVE-1")
                                .severity(Severity.CRITICAL).packageName("openssl").packageVersion("1").build()))
                        .build();
            }
        };

        DefaultListableBeanFactory beans = new DefaultListableBeanFactory();
        beans.registerSingleton("publisher", (ScanProgressPublisher) events::add);

        ScanRunner runner = new ScanRunner(jobs, vulns, scanner, writer, List.of());
        setField(runner, "async", false);
        runner.setArchiveStore(store);
        runner.setArchiveFetcher(new RemoteArchiveFetcher(id -> new ByteArrayInputStream(ARCHIVE), store, writer));
        runner.setLifecycleListeners(List.of(new ModuleAProgressReporter(beans.getBeanProvider(ScanProgressPublisher.class))));
        sink = new ScanRequestSinkImpl(jobs, runner);
    }

    @Test
    void successfulRunReportsWaitingRunningCompleted() {
        sink.accept(request(12L, 1, sha256(ARCHIVE)));

        assertEquals(List.of("EN ATTENTE", "EN COURS", "TERMINÉE"), statuses());
        ScanProgressEvent done = events.get(2);
        assertEquals(12L, done.getScanRunId());
        assertEquals(1, done.getAttempt());
        ScanJob job = jobs.findByExternalRun(12L, 1).orElseThrow();
        assertEquals(ScanFacadeServiceImpl.toContractId(job.getId()), done.getScannerResultId());
        assertTrue(done.getMessage().startsWith("1 vulnerabilities: critical 1"), done.getMessage());
        assertEquals(ScanStatus.COMPLETED, job.getStatus());

        // the downloaded archive was scanned, then deleted
        assertEquals(1, scanned.size());
        assertEquals(job.getArchivePath(), scanned.get(0).getArchivePath());
        assertEquals("nginx", scanned.get(0).getImageName());
        assertEquals(List.of(job.getArchivePath()), deleted);
    }

    @Test
    void duplicateDeliveryIsHandledOnce() {
        sink.accept(request(12L, 1, sha256(ARCHIVE)));
        sink.accept(request(12L, 1, sha256(ARCHIVE)));

        assertEquals(1, jobs.count());
        assertEquals(1, scanned.size());
        assertEquals(3, events.size());

        // the next attempt of the same run is a new request
        sink.accept(request(12L, 2, sha256(ARCHIVE)));
        assertEquals(2, jobs.count());
    }

    @Test
    void digestMismatchFailsWithoutScanningAndWithoutInternalRetry() {
        sink.accept(request(13L, 1, "sha256:" + "0".repeat(64)));

        assertEquals(List.of("EN ATTENTE", "EN COURS", "ÉCHOUÉE"), statuses());
        assertTrue(events.get(2).getMessage().contains("digest mismatch"), events.get(2).getMessage());
        assertNull(events.get(2).getScannerResultId());
        assertTrue(scanned.isEmpty());
        assertEquals(1, deleted.size());

        ScanJob job = jobs.findByExternalRun(13L, 1).orElseThrow();
        assertEquals(ScanStatus.FAILED, job.getStatus());
        assertEquals(1, job.getAttempts()); // Module A owns retries
    }

    @Test
    void scannerFailureIsReportedOnce() {
        scannerFails = true;
        sink.accept(request(14L, 3, sha256(ARCHIVE).toUpperCase()));

        assertEquals(List.of("EN ATTENTE", "EN COURS", "ÉCHOUÉE"), statuses());
        assertEquals(3, events.get(2).getAttempt());
        assertTrue(events.get(2).getMessage().contains("trivy exploded"));
    }

    private List<String> statuses() {
        return events.stream().map(ScanProgressEvent::getStatus).toList();
    }

    private static ScanRunRequest request(Long runId, int attempt, String digest) {
        return ScanRunRequest.builder().scanRunId(runId).imageId(4L).imageName("nginx").imageTag("latest")
                .artifactFileName("nginx.tar").artifactSizeBytes((long) ARCHIVE.length)
                .artifactDigest(digest).attempt(attempt).schemaVersion("1.0")
                .requestTime("2026-11-26T10:00:00Z").build();
    }

    private static String sha256(byte[] data) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static void setField(Object target, String name, Object value) {
        try {
            var field = target.getClass().getDeclaredField(name);
            field.setAccessible(true);
            field.set(target, value);
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException(e);
        }
    }
}
