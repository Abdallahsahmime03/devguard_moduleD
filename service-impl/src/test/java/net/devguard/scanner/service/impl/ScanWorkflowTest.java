package net.devguard.scanner.service.impl;

import net.devguard.scanner.dal.api.ScanJobRepository;
import net.devguard.scanner.dal.api.VulnerabilityRepository;
import net.devguard.scanner.infra.ScanJob;
import net.devguard.scanner.infra.Severity;
import net.devguard.scanner.infra.SubmitScanRequest;
import net.devguard.scanner.infra.Vulnerability;
import net.devguard.scanner.service.api.ScanService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Behaviour of the scan workflow: submission, execution, retry policy and
 * result consultation. Uses in-memory adapters, no Spring context.
 */
class ScanWorkflowTest {

    private InMemoryScanJobRepository scanJobs;
    private InMemoryVulnerabilityRepository vulnerabilities;
    private FakeScanner scanner;
    private ScanService service;

    @BeforeEach
    void setUp() {
        scanJobs = new InMemoryScanJobRepository();
        vulnerabilities = new InMemoryVulnerabilityRepository();
        scanner = new FakeScanner();
        service = newService(scanner);
    }

    private ScanService newService(FakeScanner scanner) {
        ScanResultWriter writer = new ScanResultWriter(scanJobs, vulnerabilities);
        ScanRunner runner = new ScanRunner(scanJobs, vulnerabilities, scanner, writer, List.of());
        setAsync(runner, false);
        return new ScanServiceImpl(scanJobs, vulnerabilities, runner);
    }

    @Test
    void submittedScanIsExecutedAndStoresResults() {
        ScanJob job = service.submitScan(request("nginx", "latest", 1));
        assertNotNull(job.getId());

        ScanJob stored = service.getScan(job.getId()).orElseThrow();
        assertEquals(net.devguard.scanner.infra.ScanStatus.COMPLETED, stored.getStatus());
        assertEquals(1, stored.getAttempts());
        assertNull(stored.getErrorMessage());
        assertNotNull(stored.getStartedAt());
        assertNotNull(stored.getCompletedAt());

        // FakeScanner reports one critical and one medium vulnerability
        assertEquals(2, service.listVulnerabilities(job.getId(), null).size());
        assertEquals(1, service.listVulnerabilities(job.getId(), Severity.CRITICAL).size());
        assertEquals(0, service.listVulnerabilities(job.getId(), Severity.HIGH).size());
        assertEquals(1, service.listVulnerabilities(job.getId(), Severity.MEDIUM).size());

        var summary = service.getSummary(job.getId());
        assertEquals(2, summary.getTotalVulnerabilities());
        assertEquals(1, summary.getBySeverity().get(Severity.CRITICAL));
        assertEquals(1, summary.getAttempts());
    }

    @Test
    void transientFailureIsRetriedUntilSuccess() {
        scanner.failuresRemaining = 1; // first attempt fails, second succeeds
        ScanJob job = service.submitScan(request("nginx", "latest", 2));

        ScanJob stored = service.getScan(job.getId()).orElseThrow();
        assertEquals(net.devguard.scanner.infra.ScanStatus.COMPLETED, stored.getStatus());
        assertEquals(2, stored.getAttempts());
        assertNull(stored.getErrorMessage());
    }

    @Test
    void retriesExhaustedMarksScanFailed() {
        scanner.failuresRemaining = Integer.MAX_VALUE;
        ScanJob job = service.submitScan(request("nginx", "latest", 1));

        ScanJob stored = service.getScan(job.getId()).orElseThrow();
        assertEquals(net.devguard.scanner.infra.ScanStatus.FAILED, stored.getStatus());
        assertEquals(2, stored.getAttempts()); // 1 initial attempt + 1 retry
        assertNotNull(stored.getErrorMessage());
        assertTrue(stored.getErrorMessage().contains("Attempt 2"));
        assertEquals(0, service.listVulnerabilities(job.getId(), null).size());
    }

    @Test
    void withoutRetriesFirstFailureEndsTheScan() {
        scanner.failuresRemaining = Integer.MAX_VALUE;
        ScanJob job = service.submitScan(request("nginx", "latest", 0));

        ScanJob stored = service.getScan(job.getId()).orElseThrow();
        assertEquals(net.devguard.scanner.infra.ScanStatus.FAILED, stored.getStatus());
        assertEquals(1, stored.getAttempts());
    }

    @Test
    void submissionRejectsMissingImage() {
        assertThrows(IllegalArgumentException.class, () ->
                service.submitScan(SubmitScanRequest.builder().projectId("p").build()));
    }

    @Test
    void submissionAppliesDefaults() {
        ScanJob job = service.submitScan(SubmitScanRequest.builder()
                .projectId("  ")
                .imageName("redis")
                .build());

        ScanJob stored = service.getScan(job.getId()).orElseThrow();
        assertEquals("default", stored.getProjectId());
        assertEquals("latest", stored.getImageTag());
        assertEquals(1, stored.getMaxRetries());
        assertTrue(stored.getImageReference().endsWith(":latest"));
    }

    @Test
    void scansCanBeListedByProject() {
        service.submitScan(request("nginx", "latest", 0));
        ScanJob other = service.submitScan(SubmitScanRequest.builder()
                .projectId("other-project").imageName("redis").maxRetries(0).build());

        assertEquals(1, service.listScansByProject("other-project").size());
        assertEquals(2, service.listScans().size());
        assertEquals(2, service.count());
        assertNotNull(other.getId());
    }

    private SubmitScanRequest request(String image, String tag, int maxRetries) {
        return SubmitScanRequest.builder()
                .projectId("project-1")
                .imageName(image)
                .imageTag(tag)
                .maxRetries(maxRetries)
                .build();
    }

    private static void setAsync(ScanRunner runner, boolean async) {
        try {
            var field = ScanRunner.class.getDeclaredField("async");
            field.setAccessible(true);
            field.set(runner, async);
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException(e);
        }
    }

    // ---- in-memory adapters -------------------------------------------------

    static final class FakeScanner implements net.devguard.scanner.dal.api.VulnerabilityScannerPort {
        int failuresRemaining = 0;

        @Override
        public net.devguard.scanner.infra.ScanReport scan(String imageName, String imageTag)
                throws net.devguard.scanner.dal.api.ScannerException {
            if (failuresRemaining > 0) {
                failuresRemaining--;
                throw new net.devguard.scanner.dal.api.ScannerException("scanner unavailable");
            }
            return net.devguard.scanner.infra.ScanReport.builder()
                    .imageName(imageName)
                    .imageTag(imageTag)
                    .scanner("fake")
                    .scannedAt(java.time.LocalDateTime.now())
                    .vulnerabilities(List.of(
                            net.devguard.scanner.infra.DetectedVulnerability.builder()
                                    .cveId("CVE-2024-0001").severity(Severity.CRITICAL)
                                    .packageName("openssl").packageVersion("1.1.1").build(),
                            net.devguard.scanner.infra.DetectedVulnerability.builder()
                                    .cveId("CVE-2024-0002").severity(Severity.MEDIUM)
                                    .packageName("zlib").packageVersion("1.2.11").build()))
                    .build();
        }
    }

    static final class InMemoryScanJobRepository implements ScanJobRepository {
        private final AtomicLong sequence = new AtomicLong();
        private final List<ScanJob> store = new ArrayList<>();

        @Override
        public synchronized ScanJob save(ScanJob job) {
            if (job.getId() == null) {
                job = copy(job);
                job.setId(sequence.incrementAndGet());
                store.add(job);
                return copy(job);
            }
            for (int i = 0; i < store.size(); i++) {
                if (store.get(i).getId().equals(job.getId())) {
                    store.set(i, copy(job));
                    return copy(job);
                }
            }
            store.add(copy(job));
            return copy(job);
        }

        @Override
        public synchronized Optional<ScanJob> findById(Long id) {
            return store.stream().filter(j -> j.getId().equals(id)).findFirst().map(this::copy);
        }

        @Override
        public synchronized List<ScanJob> findAll() {
            return store.stream().map(this::copy).toList();
        }

        @Override
        public synchronized List<ScanJob> findByProjectId(String projectId) {
            return store.stream().filter(j -> j.getProjectId().equals(projectId)).map(this::copy).toList();
        }

        @Override
        public synchronized List<ScanJob> findByStatus(net.devguard.scanner.infra.ScanStatus status) {
            return store.stream().filter(j -> j.getStatus() == status).map(this::copy).toList();
        }

        @Override
        public synchronized void deleteById(Long id) {
            store.removeIf(j -> j.getId().equals(id));
        }

        @Override
        public synchronized boolean existsById(Long id) {
            return store.stream().anyMatch(j -> j.getId().equals(id));
        }

        @Override
        public synchronized long count() {
            return store.size();
        }

        private ScanJob copy(ScanJob source) {
            return ScanJob.builder()
                    .id(source.getId())
                    .projectId(source.getProjectId())
                    .imageName(source.getImageName())
                    .imageTag(source.getImageTag())
                    .status(source.getStatus())
                    .attempts(source.getAttempts())
                    .maxRetries(source.getMaxRetries())
                    .errorMessage(source.getErrorMessage())
                    .createdAt(source.getCreatedAt())
                    .startedAt(source.getStartedAt())
                    .completedAt(source.getCompletedAt())
                    .updatedAt(source.getUpdatedAt())
                    .build();
        }
    }

    static final class InMemoryVulnerabilityRepository implements VulnerabilityRepository {
        private final AtomicLong sequence = new AtomicLong();
        private final List<Vulnerability> store = new ArrayList<>();

        @Override
        public synchronized Vulnerability save(Vulnerability vulnerability) {
            if (vulnerability.getId() == null) {
                Vulnerability created = copy(vulnerability);
                created.setId(sequence.incrementAndGet());
                store.add(created);
                return copy(created);
            }
            Long existingId = vulnerability.getId();
            store.removeIf(v -> v.getId().equals(existingId));
            store.add(copy(vulnerability));
            return copy(vulnerability);
        }

        @Override
        public synchronized List<Vulnerability> saveAll(Iterable<Vulnerability> vulnerabilities) {
            List<Vulnerability> saved = new ArrayList<>();
            for (Vulnerability v : vulnerabilities) {
                saved.add(save(v));
            }
            return saved;
        }

        @Override
        public synchronized List<Vulnerability> findByScanId(Long scanId) {
            return store.stream().filter(v -> v.getScanId().equals(scanId)).map(this::copy).toList();
        }

        @Override
        public synchronized void deleteByScanId(Long scanId) {
            store.removeIf(v -> v.getScanId().equals(scanId));
        }

        @Override
        public synchronized long countByScanId(Long scanId) {
            return store.stream().filter(v -> v.getScanId().equals(scanId)).count();
        }

        private Vulnerability copy(Vulnerability source) {
            return Vulnerability.builder()
                    .id(source.getId())
                    .scanId(source.getScanId())
                    .cveId(source.getCveId())
                    .severity(source.getSeverity())
                    .packageName(source.getPackageName())
                    .packageVersion(source.getPackageVersion())
                    .fixedInVersion(source.getFixedInVersion())
                    .description(source.getDescription())
                    .link(source.getLink())
                    .distribution(source.getDistribution())
                    .build();
        }
    }
}
