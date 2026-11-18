package net.devguard.scanner.app;

import net.devguard.scanner.infra.ScanJob;
import net.devguard.scanner.infra.ScanStatus;
import net.devguard.scanner.infra.ScanSummary;
import net.devguard.scanner.infra.Severity;
import net.devguard.scanner.infra.SubmitScanRequest;
import net.devguard.scanner.service.api.ScanService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Assembly check: the selected adapters (JPA + offline scanner stub) are
 * wired and a scan runs end to end through the published facade.
 */
@SpringBootTest(properties = {
        "devguard.scan.async=false",
        "devguard.scanner.stub.delay-ms=0"
})
class DevGuardApplicationTest {

    @Autowired
    private ScanService scanService;

    @Test
    void assembledScanFlowPersistsThroughJpa() {
        ScanJob submitted = scanService.submitScan(SubmitScanRequest.builder()
                .projectId("wiring-project")
                .imageName("nginx")
                .imageTag("latest")
                .maxRetries(1)
                .build());
        assertNotNull(submitted.getId());

        ScanJob stored = scanService.getScan(submitted.getId()).orElseThrow();
        assertEquals(ScanStatus.COMPLETED, stored.getStatus());
        assertEquals(1, stored.getAttempts());
        assertNull(stored.getErrorMessage());

        // Results are queryable after the scan: nginx example (2/3/5)
        assertEquals(10, scanService.listVulnerabilities(stored.getId(), null).size());
        assertEquals(2, scanService.listVulnerabilities(stored.getId(), Severity.CRITICAL).size());

        ScanSummary summary = scanService.getSummary(stored.getId());
        assertEquals(10, summary.getTotalVulnerabilities());
        assertEquals(2, summary.getBySeverity().get(Severity.CRITICAL));
        assertEquals(3, summary.getBySeverity().get(Severity.HIGH));
        assertEquals(5, summary.getBySeverity().get(Severity.MEDIUM));
        assertEquals("nginx:latest", summary.getImageReference());
        assertTrue(scanService.listScansByProject("wiring-project").size() >= 1);
    }
}
