package net.devguard.scanner.app;

import net.devguard.scanner.infra.ScanJob;
import net.devguard.scanner.infra.ScanStatus;
import net.devguard.scanner.infra.SubmitScanRequest;
import net.devguard.scanner.service.api.ScanService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Failure workflow of Module D: a technical failure triggers a new attempt
 * while attempts remain, and the execution ends FAILED once exhausted.
 *
 * The stub fails the first attempt of each image, so both branches are
 * covered with independent images in one context.
 */
@SpringBootTest(properties = {
        "devguard.scan.async=false",
        "devguard.scanner.stub.delay-ms=0",
        "devguard.scanner.stub.fail-attempts=1"
})
class ScanRetryTest {

    @Autowired
    private ScanService scanService;

    @Test
    void failedAttemptIsRetriedUntilSuccess() {
        ScanJob job = scanService.submitScan(SubmitScanRequest.builder()
                .projectId("retry-project")
                .imageName("nginx")
                .maxRetries(2)
                .build());

        ScanJob stored = scanService.getScan(job.getId()).orElseThrow();
        assertEquals(ScanStatus.COMPLETED, stored.getStatus());
        assertEquals(2, stored.getAttempts());
        assertEquals(10, scanService.listVulnerabilities(job.getId(), null).size());
    }

    @Test
    void withoutRemainingRetriesTheScanFails() {
        ScanJob job = scanService.submitScan(SubmitScanRequest.builder()
                .projectId("retry-project")
                .imageName("redis")
                .maxRetries(0)
                .build());

        ScanJob stored = scanService.getScan(job.getId()).orElseThrow();
        assertEquals(ScanStatus.FAILED, stored.getStatus());
        assertEquals(1, stored.getAttempts());
        assertNotNull(stored.getErrorMessage());
        assertTrue(stored.getErrorMessage().contains("Simulated scanner outage"));
        assertEquals(0, scanService.listVulnerabilities(job.getId(), null).size());
    }
}
