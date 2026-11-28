package net.devguard.scanner.app;

import net.devguard.scanner.infra.ScanJob;
import net.devguard.scanner.infra.SubmitScanRequest;
import net.devguard.scanner.service.api.ScanService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;

import static org.hamcrest.Matchers.everyItem;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.matchesPattern;
import static org.hamcrest.Matchers.startsWith;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Contract endpoints consumed by the analysis module (CLAIR_CONTRACT.md):
 * field names, scan id format, TERMINATED status, UTC date and 404 on unknown scans.
 */
@SpringBootTest(properties = {
        "devguard.scan.async=false",
        "devguard.scanner.stub.delay-ms=0"
})
@AutoConfigureMockMvc
class ScanFacadeControllerTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ScanService scanService;

    @Test
    void finishedScanIsExposedInContractShape() throws Exception {
        ScanJob job = scanService.submitScan(SubmitScanRequest.builder()
                .projectId("contract").imageName("nginx").imageTag("1.24").build());
        String scanId = String.format("scan-%03d", job.getId());

        mockMvc.perform(get("/contract/scans/" + scanId + "/summary"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.scanId", is(scanId)))
                .andExpect(jsonPath("$.image", is("nginx:1.24")))
                .andExpect(jsonPath("$.scannerVersion", is("DevGuard Stub 1.0")))
                .andExpect(jsonPath("$.status", is("TERMINATED")))
                .andExpect(jsonPath("$.scanDate", matchesPattern("\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}Z")));

        mockMvc.perform(get("/contract/scans/" + scanId + "/findings"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(10)))
                .andExpect(jsonPath("$[0].cveId", startsWith("CVE-")))
                .andExpect(jsonPath("$[0].packageName", is("openssl")))
                .andExpect(jsonPath("$[0].installedVersion", is("1.1.1f")))
                .andExpect(jsonPath("$[0].severity", is("CRITICAL")))
                .andExpect(jsonPath("$[0].scannerDescription", startsWith("Simulated CRITICAL")))
                .andExpect(jsonPath("$[*].layerOrSource", everyItem(startsWith("layer:sha256:"))))
                .andExpect(jsonPath("$[2].fixedVersion", is("7.68.0-patched")));

        // Contract section 2: one JSON with the summary fields plus "findings"
        mockMvc.perform(get("/contract/scans/" + scanId))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.scanId", is(scanId)))
                .andExpect(jsonPath("$.status", is("TERMINATED")))
                .andExpect(jsonPath("$.findings", hasSize(10)));

        // Unpadded and bare numeric ids resolve to the same scan
        mockMvc.perform(get("/contract/scans/scan-" + job.getId() + "/summary"))
                .andExpect(jsonPath("$.scanId", is(scanId)));
        mockMvc.perform(get("/contract/scans/" + job.getId() + "/summary"))
                .andExpect(jsonPath("$.scanId", is(scanId)));

        mockMvc.perform(get("/contract/scans"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[*].scanId", hasItem(scanId)));
    }

    @Test
    void unknownScanIsNotFound() throws Exception {
        mockMvc.perform(get("/contract/scans/scan-999999/summary"))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.error", is("Scan introuvable")));
        mockMvc.perform(get("/contract/scans/scan-999999/findings"))
                .andExpect(status().isNotFound());
        mockMvc.perform(get("/contract/scans/not-a-scan"))
                .andExpect(status().isNotFound());
    }
}
