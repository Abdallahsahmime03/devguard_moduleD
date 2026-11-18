package net.devguard.scanner.app;

import net.devguard.scanner.infra.ScanStatus;
import net.devguard.scanner.infra.Severity;
import net.devguard.scanner.infra.SubmitScanRequest;
import net.devguard.scanner.service.api.ScanService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.is;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * REST transport of Module D: submit a scan and consult its results.
 */
@SpringBootTest(properties = {
        "devguard.scan.async=false",
        "devguard.scanner.stub.delay-ms=0"
})
@AutoConfigureMockMvc
class ScanControllerTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ScanService scanService;

    @Test
    void submitScanAndConsultResultsOverRest() throws Exception {
        String body = """
                {"projectId":"rest-project","imageName":"nginx","imageTag":"latest","maxRetries":1}
                """;

        String id = mockMvc.perform(post("/scans")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.projectId", is("rest-project")))
                .andExpect(jsonPath("$.imageReference", is("nginx:latest")))
                .andExpect(jsonPath("$.attempts", is(0)))
                .andReturn().getResponse().getContentAsString();

        long scanId = new com.fasterxml.jackson.databind.ObjectMapper()
                .readTree(id).path("id").asLong();

        mockMvc.perform(get("/scans/" + scanId))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status", is(ScanStatus.COMPLETED.name())))
                .andExpect(jsonPath("$.attempts", is(1)));

        mockMvc.perform(get("/scans/" + scanId + "/summary"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalVulnerabilities", is(10)))
                .andExpect(jsonPath("$.bySeverity.CRITICAL", is(2)))
                .andExpect(jsonPath("$.bySeverity.HIGH", is(3)))
                .andExpect(jsonPath("$.bySeverity.MEDIUM", is(5)));

        mockMvc.perform(get("/scans/" + scanId + "/vulnerabilities").param("severity", "CRITICAL"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(2)))
                .andExpect(jsonPath("$[0].severity", is(Severity.CRITICAL.name())));

        mockMvc.perform(get("/scans").param("projectId", "rest-project"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(1)));

        mockMvc.perform(get("/scans/" + scanId + "/summary"))
                .andExpect(status().isOk());

        mockMvc.perform(get("/scans/999999/summary"))
                .andExpect(status().isNotFound());

        mockMvc.perform(get("/scans/999999/vulnerabilities"))
                .andExpect(status().isNotFound());
    }

    @Test
    void submittingWithoutImageIsRejected() throws Exception {
        mockMvc.perform(post("/scans")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"projectId\":\"p\"}"))
                .andExpect(status().isBadRequest());
    }

    @Test
    void countEndpointExposesStoredScans() throws Exception {
        scanService.submitScan(SubmitScanRequest.builder()
                .projectId("count-project").imageName("alpine").maxRetries(0).build());

        mockMvc.perform(get("/scans/count"))
                .andExpect(status().isOk())
                .andExpect(result -> org.junit.jupiter.api.Assertions.assertEquals(
                        String.valueOf(scanService.count()),
                        result.getResponse().getContentAsString()));
    }
}
