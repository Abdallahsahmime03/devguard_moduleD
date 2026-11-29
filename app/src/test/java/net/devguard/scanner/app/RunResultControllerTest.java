package net.devguard.scanner.app;

import net.devguard.scanner.dal.api.ImageArchiveSource;
import net.devguard.scanner.dal.api.ScanRequestSink;
import net.devguard.scanner.infra.ScanRunRequest;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.test.web.servlet.MockMvc;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.matchesPattern;
import static org.hamcrest.Matchers.startsWith;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Results by Module A run id: a run received through the Kafka sink is visible
 * at /contract/runs/{runId}, and the latest attempt wins.
 */
@SpringBootTest(properties = {
        "devguard.scan.async=false",
        "devguard.scanner.mode=stub",
        "devguard.scanner.stub.delay-ms=0"
})
@AutoConfigureMockMvc
class RunResultControllerTest {

    @Autowired
    private MockMvc mvc;

    @Autowired
    private ScanRequestSink sink;

    @MockBean
    private ImageArchiveSource moduleA;

    /** Smallest content the archive store accepts: a tar header block. */
    private static byte[] tarball() {
        byte[] block = new byte[1024];
        byte[] magic = "ustar".getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(magic, 0, block, 257, magic.length);
        return block;
    }

    private static ScanRunRequest request(long runId, int attempt) {
        return ScanRunRequest.builder().scanRunId(runId).imageId(runId).imageName("nginx").imageTag("1.24")
                .artifactFileName("nginx.tar").attempt(attempt).schemaVersion("1.0").build();
    }

    @Test
    void completedRunIsReadableByRunId() throws Exception {
        when(moduleA.openArchive(eq(501L))).thenAnswer(i -> new ByteArrayInputStream(tarball()));
        sink.accept(request(501, 1));

        mvc.perform(get("/contract/runs/501"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.scanRunId", is(501)))
                .andExpect(jsonPath("$.attempt", is(1)))
                .andExpect(jsonPath("$.scanId", startsWith("scan-")))
                .andExpect(jsonPath("$.image", is("nginx:1.24")))
                .andExpect(jsonPath("$.status", is("TERMINATED")))
                .andExpect(jsonPath("$.scanDate", matchesPattern("\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}Z")))
                .andExpect(jsonPath("$.totalFindings", is(10)))
                .andExpect(jsonPath("$.severityCounts.CRITICAL", is(2)))
                .andExpect(jsonPath("$.severityCounts.HIGH", is(3)))
                .andExpect(jsonPath("$.findings", hasSize(10)));

        mvc.perform(get("/contract/runs"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[?(@.scanRunId == 501)].status").value("TERMINATED"));
    }

    @Test
    void latestAttemptWinsAndFailureReasonIsShown() throws Exception {
        when(moduleA.openArchive(anyLong())).thenThrow(new IOException("Module A has no archive for image 502 (HTTP 404)"));
        sink.accept(request(502, 1));
        sink.accept(request(502, 2));

        mvc.perform(get("/contract/runs/502"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.attempt", is(2)))
                .andExpect(jsonPath("$.status", is("FAILED")))
                .andExpect(jsonPath("$.error", startsWith("Attempt 2 failed: Module A has no archive")))
                .andExpect(jsonPath("$.findings", hasSize(0)));
    }

    @Test
    void unknownRunIs404() throws Exception {
        mvc.perform(get("/contract/runs/999999"))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.error", is("Run introuvable")));
        mvc.perform(get("/contract/runs/abc")).andExpect(status().isNotFound());
    }
}
