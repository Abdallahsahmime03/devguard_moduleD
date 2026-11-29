package net.devguard.scanner.app;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * With devguard.api.token set, every API call needs X-Scanner-Token;
 * the health check and API docs stay open.
 */
@SpringBootTest(properties = {
        "devguard.api.token=test-secret",
        "devguard.scanner.mode=stub",
        "devguard.scan.async=false"
})
@AutoConfigureMockMvc
class ServiceTokenTest {

    @Autowired
    private MockMvc mvc;

    @Test
    void missingOrWrongTokenIsRejected() throws Exception {
        mvc.perform(get("/contract/scans"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("Missing or invalid X-Scanner-Token header"));
        mvc.perform(get("/scans").header("X-Scanner-Token", "wrong"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void correctTokenIsAccepted() throws Exception {
        mvc.perform(get("/contract/scans").header("X-Scanner-Token", "test-secret"))
                .andExpect(status().isOk());
        mvc.perform(get("/scans/count").header("X-Scanner-Token", "test-secret"))
                .andExpect(status().isOk());
    }

    @Test
    void healthDocsAndPreflightStayOpen() throws Exception {
        mvc.perform(get("/actuator/health")).andExpect(status().isOk());
        mvc.perform(get("/api-docs")).andExpect(status().isOk());
        mvc.perform(options("/scans")).andExpect(status().is2xxSuccessful());
    }
}
