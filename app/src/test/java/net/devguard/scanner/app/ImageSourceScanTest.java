package net.devguard.scanner.app;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import net.devguard.scanner.infra.ScanJob;
import net.devguard.scanner.service.api.ScanService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.web.servlet.MockMvc;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * The two delivery modes of the upload module: registry reference and
 * uploaded archive (stub scanner, no Docker or Trivy needed).
 */
@SpringBootTest(properties = {
        "devguard.scan.async=false",
        "devguard.scanner.stub.delay-ms=0",
        "devguard.archive.dir=${java.io.tmpdir}/devguard-archives-test"
})
@AutoConfigureMockMvc
class ImageSourceScanTest {

    private static final ObjectMapper JSON = new ObjectMapper();

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ScanService scanService;

    static byte[] minimalTar() {
        byte[] tar = new byte[1024];
        byte[] magic = "ustar".getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(magic, 0, tar, 257, magic.length);
        return tar;
    }

    @Test
    void uploadedArchiveIsScannedThenDeleted() throws Exception {
        MockMultipartFile file = new MockMultipartFile("file", "billing-api_1.4.tar",
                "application/x-tar", minimalTar());

        String body = mockMvc.perform(multipart("/scans/archive").file(file).param("imageTag", "1.4"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.imageSource", is("ARCHIVE")))
                .andExpect(jsonPath("$.imageName", is("billing-api_1.4")))
                .andExpect(jsonPath("$.imageReference", is("billing-api_1.4:1.4")))
                .andReturn().getResponse().getContentAsString();
        JsonNode created = JSON.readTree(body);
        long id = created.path("id").asLong();
        Path archive = Path.of(created.path("archivePath").asText());

        ScanJob job = scanService.getScan(id).orElseThrow();
        assertEquals("COMPLETED", job.getStatus().name());
        assertFalse(Files.exists(archive), "archive must be deleted once the scan is final");

        mockMvc.perform(get("/contract/scans/" + String.format("scan-%03d", id) + "/summary"))
                .andExpect(jsonPath("$.status", is("TERMINATED")))
                .andExpect(jsonPath("$.image", is("billing-api_1.4:1.4")));
    }

    @Test
    void nonArchiveUploadIsRejected() throws Exception {
        MockMultipartFile notes = new MockMultipartFile("file", "notes.txt", "text/plain",
                "definitely not a tarball".getBytes(StandardCharsets.UTF_8));
        mockMvc.perform(multipart("/scans/archive").file(notes))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error", containsString("docker save")));
    }

    @Test
    void registryScanAcceptsCredentialsWithoutEverReturningThem() throws Exception {
        String request = """
                {"imageName":"ghcr.io/acme/billing-api","imageTag":"1.4","imageSource":"REGISTRY",
                 "registryUsername":"ci-bot","registryPassword":"ghp_topsecret"}
                """;
        String body = mockMvc.perform(post("/scans").contentType(MediaType.APPLICATION_JSON).content(request))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.imageSource", is("REGISTRY")))
                .andExpect(content().string(not(containsString("ghp_topsecret"))))
                .andReturn().getResponse().getContentAsString();
        long id = JSON.readTree(body).path("id").asLong();

        mockMvc.perform(get("/scans/" + id))
                .andExpect(jsonPath("$.status", is("COMPLETED")))
                .andExpect(content().string(not(containsString("ghp_topsecret"))));
    }

    @Test
    void archiveSourceCannotBeRequestedWithoutAFile() throws Exception {
        mockMvc.perform(post("/scans").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"imageName\":\"app\",\"imageSource\":\"ARCHIVE\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error", containsString("/scans/archive")));
    }
}
