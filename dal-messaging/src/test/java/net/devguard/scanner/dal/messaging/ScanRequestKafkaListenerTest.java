package net.devguard.scanner.dal.messaging;

import com.fasterxml.jackson.databind.ObjectMapper;
import net.devguard.scanner.infra.ScanRunRequest;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The listener understands Module A's request message exactly as documented
 * in SCAN_MODULE_INTEGRATION.md section 3, and never lets a bad message escape.
 */
class ScanRequestKafkaListenerTest {

    private final List<ScanRunRequest> received = new ArrayList<>();
    private final ScanRequestKafkaListener listener = new ScanRequestKafkaListener(
            request -> {
                if (request.getScanRunId() == null) {
                    throw new IllegalArgumentException("scanRunId is required");
                }
                received.add(request);
            },
            new ObjectMapper());

    @Test
    void moduleARequestIsParsed() {
        listener.onScanRequest("""
                {
                  "scanRunId": 12,
                  "imageId": 4,
                  "imageName": "nginx",
                  "imageTag": "latest",
                  "artifactFileName": "nginx.tar",
                  "artifactSizeBytes": 73400320,
                  "artifactDigest": "3fe1",
                  "attempt": 1,
                  "schemaVersion": "1.0",
                  "requestTime": "2026-11-26T10:00:00Z",
                  "fieldAddedInSchema11": true
                }
                """);

        assertEquals(1, received.size());
        ScanRunRequest r = received.get(0);
        assertEquals(12L, r.getScanRunId());
        assertEquals(4L, r.getImageId());
        assertEquals("nginx", r.getImageName());
        assertEquals("latest", r.getImageTag());
        assertEquals("nginx.tar", r.getArtifactFileName());
        assertEquals(73400320L, r.getArtifactSizeBytes());
        assertEquals("3fe1", r.getArtifactDigest());
        assertEquals(1, r.getAttempt());
        assertEquals("1.0", r.getSchemaVersion());
    }

    @Test
    void malformedOrInvalidMessagesAreSkipped() {
        listener.onScanRequest("not json at all");
        listener.onScanRequest("{\"imageId\": 4}");
        assertTrue(received.isEmpty());
    }
}
