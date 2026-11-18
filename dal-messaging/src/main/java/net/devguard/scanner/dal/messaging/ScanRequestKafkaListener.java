package net.devguard.scanner.dal.messaging;

import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import net.devguard.scanner.dal.api.ScanRequestSink;
import net.devguard.scanner.infra.SubmitScanRequest;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.kafka.annotation.KafkaListener;
import org.springframework.stereotype.Component;

/**
 * Inbound Kafka listener: receives the scan requests produced by Module A's
 * orchestration and hands them to the {@link ScanRequestSink} contract,
 * which the business layer implements.
 *
 * The listener depends only on {@code dal-api} and {@code infra}, preserving
 * the layer dependency table of the architecture. It is disabled unless
 * {@code devguard.messaging.consumer.enabled=true} (see
 * {@code application-kafka.properties}), so no broker is needed for the
 * default assembly.
 */
@Component
@ConditionalOnProperty(name = "devguard.messaging.consumer.enabled", havingValue = "true")
@RequiredArgsConstructor
@Slf4j
public class ScanRequestKafkaListener {

    private final ScanRequestSink scanRequestSink;
    private final ObjectMapper objectMapper;

    @KafkaListener(topics = "${devguard.messaging.scan-requests-topic:devguard.scan.requests}")
    public void onScanRequest(String payload) {
        try {
            SubmitScanRequest request = objectMapper.readValue(payload, SubmitScanRequest.class);
            log.info("Received scan request for image {}", request.getImageName());
            scanRequestSink.accept(request);
        } catch (Exception e) {
            // Logged, not rethrown: a malformed message must not poison the topic.
            log.error("Ignoring invalid scan request payload: {}", e.getMessage());
        }
    }
}
