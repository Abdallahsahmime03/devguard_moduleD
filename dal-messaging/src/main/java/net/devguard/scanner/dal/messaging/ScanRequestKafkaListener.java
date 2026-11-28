package net.devguard.scanner.dal.messaging;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.extern.slf4j.Slf4j;
import net.devguard.scanner.dal.api.ScanRequestSink;
import net.devguard.scanner.infra.ScanRunRequest;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.kafka.annotation.KafkaListener;
import org.springframework.stereotype.Component;

/**
 * Inbound Kafka listener for Module A's scan requests
 * ({@code devguard.scan.requests}, JSON string values, key = scanRunId).
 *
 * The listener depends only on {@code dal-api} and {@code infra}: it parses the
 * message and hands it to the {@link ScanRequestSink} contract implemented by
 * the business layer. It returns once the request is stored, so the offset is
 * committed only after the request has been handled. Malformed messages are
 * logged and skipped instead of blocking the partition.
 *
 * Disabled unless {@code devguard.messaging.consumer.enabled=true}
 * (see {@code application-kafka.properties}).
 */
@Component
@ConditionalOnProperty(name = "devguard.messaging.consumer.enabled", havingValue = "true")
@Slf4j
public class ScanRequestKafkaListener {

    private final ScanRequestSink scanRequestSink;
    private final ObjectMapper objectMapper;

    public ScanRequestKafkaListener(ScanRequestSink scanRequestSink, ObjectMapper objectMapper) {
        this.scanRequestSink = scanRequestSink;
        // Tolerate fields Module A may add in later schema versions.
        this.objectMapper = objectMapper.copy().disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES);
    }

    @KafkaListener(
            topics = "${devguard.messaging.scan-requests-topic:devguard.scan.requests}",
            groupId = "${devguard.messaging.consumer-group:devguard-scanner}")
    public void onScanRequest(String payload) {
        ScanRunRequest request;
        try {
            request = parse(payload);
        } catch (Exception e) {
            log.error("Ignoring unreadable scan request: {} | payload: {}", e.getMessage(), abbreviate(payload));
            return;
        }
        try {
            log.info("Scan request received: run {} attempt {} image {}:{}", request.getScanRunId(),
                    request.getAttempt(), request.getImageName(), request.getImageTag());
            scanRequestSink.accept(request);
        } catch (IllegalArgumentException invalid) {
            log.error("Ignoring invalid scan request {}: {}", abbreviate(payload), invalid.getMessage());
        }
    }

    ScanRunRequest parse(String payload) throws Exception {
        return objectMapper.readValue(payload, ScanRunRequest.class);
    }

    private static String abbreviate(String text) {
        if (text == null) {
            return "null";
        }
        return text.length() <= 300 ? text : text.substring(0, 300) + "...";
    }
}
