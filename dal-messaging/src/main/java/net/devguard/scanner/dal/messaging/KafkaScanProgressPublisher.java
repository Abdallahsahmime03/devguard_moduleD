package net.devguard.scanner.dal.messaging;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import net.devguard.scanner.dal.api.ScanProgressPublisher;
import net.devguard.scanner.infra.ScanProgressEvent;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.stereotype.Component;

import java.util.concurrent.TimeUnit;

/**
 * Publishes Module A progress events on {@code devguard.scan.progress}.
 *
 * Key = scanRunId (all events of one run stay ordered on one partition),
 * value = JSON string. Each send waits for the broker acknowledgement so the
 * events of a run leave in order and a lost event is visible in the logs.
 */
@Component
@ConditionalOnProperty(name = "devguard.messaging.enabled", havingValue = "true")
@RequiredArgsConstructor
@Slf4j
public class KafkaScanProgressPublisher implements ScanProgressPublisher {

    private final KafkaTemplate<String, String> kafkaTemplate;
    private final ObjectMapper objectMapper;

    @Value("${devguard.messaging.progress-topic:devguard.scan.progress}")
    private String progressTopic;

    @Override
    public void publish(ScanProgressEvent event) {
        String payload;
        try {
            payload = objectMapper.writeValueAsString(event);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Cannot serialize progress event of run " + event.getScanRunId(), e);
        }
        try {
            kafkaTemplate.send(progressTopic, String.valueOf(event.getScanRunId()), payload)
                    .get(15, TimeUnit.SECONDS);
            log.info("Progress sent: run {} attempt {} -> {}", event.getScanRunId(), event.getAttempt(),
                    event.getStatus());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            log.warn("Progress of run {} interrupted before sending", event.getScanRunId());
        } catch (Exception e) {
            log.error("Could not send progress {} of run {} attempt {}: {}", event.getStatus(),
                    event.getScanRunId(), event.getAttempt(), e.getMessage());
        }
    }
}
