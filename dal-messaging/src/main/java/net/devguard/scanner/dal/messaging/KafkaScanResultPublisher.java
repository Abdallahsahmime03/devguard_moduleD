package net.devguard.scanner.dal.messaging;

import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import net.devguard.scanner.dal.api.ScanResultPublisher;
import net.devguard.scanner.infra.ScanJob;
import net.devguard.scanner.infra.ScanSummary;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.stereotype.Component;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Kafka producer of scan results: publishes a compact result document on the
 * scan-results topic so that other modules (analysis tracking, AI advisor)
 * can react to completed scans.
 *
 * Legacy channel, off by default: Module A reads results from the progress
 * events only (SCAN_MODULE_INTEGRATION.md section 5). Enable with
 * {@code devguard.messaging.results-enabled=true}.
 */
@Component
@ConditionalOnProperty(name = "devguard.messaging.results-enabled", havingValue = "true")
@RequiredArgsConstructor
@Slf4j
public class KafkaScanResultPublisher implements ScanResultPublisher {

    private final KafkaTemplate<String, String> kafkaTemplate;
    private final ObjectMapper objectMapper;

    @Value("${devguard.messaging.results-topic:devguard.scan.results}")
    private String resultsTopic;

    @Override
    public void publishScanCompleted(ScanJob job, ScanSummary summary) {
        try {
            Map<String, Object> document = new LinkedHashMap<>();
            document.put("scanId", summary.getScanId());
            document.put("projectId", job.getProjectId());
            document.put("imageReference", summary.getImageReference());
            document.put("status", summary.getStatus().name());
            document.put("attempts", summary.getAttempts());
            document.put("totalVulnerabilities", summary.getTotalVulnerabilities());
            document.put("bySeverity", summary.getBySeverity());
            document.put("completedAt", summary.getCompletedAt());

            String payload = objectMapper.writeValueAsString(document);
            kafkaTemplate.send(resultsTopic, String.valueOf(job.getId()), payload)
                    .whenComplete((result, error) -> {
                        if (error != null) {
                            log.warn("Publishing scan result {} failed: {}",
                                    job.getId(), error.getMessage());
                        } else {
                            log.info("Published result of scan {} to topic {}", job.getId(), resultsTopic);
                        }
                    });
        } catch (Exception e) {
            throw new IllegalStateException("Could not serialize scan result " + job.getId(), e);
        }
    }
}
