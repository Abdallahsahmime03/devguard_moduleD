package net.devguard.scanner.dal.trivy;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.github.resilience4j.circuitbreaker.annotation.CircuitBreaker;
import lombok.extern.slf4j.Slf4j;
import net.devguard.scanner.dal.api.ScannerException;
import net.devguard.scanner.dal.api.VulnerabilityScannerPort;
import net.devguard.scanner.infra.DetectedVulnerability;
import net.devguard.scanner.infra.ScanReport;
import net.devguard.scanner.infra.Severity;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.TimeUnit;

/**
 * Real scanner adapter running the Trivy engine as a local process,
 * selected when {@code devguard.scanner.mode=trivy}.
 *
 * Executes {@code trivy image --format json <image>:<tag>}: the engine reads
 * the image straight from the local Docker daemon (or pulls it when absent)
 * and prints a JSON report on standard output. The report is mapped onto the
 * module's vulnerability model - CVE id, severity, affected package, installed
 * and fixed versions, description and advisory link - so no image export,
 * upload or registry manifest resolution is required.
 *
 * The engine call is guarded by the {@code trivyScanner} circuit breaker so a
 * broken or missing installation fails fast instead of blocking every scan.
 * Any non-zero exit, timeout or unparsable output is reported as a
 * {@link ScannerException}, which feeds the retry workflow of the service
 * layer.
 */
@Component
@ConditionalOnProperty(name = "devguard.scanner.mode", havingValue = "trivy")
@Slf4j
public class TrivyScannerAdapter implements VulnerabilityScannerPort {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    /** Trivy executable; resolved on PATH when not an absolute path. */
    @Value("${devguard.trivy.binary:trivy}")
    private String binary;

    /** Hard limit for one engine run (the first run downloads the CVE database). */
    @Value("${devguard.trivy.timeout-seconds:600}")
    private long timeoutSeconds;

    @Override
    @CircuitBreaker(name = "trivyScanner")
    public ScanReport scan(String imageName, String imageTag) throws ScannerException {
        String reference = imageName + ":" + imageTag;
        Path stdoutFile = null;
        Path stderrFile = null;
        try {
            stdoutFile = Files.createTempFile("devguard-trivy-", ".json");
            stderrFile = Files.createTempFile("devguard-trivy-", ".log");

            Process process = new ProcessBuilder(
                    binary, "image",
                    "--format", "json",
                    "--quiet",
                    "--no-progress",
                    reference)
                    .redirectOutput(stdoutFile.toFile())
                    .redirectError(stderrFile.toFile())
                    .start();

            if (!process.waitFor(timeoutSeconds, TimeUnit.SECONDS)) {
                process.destroyForcibly();
                throw new ScannerException(
                        "Trivy timed out after " + timeoutSeconds + "s for " + reference);
            }

            String stderr = Files.readString(stderrFile);
            if (process.exitValue() != 0) {
                throw new ScannerException("Trivy exited with code " + process.exitValue()
                        + " for " + reference + ": " + abbreviate(stderr));
            }

            List<DetectedVulnerability> found = parseReport(Files.readString(stdoutFile));
            log.info("Trivy scanned {} - {} vulnerabilities", reference, found.size());
            return ScanReport.builder()
                    .imageName(imageName)
                    .imageTag(imageTag)
                    .scanner("trivy")
                    .scannedAt(LocalDateTime.now())
                    .vulnerabilities(found)
                    .build();
        } catch (IOException e) {
            throw new ScannerException("Cannot run Trivy binary '" + binary + "' for "
                    + reference + ": " + e.getMessage(), e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ScannerException("Trivy scan interrupted for " + reference, e);
        } finally {
            deleteQuietly(stdoutFile);
            deleteQuietly(stderrFile);
        }
    }

    /**
     * Maps the Trivy JSON report onto detected vulnerabilities. Package-private
     * for tests: no Docker engine or Trivy installation is needed to verify the
     * mapping.
     */
    static List<DetectedVulnerability> parseReport(String json) throws ScannerException {
        if (json == null || json.isBlank()) {
            return List.of();
        }
        JsonNode root;
        try {
            root = MAPPER.readTree(json);
        } catch (JsonProcessingException e) {
            throw new ScannerException("Cannot parse Trivy JSON output: " + e.getMessage(), e);
        }

        List<DetectedVulnerability> found = new ArrayList<>();
        JsonNode results = root.path("Results");
        if (results.isMissingNode() || results.isNull()) {
            return found;
        }
        for (JsonNode result : results) {
            JsonNode vulnerabilities = result.path("Vulnerabilities");
            if (vulnerabilities.isMissingNode() || vulnerabilities.isNull()) {
                continue;
            }
            String target = result.path("Target").asText("");
            String type = result.path("Type").asText("");
            for (JsonNode v : vulnerabilities) {
                String cveId = v.path("VulnerabilityID").asText("");
                if (cveId.isBlank()) {
                    continue;
                }
                found.add(DetectedVulnerability.builder()
                        .cveId(cveId)
                        .severity(mapSeverity(v.path("Severity").asText("")))
                        .packageName(v.path("PkgName").asText(""))
                        .packageVersion(blankToNull(v.path("InstalledVersion").asText("")))
                        .fixedInVersion(blankToNull(v.path("FixedVersion").asText("")))
                        .description(firstNonBlank(
                                v.path("Description").asText(""),
                                v.path("Title").asText("")))
                        .link(firstNonBlank(
                                v.path("PrimaryURL").asText(""),
                                firstReference(v.path("References"))))
                        .distribution(type.isBlank() ? target : type)
                        .build());
            }
        }
        return found;
    }

    /** Trivy reports CRITICAL/HIGH/MEDIUM/LOW/UNKNOWN; anything else maps to UNKNOWN. */
    private static Severity mapSeverity(String raw) {
        if (raw == null || raw.isBlank()) {
            return Severity.UNKNOWN;
        }
        try {
            return Severity.valueOf(raw.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException unknown) {
            return Severity.UNKNOWN;
        }
    }

    private static String blankToNull(String value) {
        return value == null || value.isBlank() ? null : value;
    }

    private static String firstNonBlank(String first, String second) {
        if (first != null && !first.isBlank()) {
            return first;
        }
        return second != null && !second.isBlank() ? second : null;
    }

    private static String firstReference(JsonNode references) {
        if (references == null || !references.isArray()) {
            return null;
        }
        for (JsonNode ref : references) {
            String text = ref.asText("");
            if (!text.isBlank()) {
                return text;
            }
        }
        return null;
    }

    private static String abbreviate(String text) {
        if (text == null) {
            return "";
        }
        String trimmed = text.trim();
        return trimmed.length() <= 300 ? trimmed : trimmed.substring(0, 300) + "...";
    }

    private static void deleteQuietly(Path file) {
        if (file != null) {
            try {
                Files.deleteIfExists(file);
            } catch (IOException ignored) {
                // best effort cleanup of temp files
            }
        }
    }
}
