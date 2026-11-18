package net.devguard.scanner.dal.clair;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.github.resilience4j.circuitbreaker.annotation.CircuitBreaker;
import jakarta.annotation.PostConstruct;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import net.devguard.scanner.dal.api.ScannerException;
import net.devguard.scanner.dal.api.VulnerabilityScannerPort;
import net.devguard.scanner.infra.DetectedVulnerability;
import net.devguard.scanner.infra.ScanReport;
import net.devguard.scanner.infra.Severity;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.MediaType;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;

import java.net.http.HttpClient;
import java.time.Duration;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Real Clair v4 adapter, selected when {@code devguard.scanner.mode=clair}.
 *
 * Implements the two-step Clair API documented in the official OpenAPI
 * specification:
 * <ol>
 *   <li>{@code POST /indexer/api/v1/index_report} submits the image manifest
 *       so that Clair fetches the layers and indexes their contents,</li>
 *   <li>{@code GET /matcher/api/v1/vulnerability_report/{digest}} correlates
 *       the indexed packages with known vulnerabilities.</li>
 * </ol>
 *
 * The image reference is first resolved against its registry
 * ({@link RegistryManifestClient}) to obtain the manifest digest and layer
 * blob URLs. Remote calls are guarded by the {@code clairScanner} circuit
 * breaker; expected failures surface as {@link ScannerException} so the
 * workflow can decide about retries.
 */
@Component
@ConditionalOnProperty(name = "devguard.scanner.mode", havingValue = "clair")
@RequiredArgsConstructor
@Slf4j
public class ClairScannerAdapter implements VulnerabilityScannerPort {

    private static final String INDEX_CONTENT_TYPE = "application/vnd.clair.manifest.v1+json";
    private static final String INDEX_ACCEPT = "application/vnd.clair.index_report.v1+json";
    private static final String REPORT_ACCEPT = "application/vnd.clair.vulnerability_report.v1+json";

    @Value("${devguard.clair.base-url:http://localhost:6060}")
    private String baseUrl;

    /** Optional Clair pre-shared-key bearer token. */
    @Value("${devguard.clair.token:}")
    private String token;

    private final RegistryManifestClient registryClient;
    private final ObjectMapper objectMapper;

    private RestClient restClient;

    @PostConstruct
    void init() {
        HttpClient httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(5))
                .build();
        JdkClientHttpRequestFactory factory = new JdkClientHttpRequestFactory(httpClient);
        factory.setReadTimeout(Duration.ofSeconds(120));
        String root = baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl;
        RestClient.Builder builder = RestClient.builder()
                .requestFactory(factory)
                .baseUrl(root);
        if (token != null && !token.isBlank()) {
            builder.defaultHeader("Authorization", "Bearer " + token);
        }
        restClient = builder.build();
    }

    @Override
    @CircuitBreaker(name = "clairScanner")
    public ScanReport scan(String imageName, String imageTag) throws ScannerException {
        try {
            RegistryManifestClient.ClairManifest manifest = registryClient.resolve(imageName, imageTag);

            JsonNode indexReport = postIndexReport(manifest);
            boolean success = !indexReport.has("success") || indexReport.path("success").asBoolean();
            if (!success) {
                throw new ScannerException("Clair indexing failed: " + indexReport.path("err").asText("unknown error"));
            }

            JsonNode vulnerabilityReport = getVulnerabilityReport(manifest.hash());
            List<DetectedVulnerability> detected = mapVulnerabilities(vulnerabilityReport);

            log.info("Clair scanned {}:{} - {} vulnerabilities", imageName, imageTag, detected.size());
            return ScanReport.builder()
                    .imageName(imageName)
                    .imageTag(imageTag)
                    .scanner("clair")
                    .scannedAt(LocalDateTime.now())
                    .vulnerabilities(detected)
                    .build();
        } catch (ScannerException e) {
            throw e;
        } catch (Exception e) {
            throw new ScannerException("Clair call failed for " + imageName + ":" + imageTag
                    + " - " + e.getMessage(), e);
        }
    }

    private JsonNode postIndexReport(RegistryManifestClient.ClairManifest manifest) throws ScannerException {
        try {
            return restClient.post()
                    .uri("/indexer/api/v1/index_report")
                    .contentType(MediaType.valueOf(INDEX_CONTENT_TYPE))
                    .header("Accept", INDEX_ACCEPT)
                    .body(manifestDocument(manifest))
                    .retrieve()
                    .body(JsonNode.class);
        } catch (Exception e) {
            throw new ScannerException("Clair index request failed: " + e.getMessage(), e);
        }
    }

    private JsonNode getVulnerabilityReport(String digest) throws ScannerException {
        try {
            return restClient.get()
                    .uri("/matcher/api/v1/vulnerability_report/{digest}", digest)
                    .header("Accept", REPORT_ACCEPT)
                    .retrieve()
                    .body(JsonNode.class);
        } catch (Exception e) {
            throw new ScannerException("Clair vulnerability report failed for " + digest
                    + ": " + e.getMessage(), e);
        }
    }

    /** Builds the Clair Manifest document: {@code {hash, layers[]}}. */
    private Object manifestDocument(RegistryManifestClient.ClairManifest manifest) {
        List<Object> layers = new ArrayList<>();
        for (RegistryManifestClient.LayerSpec layer : manifest.layers()) {
            layers.add(java.util.Map.of(
                    "hash", layer.hash(),
                    "uri", layer.uri(),
                    "headers", layer.headers(),
                    "media_type", layer.mediaType() == null ? "" : layer.mediaType()));
        }
        return java.util.Map.of("hash", manifest.hash(), "layers", layers);
    }

    /**
     * Maps a Clair vulnerability report onto detected vulnerabilities, using
     * the package to vulnerability association when present and falling back
     * to the embedded package otherwise.
     */
    private List<DetectedVulnerability> mapVulnerabilities(JsonNode report) {
        List<DetectedVulnerability> result = new ArrayList<>();
        JsonNode vulnerabilities = report.path("vulnerabilities");
        JsonNode packageVulnerabilities = report.path("package_vulnerabilities");
        JsonNode packages = report.path("packages");
        JsonNode distributions = report.path("distributions");

        if (packageVulnerabilities.isObject() && packageVulnerabilities.size() > 0
                && vulnerabilities.isObject()) {
            packageVulnerabilities.fields().forEachRemaining(pkgEntry -> {
                JsonNode pkg = packages.path(pkgEntry.getKey());
                String distribution = resolveDistribution(report, pkgEntry.getKey(), distributions);
                for (JsonNode vulnId : pkgEntry.getValue()) {
                    JsonNode vuln = vulnerabilities.path(vulnId.asText());
                    if (vuln.isMissingNode()) {
                        continue;
                    }
                    result.add(toDetected(vuln, pkg, distribution));
                }
            });
        } else if (vulnerabilities.isObject()) {
            vulnerabilities.fields().forEachRemaining(entry -> {
                JsonNode vuln = entry.getValue();
                JsonNode pkg = vuln.path("package");
                String distribution = "";
                if (vuln.path("distribution").isObject()) {
                    distribution = prettyDistribution(vuln.path("distribution"));
                }
                result.add(toDetected(vuln, pkg, distribution));
            });
        }
        return result;
    }

    private String resolveDistribution(JsonNode report, String packageId, JsonNode distributions) {
        JsonNode environments = report.path("environments").path(packageId);
        if (environments.isArray() && !environments.isEmpty()) {
            String distributionId = environments.get(0).path("distribution_id").asText("");
            if (!distributionId.isBlank()) {
                return prettyDistribution(distributions.path(distributionId));
            }
        }
        return "";
    }

    private String prettyDistribution(JsonNode distribution) {
        String name = distribution.path("name").asText("");
        String version = distribution.path("version").asText("");
        if (name.isBlank()) {
            return distribution.path("did").asText("");
        }
        return version.isBlank() ? name : name + " " + version;
    }

    private DetectedVulnerability toDetected(JsonNode vuln, JsonNode pkg, String distribution) {
        return DetectedVulnerability.builder()
                .cveId(vuln.path("name").asText(null))
                .severity(toSeverity(vuln))
                .packageName(pkg.path("name").asText(null))
                .packageVersion(pkg.path("version").asText(null))
                .fixedInVersion(vuln.path("fixed_in_version").asText(null))
                .description(vuln.path("description").asText(null))
                .link(vuln.path("links").asText(null))
                .distribution(distribution == null || distribution.isBlank() ? null : distribution)
                .build();
    }

    /** Maps Clair's normalized severity onto the module's severity levels. */
    private Severity toSeverity(JsonNode vuln) {
        String normalized = vuln.path("normalized_severity").asText("");
        String raw = vuln.path("severity").asText("");
        String value = normalized.isBlank() ? raw : normalized;
        return switch (value.toLowerCase(Locale.ROOT)) {
            case "critical" -> Severity.CRITICAL;
            case "high" -> Severity.HIGH;
            case "medium" -> Severity.MEDIUM;
            case "low", "negligible" -> Severity.LOW;
            default -> Severity.UNKNOWN;
        };
    }
}
