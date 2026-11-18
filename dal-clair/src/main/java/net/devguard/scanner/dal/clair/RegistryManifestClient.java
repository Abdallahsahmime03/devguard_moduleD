package net.devguard.scanner.dal.clair;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import net.devguard.scanner.dal.api.ScannerException;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Resolves a Docker image reference into the Clair {@code Manifest} document:
 * the manifest digest plus the list of layer blobs with their download URIs.
 *
 * Talks to the Docker Registry HTTP API v2:
 * <ol>
 *   <li>optional bearer token (Docker Hub token flow or static token),</li>
 *   <li>fetch of the image manifest (raw bytes, so its digest can be
 *       recomputed),</li>
 *   <li>resolution of image indexes/manifest lists to a single child
 *       manifest (linux/amd64 when present),</li>
 *   <li>mapping of layers to {@code {hash, uri, headers, media_type}}.</li>
 * </ol>
 */
@Component
@ConditionalOnProperty(name = "devguard.scanner.mode", havingValue = "clair")
@RequiredArgsConstructor
@Slf4j
public class RegistryManifestClient {

    private static final String MANIFEST_MEDIA_TYPE = "application/vnd.oci.image.manifest.v1+json";
    private static final String DOCKER_MANIFEST_MEDIA_TYPE = "application/vnd.docker.distribution.manifest.v2+json";
    private static final String INDEX_MEDIA_TYPE = "application/vnd.oci.image.index.v1+json";
    private static final String DOCKER_INDEX_MEDIA_TYPE = "application/vnd.docker.distribution.manifest.list.v2+json";

    private static final String ACCEPT_HEADER = String.join(", ",
            MANIFEST_MEDIA_TYPE, DOCKER_MANIFEST_MEDIA_TYPE, INDEX_MEDIA_TYPE, DOCKER_INDEX_MEDIA_TYPE);

    @Value("${devguard.registry.url:https://registry-1.docker.io}")
    private String registryUrl;

    /** Optional static bearer token, e.g. for a private registry. */
    @Value("${devguard.registry.token:}")
    private String staticToken;

    private final ObjectMapper objectMapper;
    private final RestClient restClient = RestClient.builder().build();

    /** One layer of a Clair manifest. */
    public record LayerSpec(String hash, String uri, Map<String, List<String>> headers, String mediaType) {}

    /** The Clair manifest document. */
    public record ClairManifest(String hash, List<LayerSpec> layers) {}

    public ClairManifest resolve(String imageName, String imageTag) throws ScannerException {
        String host = defaultRegistryHost();
        String repo = imageName;
        String tag = imageTag == null || imageTag.isBlank() ? "latest" : imageTag;

        // "registry.example.com/team/app" selects another registry,
        // "nginx:1.25" carries its tag in the name.
        String firstSegment = repo.contains("/") ? repo.substring(0, repo.indexOf('/')) : "";
        if (firstSegment.contains(".") || firstSegment.contains(":") || firstSegment.equals("localhost")) {
            host = "https://" + firstSegment;
            repo = repo.substring(firstSegment.length() + 1);
        }
        int lastSlash = repo.lastIndexOf('/');
        int lastColon = repo.lastIndexOf(':');
        if (lastColon > lastSlash) {
            tag = repo.substring(lastColon + 1);
            repo = repo.substring(0, lastColon);
        }
        if (!host.startsWith("http")) {
            host = "https://" + host;
        }
        boolean dockerHub = host.contains("registry-1.docker.io") || host.contains("docker.io");

        String token = staticToken;
        if ((token == null || token.isBlank()) && dockerHub) {
            token = fetchDockerHubToken(repo);
        }

        JsonNode manifestNode = fetchManifest(host, repo, tag, token);
        String mediaType = manifestNode.path("mediaType").asText("");
        String digest = digestOf(manifestNode, null);

        // Resolve an image index / manifest list to one concrete manifest.
        if (mediaType.equals(INDEX_MEDIA_TYPE) || mediaType.equals(DOCKER_INDEX_MEDIA_TYPE)
                || manifestNode.has("manifests")) {
            JsonNode child = pickPlatformManifest(manifestNode.path("manifests"));
            String childDigest = child.path("digest").asText();
            log.debug("Resolving image index to child manifest {}", childDigest);
            manifestNode = fetchManifest(host, repo, childDigest, token);
            digest = childDigest;
        }

        List<LayerSpec> layers = new ArrayList<>();
        for (JsonNode layer : manifestNode.path("layers")) {
            String layerDigest = layer.path("digest").asText();
            if (layerDigest.isBlank()) {
                continue;
            }
            Map<String, List<String>> headers = new LinkedHashMap<>();
            if (token != null && !token.isBlank()) {
                headers.put(HttpHeaders.AUTHORIZATION, List.of("Bearer " + token));
            }
            layers.add(new LayerSpec(
                    layerDigest,
                    host + "/v2/" + repo + "/blobs/" + layerDigest,
                    headers,
                    layer.path("mediaType").asText("")));
        }
        if (layers.isEmpty()) {
            throw new ScannerException("Manifest of " + imageName + ":" + tag + " contains no layers");
        }
        log.debug("Resolved {}:{} to manifest {} with {} layers", imageName, tag, digest, layers.size());
        return new ClairManifest(digest, layers);
    }

    private String defaultRegistryHost() {
        String url = registryUrl == null || registryUrl.isBlank()
                ? "https://registry-1.docker.io" : registryUrl;
        return url.endsWith("/") ? url.substring(0, url.length() - 1) : url;
    }

    private String fetchDockerHubToken(String repo) throws ScannerException {
        try {
            JsonNode body = restClient.get()
                    .uri("https://auth.docker.io/token?service=registry.docker.io&scope=repository:{repo}:pull", repo)
                    .retrieve()
                    .body(JsonNode.class);
            if (body == null || body.path("token").asText("").isBlank()) {
                throw new ScannerException("Docker Hub did not return an anonymous pull token");
            }
            return body.path("token").asText();
        } catch (ScannerException e) {
            throw e;
        } catch (Exception e) {
            throw new ScannerException("Docker Hub token request failed: " + e.getMessage(), e);
        }
    }

    /**
     * Fetches a manifest and returns it parsed; the returned node also
     * carries the raw bytes under {@code _raw} for digest recomputation.
     */
    private JsonNode fetchManifest(String host, String repo, String reference, String token) throws ScannerException {
        try {
            var request = restClient.get()
                    .uri(host + "/v2/" + repo + "/manifests/" + reference)
                    .headers(h -> {
                        h.set(HttpHeaders.ACCEPT, ACCEPT_HEADER);
                        if (token != null && !token.isBlank()) {
                            h.setBearerAuth(token);
                        }
                    })
                    .retrieve()
                    .toEntity(String.class);
            if (!request.getStatusCode().is2xxSuccessful()) {
                throw new ScannerException("Registry answered " + request.getStatusCode());
            }
            String raw = request.getBody() == null ? "" : request.getBody();
            String headerDigest = request.getHeaders().getFirst("Docker-Content-Digest");
            JsonNode node = objectMapper.readTree(raw);
            ((com.fasterxml.jackson.databind.node.ObjectNode) node)
                    .put("_raw", raw);
            if (headerDigest != null && !headerDigest.isBlank()) {
                ((com.fasterxml.jackson.databind.node.ObjectNode) node).put("_digest", headerDigest);
            }
            return node;
        } catch (ScannerException e) {
            throw e;
        } catch (Exception e) {
            throw new ScannerException("Registry manifest request failed for "
                    + repo + ":" + reference + " - " + e.getMessage(), e);
        }
    }

    /** Picks linux/amd64 (or the first available) child of an image index. */
    private JsonNode pickPlatformManifest(JsonNode manifests) throws ScannerException {
        if (!manifests.isArray() || manifests.isEmpty()) {
            throw new ScannerException("Image index contains no child manifests");
        }
        JsonNode fallback = manifests.get(0);
        for (JsonNode candidate : manifests) {
            JsonNode platform = candidate.path("platform");
            if ("linux".equals(platform.path("os").asText())
                    && ("amd64".equals(platform.path("architecture").asText())
                        || "arm64".equals(platform.path("architecture").asText()))) {
                return candidate;
            }
        }
        return fallback;
    }

    /** Digest of the raw manifest bytes, or the digest reported by the registry. */
    private String digestOf(JsonNode manifestNode, String ignored) throws ScannerException {
        String reported = manifestNode.path("_digest").asText("");
        if (!reported.isBlank()) {
            return reported;
        }
        try {
            MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            byte[] hash = sha256.digest(manifestNode.path("_raw").asText("").getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder("sha256:");
            for (byte b : hash) {
                hex.append(String.format("%02x", b));
            }
            return hex.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new ScannerException("SHA-256 unavailable", e);
        }
    }

    /** Media type helper kept for readability of resolve(). */
    static boolean isIndexMediaType(String mediaType) {
        return INDEX_MEDIA_TYPE.equals(mediaType) || DOCKER_INDEX_MEDIA_TYPE.equals(mediaType);
    }
}
