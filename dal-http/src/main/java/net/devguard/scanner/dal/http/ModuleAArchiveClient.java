package net.devguard.scanner.dal.http;

import lombok.extern.slf4j.Slf4j;
import net.devguard.scanner.dal.api.ImageArchiveSource;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;

/**
 * Downloads image archives from Module A:
 *
 * <pre>
 * GET {devguard.module-a.base-url}/internal/images/{imageId}/archive
 * X-Scanner-Token: {devguard.module-a.scanner-token}
 * </pre>
 *
 * Service-to-service call: the shared token is the only authentication.
 * The body is streamed, never buffered in memory, so large archives are fine.
 */
@Component
@Slf4j
public class ModuleAArchiveClient implements ImageArchiveSource {

    static final String TOKEN_HEADER = "X-Scanner-Token";

    private final String baseUrl;
    private final String token;
    private final Duration timeout;
    private final HttpClient http;

    public ModuleAArchiveClient(
            @Value("${devguard.module-a.base-url:http://localhost:8080/api}") String baseUrl,
            @Value("${devguard.module-a.scanner-token:devguard-scanner-token}") String token,
            @Value("${devguard.module-a.download-timeout-seconds:600}") long timeoutSeconds) {
        this.baseUrl = baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl;
        this.token = token;
        this.timeout = Duration.ofSeconds(timeoutSeconds);
        this.http = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(10))
                .followRedirects(HttpClient.Redirect.NORMAL)
                .build();
    }

    @Override
    public InputStream openArchive(Long imageId) throws IOException {
        if (imageId == null) {
            throw new IOException("No image id to download");
        }
        URI uri = URI.create(baseUrl + "/internal/images/" + imageId + "/archive");
        HttpRequest request = HttpRequest.newBuilder(uri)
                .header(TOKEN_HEADER, token)
                .timeout(timeout)
                .GET()
                .build();
        HttpResponse<InputStream> response;
        try {
            response = http.send(request, HttpResponse.BodyHandlers.ofInputStream());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("Archive download interrupted for image " + imageId, e);
        } catch (IOException e) {
            throw new IOException("Module A unreachable at " + uri + ": " + e.getMessage(), e);
        }

        int status = response.statusCode();
        if (status == 200) {
            log.info("Downloading archive of image {} from {}", imageId, uri);
            return response.body();
        }
        String detail = readSome(response.body());
        if (status == 401 || status == 403) {
            throw new IOException("Module A rejected the scanner token (HTTP " + status
                    + ") for image " + imageId);
        }
        if (status == 404) {
            throw new IOException("Module A has no archive for image " + imageId + " (HTTP 404)");
        }
        throw new IOException("Archive download failed for image " + imageId + ": HTTP " + status
                + (detail.isBlank() ? "" : " - " + detail));
    }

    private static String readSome(InputStream body) {
        try (InputStream in = body) {
            return new String(in.readNBytes(300), StandardCharsets.UTF_8).trim();
        } catch (IOException e) {
            return "";
        }
    }
}
