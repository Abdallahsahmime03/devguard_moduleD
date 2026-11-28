package net.devguard.scanner.dal.http;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Runs against a real local HTTP server that mimics Module A's archive endpoint.
 */
class ModuleAArchiveClientTest {

    private static final byte[] ARCHIVE = "pretend-this-is-a-tarball".getBytes(StandardCharsets.UTF_8);

    private HttpServer server;
    private String baseUrl;

    @BeforeEach
    void startFakeModuleA() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/api/internal/images/", exchange -> {
            String path = exchange.getRequestURI().getPath();
            String token = exchange.getRequestHeaders().getFirst("X-Scanner-Token");
            int status;
            byte[] body;
            if (!"secret".equals(token)) {
                status = 401;
                body = "{\"error\":\"unauthorized\"}".getBytes(StandardCharsets.UTF_8);
            } else if (path.equals("/api/internal/images/4/archive")) {
                status = 200;
                body = ARCHIVE;
            } else {
                status = 404;
                body = new byte[0];
            }
            exchange.sendResponseHeaders(status, body.length == 0 ? -1 : body.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(body);
            }
        });
        server.start();
        baseUrl = "http://127.0.0.1:" + server.getAddress().getPort() + "/api/";
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    @Test
    void downloadsTheArchiveWithTheScannerToken() throws IOException {
        ModuleAArchiveClient client = new ModuleAArchiveClient(baseUrl, "secret", 30);
        try (InputStream in = client.openArchive(4L)) {
            assertArrayEquals(ARCHIVE, in.readAllBytes());
        }
    }

    @Test
    void wrongTokenAndUnknownImageAreReportedClearly() {
        IOException denied = assertThrows(IOException.class,
                () -> new ModuleAArchiveClient(baseUrl, "wrong", 30).openArchive(4L));
        assertTrue(denied.getMessage().contains("rejected the scanner token"), denied.getMessage());

        IOException missing = assertThrows(IOException.class,
                () -> new ModuleAArchiveClient(baseUrl, "secret", 30).openArchive(99L));
        assertTrue(missing.getMessage().contains("no archive for image 99"), missing.getMessage());
    }

    @Test
    void unreachableModuleAIsReported() {
        IOException down = assertThrows(IOException.class,
                () -> new ModuleAArchiveClient("http://127.0.0.1:1/api", "secret", 5).openArchive(4L));
        assertTrue(down.getMessage().contains("unreachable"), down.getMessage());
    }
}
