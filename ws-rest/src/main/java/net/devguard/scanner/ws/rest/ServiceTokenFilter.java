package net.devguard.scanner.ws.rest;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.List;

/**
 * Service-to-service protection of Module D's HTTP API.
 *
 * Every caller (Module A, the AI advisor, the frontend proxy) sends the shared
 * secret in {@code X-Scanner-Token}; anything else gets {@code 401}. The value
 * comes from {@code devguard.api.token} (env {@code DEVGUARD_API_TOKEN}).
 * An empty value turns the check off (tests, local experiments).
 *
 * Left open: the health check and the API documentation.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 10)
@Slf4j
public class ServiceTokenFilter extends OncePerRequestFilter {

    public static final String HEADER = "X-Scanner-Token";

    private static final List<String> OPEN_PREFIXES = List.of(
            "/actuator/health", "/swagger-ui", "/api-docs", "/v3/api-docs");

    private final byte[] expected;

    public ServiceTokenFilter(@Value("${devguard.api.token:}") String token) {
        this.expected = token == null || token.isBlank() ? null : token.getBytes(StandardCharsets.UTF_8);
        if (expected == null) {
            log.warn("devguard.api.token is empty: the HTTP API is NOT protected");
        }
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        if (expected == null || HttpMethod.OPTIONS.matches(request.getMethod())) {
            return true;
        }
        String path = request.getRequestURI().substring(request.getContextPath().length());
        return OPEN_PREFIXES.stream().anyMatch(path::startsWith);
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String sent = request.getHeader(HEADER);
        if (sent != null && MessageDigest.isEqual(expected, sent.getBytes(StandardCharsets.UTF_8))) {
            chain.doFilter(request, response);
            return;
        }
        log.warn("Rejected {} {} from {}: {} header", request.getMethod(), request.getRequestURI(),
                request.getRemoteAddr(), sent == null ? "missing" : "wrong");
        response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.getWriter().write("{\"error\":\"Missing or invalid " + HEADER + " header\"}");
    }
}
