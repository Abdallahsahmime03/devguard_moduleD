package net.devguard.scanner.ws.rest;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import net.devguard.scanner.infra.ScanJob;
import net.devguard.scanner.infra.ScanSummary;
import net.devguard.scanner.infra.Severity;
import net.devguard.scanner.infra.SubmitScanRequest;
import net.devguard.scanner.infra.Vulnerability;
import net.devguard.scanner.service.api.ScanModule;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

/**
 * REST transport of Module D.
 *
 * Exposes the published {@link ScanService} facade only: submitting scan
 * requests and consulting stored results (state, attempts, vulnerabilities
 * per severity).
 */
@RestController
@RequestMapping("/scans")
@RequiredArgsConstructor
@Slf4j
@Tag(name = "Scan API", description = "Container security and vulnerability scanning (Module D)")
public class ScanController {

    private final ScanModule scanService;

    @PostMapping
    @Operation(summary = "Submit a Docker image scan request")
    public ResponseEntity<ScanJob> submit(@Valid @RequestBody SubmitScanRequest request) {
        log.info("REST: submitting scan for image {}", request.getImageName());
        return ResponseEntity.status(HttpStatus.CREATED).body(scanService.submitScan(request));
    }

    @GetMapping("/{id}")
    @Operation(summary = "Get the state and attempt history of a scan")
    public ResponseEntity<ScanJob> getById(@PathVariable Long id) {
        return scanService.getScan(id)
                .map(ResponseEntity::ok)
                .orElse(ResponseEntity.notFound().build());
    }

    @GetMapping
    @Operation(summary = "List scans, optionally filtered by project")
    public ResponseEntity<List<ScanJob>> list(@RequestParam(required = false) String projectId) {
        List<ScanJob> scans = projectId == null || projectId.isBlank()
                ? scanService.listScans()
                : scanService.listScansByProject(projectId);
        return ResponseEntity.ok(scans);
    }

    @GetMapping("/{id}/vulnerabilities")
    @Operation(summary = "Get the vulnerabilities detected by a scan, optionally filtered by severity")
    public ResponseEntity<List<Vulnerability>> vulnerabilities(@PathVariable Long id,
                                                               @RequestParam(required = false) Severity severity) {
        if (scanService.getScan(id).isEmpty()) {
            return ResponseEntity.notFound().build();
        }
        return ResponseEntity.ok(scanService.listVulnerabilities(id, severity));
    }

    @GetMapping("/{id}/summary")
    @Operation(summary = "Get the vulnerability counts per severity of a scan")
    public ResponseEntity<ScanSummary> summary(@PathVariable Long id) {
        try {
            return ResponseEntity.ok(scanService.getSummary(id));
        } catch (IllegalArgumentException e) {
            return ResponseEntity.notFound().build();
        }
    }

    @GetMapping("/count")
    @Operation(summary = "Get the total number of scans")
    public ResponseEntity<Long> count() {
        return ResponseEntity.ok(scanService.count());
    }

    /** Business validation errors (e.g. an unsupported image source) are client errors. */
    @ExceptionHandler(IllegalArgumentException.class)
    public ResponseEntity<Map<String, String>> badRequest(IllegalArgumentException e) {
        return ResponseEntity.badRequest().body(Map.of("error", e.getMessage()));
    }
}
