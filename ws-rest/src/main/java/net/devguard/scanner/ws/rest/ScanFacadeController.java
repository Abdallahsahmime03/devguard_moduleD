package net.devguard.scanner.ws.rest;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import net.devguard.scanner.service.api.ScanModule;
import net.devguard.scanner.service.api.ScanFacadeService.FindingDto;
import net.devguard.scanner.service.api.ScanFacadeService.ScanSummary;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

/**
 * Scan contract endpoints for the {@code analysis} module
 * ({@code CLAIR_CONTRACT.md}). JSON field names match the contract records.
 *
 * <pre>
 * GET /api/contract/scans                    -> [ScanSummary]
 * GET /api/contract/scans/{scanId}           -> ScanSummary + "findings" (contract section 2 JSON)
 * GET /api/contract/scans/{scanId}/summary   -> ScanSummary          (404 when unknown)
 * GET /api/contract/scans/{scanId}/findings  -> [FindingDto]         (404 when unknown)
 * </pre>
 */
@RestController
@RequestMapping("/contract/scans")
@RequiredArgsConstructor
@Tag(name = "Scan contract", description = "ScanFacadePort contract consumed by the analysis module")
public class ScanFacadeController {

    private final ScanModule facade;

    /** Contract section 2 JSON: the summary fields followed by {@code findings}. */
    public record ScanReportDto(
            String scanId,
            String image,
            String scannerVersion,
            String scanDate,
            String status,
            List<FindingDto> findings
    ) {}

    @GetMapping
    @Operation(summary = "List scan summaries (newest first)")
    public List<ScanSummary> list() {
        return facade.listScanSummaries();
    }

    @GetMapping("/{scanId}")
    @Operation(summary = "Full scan report: summary + findings, as in the contract JSON")
    public ResponseEntity<?> report(@PathVariable String scanId) {
        return facade.getScanSummary(scanId)
                .<ResponseEntity<?>>map(s -> ResponseEntity.ok(new ScanReportDto(
                        s.scanId(), s.image(), s.scannerVersion(), s.scanDate(), s.status(),
                        facade.getFindings(scanId))))
                .orElseGet(() -> notFound(scanId));
    }

    @GetMapping("/{scanId}/summary")
    @Operation(summary = "getScanSummary(scanId)")
    public ResponseEntity<?> summary(@PathVariable String scanId) {
        return facade.getScanSummary(scanId)
                .<ResponseEntity<?>>map(ResponseEntity::ok)
                .orElseGet(() -> notFound(scanId));
    }

    @GetMapping("/{scanId}/findings")
    @Operation(summary = "getFindings(scanId)")
    public ResponseEntity<?> findings(@PathVariable String scanId) {
        if (facade.getScanSummary(scanId).isEmpty()) {
            return notFound(scanId);
        }
        return ResponseEntity.ok(facade.getFindings(scanId));
    }

    private static ResponseEntity<Map<String, String>> notFound(String scanId) {
        return ResponseEntity.status(HttpStatus.NOT_FOUND)
                .body(Map.of("error", "Scan introuvable", "scanId", scanId));
    }
}
