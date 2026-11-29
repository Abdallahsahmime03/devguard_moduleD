package net.devguard.scanner.ws.rest;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import net.devguard.scanner.service.api.RunResultService.RunSummary;
import net.devguard.scanner.service.api.ScanFacadeService.FindingDto;
import net.devguard.scanner.service.api.ScanModule;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

/**
 * Results by Module A run id (the id Module A's web shell routes on).
 *
 * <pre>
 * GET /api/contract/runs           -> [RunSummary]           latest attempt per run, newest first
 * GET /api/contract/runs/{runId}   -> RunSummary + findings  (404 when unknown)
 * </pre>
 */
@RestController
@RequestMapping("/contract/runs")
@RequiredArgsConstructor
@Tag(name = "Results by Module A run", description = "Scan results looked up by Module A's scanRunId")
public class RunResultController {

    private final ScanModule scanModule;

    public record RunReportDto(
            long scanRunId,
            int attempt,
            String scanId,
            String image,
            String scannerVersion,
            String scanDate,
            String status,
            String error,
            int totalFindings,
            Map<String, Integer> severityCounts,
            List<FindingDto> findings
    ) {
        static RunReportDto of(RunSummary s, List<FindingDto> findings) {
            return new RunReportDto(s.scanRunId(), s.attempt(), s.scanId(), s.image(), s.scannerVersion(),
                    s.scanDate(), s.status(), s.error(), s.totalFindings(), s.severityCounts(), findings);
        }
    }

    @GetMapping
    @Operation(summary = "Latest attempt of every Module A run, newest first")
    public List<RunSummary> list() {
        return scanModule.listRuns();
    }

    @GetMapping("/{runId}")
    @Operation(summary = "Latest attempt of one run, with its findings")
    public ResponseEntity<?> run(@PathVariable String runId) {
        long id;
        try {
            id = Long.parseLong(runId.trim());
        } catch (NumberFormatException e) {
            return notFound(runId);
        }
        return scanModule.getRun(id)
                .<ResponseEntity<?>>map(s -> ResponseEntity.ok(RunReportDto.of(s, scanModule.getRunFindings(id))))
                .orElseGet(() -> notFound(runId));
    }

    private static ResponseEntity<Map<String, String>> notFound(String runId) {
        return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("error", "Run introuvable", "runId", runId));
    }
}
