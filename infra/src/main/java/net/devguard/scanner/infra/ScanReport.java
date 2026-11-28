package net.devguard.scanner.infra;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;
import java.util.List;

/**
 * Result of one scanner execution: the vulnerabilities found in an image.
 */
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class ScanReport {

    private String imageName;
    private String imageTag;

    /** Which scanner produced the report, e.g. {@code trivy} or {@code stub}. */
    private String scanner;

    /** Scanner name and version, e.g. {@code Trivy 0.76.2}. */
    private String scannerVersion;

    private LocalDateTime scannedAt;

    private List<DetectedVulnerability> vulnerabilities;
}
