package net.devguard.scanner.infra;

import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;

/**
 * A scan execution requested for one Docker image.
 *
 * Module D receives scan requests (REST or messaging), executes them through
 * the scanner port (Trivy) and keeps track of the attempt lifecycle:
 * PENDING -> RUNNING -> COMPLETED | FAILED, with automatic retries on failure.
 */
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder(toBuilder = true)
public class ScanJob {

    private Long id;

    /** Identifier of the owning project (owned by Module A). */
    @NotBlank(message = "Project id is required")
    private String projectId;

    @NotBlank(message = "Image name is required")
    private String imageName;

    /** Image tag, defaults to {@code latest}. */
    private String imageTag;

    @NotNull(message = "Status is required")
    private ScanStatus status;

    /** Number of execution attempts started so far. */
    @Min(0)
    private int attempts;

    /** Number of new attempts allowed after a technical failure. */
    @Min(0)
    private Integer maxRetries;

    /** Where the image is read from (local daemon, registry or uploaded archive). */
    private ImageSource imageSource;

    /** Local path of the uploaded archive while it waits to be scanned (ARCHIVE only). */
    private String archivePath;

    /** Module A scan run this job executes (null for scans started through REST). */
    private Long externalRunId;

    /** Module A attempt number; (externalRunId, externalAttempt) is unique. */
    private Integer externalAttempt;

    /** Module A image id, used to download the archive. */
    private Long externalImageId;

    /** Expected SHA-256 of the downloaded archive. */
    private String artifactDigest;

    /** Original archive file name announced by Module A. */
    private String artifactFileName;

    /** Last technical error, kept for diagnostics. */
    private String errorMessage;

    /** Scanner name and version that produced the stored results, e.g. Trivy 0.76.2. */
    private String scannerVersion;

    private LocalDateTime createdAt;
    private LocalDateTime startedAt;
    private LocalDateTime completedAt;
    private LocalDateTime updatedAt;

    /** Full image reference, e.g. {@code library/nginx:latest}. */
    public String getImageReference() {
        return imageName + ":" + (imageTag == null || imageTag.isBlank() ? "latest" : imageTag);
    }
}
