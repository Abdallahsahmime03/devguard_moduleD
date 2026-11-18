package net.devguard.scanner.infra;

import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

/**
 * Request accepted by Module D to scan one Docker image.
 *
 * Sent by Module A (orchestration) over REST or over the scan-request topic,
 * or directly by a user launching a manual scan.
 */
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class SubmitScanRequest {

    /** Identifier of the owning project (owned by Module A). */
    @NotBlank(message = "Project id is required")
    private String projectId;

    @NotBlank(message = "Image name is required")
    private String imageName;

    /** Defaults to {@code latest} when omitted. */
    private String imageTag;

    /** New attempts allowed after a technical failure. Defaults to 1. */
    @Min(0)
    private Integer maxRetries;
}
