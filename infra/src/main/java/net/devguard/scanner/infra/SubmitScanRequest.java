package net.devguard.scanner.infra;

import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;
import lombok.ToString;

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

    /** Identifier of the owning project (owned by Module A). Optional: defaults to "default". */
    private String projectId;

    @NotBlank(message = "Image name is required")
    private String imageName;

    /** Defaults to {@code latest} when omitted. */
    private String imageTag;

    /** New attempts allowed after a technical failure. Defaults to 1. */
    @Min(0)
    private Integer maxRetries;

    /**
     * AUTO (default: local daemon first, then registry) or REGISTRY (always pull
     * from the registry, e.g. {@code ghcr.io/org/app}). Archives are uploaded
     * through {@code POST /scans/archive} instead.
     */
    private ImageSource imageSource;

    /** Optional private-registry user (REGISTRY only). Never stored. */
    private String registryUsername;

    /** Optional private-registry password or token (REGISTRY only). Never stored or logged. */
    @ToString.Exclude
    private String registryPassword;
}
