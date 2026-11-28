package net.devguard.scanner.infra;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

/**
 * Scan request published by Module A on {@code devguard.scan.requests}
 * (schema 1.0). It carries metadata only: the image archive itself is
 * downloaded from Module A with {@link #imageId}.
 *
 * {@code (scanRunId, attempt)} is the correlation key: the same pair may be
 * delivered more than once and must be handled only once.
 */
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class ScanRunRequest {

    /** Module A's scan run id; echoed in every progress event. */
    private Long scanRunId;

    /** Module A's image id, used to download the archive. */
    private Long imageId;

    private String imageName;
    private String imageTag;

    /** Original archive file name, e.g. {@code nginx.tar}. */
    private String artifactFileName;

    private Long artifactSizeBytes;

    /** SHA-256 (hex) of the archive, verified after download. */
    private String artifactDigest;

    /** 1 for the first try, 2 for the first retry, ... (retries are Module A's decision). */
    private Integer attempt;

    /** Message schema version, currently {@code 1.0}. */
    private String schemaVersion;

    /** UTC time Module A sent the request. */
    private String requestTime;
}
