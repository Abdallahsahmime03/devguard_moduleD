package net.devguard.scanner.infra;

import lombok.Builder;
import lombok.ToString;
import lombok.Value;

/**
 * Everything the scanner needs to locate one image.
 *
 * Registry credentials only live in memory for the duration of a scan: they
 * are never persisted, logged or returned by the API.
 */
@Value
@Builder
public class ScanTarget {

    String imageName;
    String imageTag;

    @Builder.Default
    ImageSource source = ImageSource.AUTO;

    /** Local path of the stored archive, for {@link ImageSource#ARCHIVE}. */
    String archivePath;

    /** Optional private registry credentials, for {@link ImageSource#REGISTRY}. */
    String registryUsername;

    @ToString.Exclude
    String registryPassword;

    public String getReference() {
        return imageName + ":" + (imageTag == null || imageTag.isBlank() ? "latest" : imageTag);
    }

    public boolean hasCredentials() {
        return registryUsername != null && !registryUsername.isBlank()
                && registryPassword != null && !registryPassword.isEmpty();
    }
}
