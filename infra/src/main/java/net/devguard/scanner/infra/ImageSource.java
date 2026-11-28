package net.devguard.scanner.infra;

/**
 * Where the scanner reads the image from.
 */
public enum ImageSource {
    /** Trivy's default lookup order: local Docker daemon, containerd, podman, then registry. */
    AUTO,
    /** Pulled straight from a (cloud) container registry, never from a local daemon. */
    REGISTRY,
    /** An uploaded {@code docker save} / OCI archive (.tar, .tar.gz) stored by this module. */
    ARCHIVE
}
