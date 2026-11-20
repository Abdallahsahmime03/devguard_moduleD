package net.devguard.scanner.infra;

/**
 * Severity levels of a detected vulnerability, as required by Module D.
 *
 * Trivy reports a normalized severity which is mapped onto this enum:
 * CRITICAL -> CRITICAL, HIGH -> HIGH, MEDIUM -> MEDIUM, LOW -> LOW,
 * anything else (including Unknown) -> UNKNOWN.
 */
public enum Severity {
    CRITICAL,
    HIGH,
    MEDIUM,
    LOW,
    UNKNOWN
}
