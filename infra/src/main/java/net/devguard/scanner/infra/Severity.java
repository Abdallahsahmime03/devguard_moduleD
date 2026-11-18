package net.devguard.scanner.infra;

/**
 * Severity levels of a detected vulnerability, as required by Module D.
 *
 * Clair reports a normalized severity which is mapped onto this enum:
 * Critical -> CRITICAL, High -> HIGH, Medium -> MEDIUM, Low/Negligible -> LOW,
 * anything else (including Unknown) -> UNKNOWN.
 */
public enum Severity {
    CRITICAL,
    HIGH,
    MEDIUM,
    LOW,
    UNKNOWN
}
