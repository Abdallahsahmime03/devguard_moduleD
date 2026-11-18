package net.devguard.scanner.infra;

/**
 * Technical state of a scan execution.
 *
 * Note that the technical state is independent from the security result:
 * a scan can complete successfully and still detect critical vulnerabilities.
 */
public enum ScanStatus {
    /** The scan request has been accepted and is waiting to run. */
    PENDING,
    /** The scan is currently being executed. */
    RUNNING,
    /** The scan finished; results are stored (vulnerabilities may exist). */
    COMPLETED,
    /** The scan failed technically and no retry is left. */
    FAILED
}
