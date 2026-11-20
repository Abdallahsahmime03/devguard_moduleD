package net.devguard.scanner.dal.api;

/**
 * A remote scanner (Trivy) could not produce a report.
 *
 * This is an expected, retryable failure: it is checked so that business
 * workflows decide explicitly whether to retry the scan.
 */
public class ScannerException extends Exception {

    public ScannerException(String message) {
        super(message);
    }

    public ScannerException(String message, Throwable cause) {
        super(message, cause);
    }
}
