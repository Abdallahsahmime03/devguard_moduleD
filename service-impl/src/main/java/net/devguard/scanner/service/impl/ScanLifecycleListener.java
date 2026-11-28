package net.devguard.scanner.service.impl;

import net.devguard.scanner.infra.ScanJob;
import net.devguard.scanner.infra.ScanSummary;

/**
 * Observer of the scan lifecycle driven by {@link ScanRunner}. Observers are
 * side effects only: an exception they throw is logged and never changes the
 * scan outcome.
 */
public interface ScanLifecycleListener {

    /** Stored as PENDING and queued. */
    default void onAccepted(ScanJob job) {
    }

    /** An attempt started (PENDING -> RUNNING). */
    default void onRunning(ScanJob job) {
    }

    /** Results stored (RUNNING -> COMPLETED). */
    default void onCompleted(ScanJob job, ScanSummary summary) {
    }

    /**
     * An attempt failed.
     *
     * @param willRetry true when this module retries internally (back to PENDING),
     *                  false when the scan is FAILED for good
     */
    default void onFailed(ScanJob job, String error, boolean willRetry) {
    }
}
