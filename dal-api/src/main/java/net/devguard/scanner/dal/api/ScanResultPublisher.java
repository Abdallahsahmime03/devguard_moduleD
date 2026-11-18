package net.devguard.scanner.dal.api;

import net.devguard.scanner.infra.ScanJob;
import net.devguard.scanner.infra.ScanSummary;

/**
 * Outbound capability contract: notify the rest of the platform that a scan
 * finished, so that other modules (analysis tracking, AI advisor) can react.
 *
 * Implemented by the Kafka adapter; absent (and therefore skipped) when
 * messaging is disabled.
 */
public interface ScanResultPublisher {

    void publishScanCompleted(ScanJob job, ScanSummary summary);
}
