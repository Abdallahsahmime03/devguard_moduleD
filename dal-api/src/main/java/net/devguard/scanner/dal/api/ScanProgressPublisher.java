package net.devguard.scanner.dal.api;

import net.devguard.scanner.infra.ScanProgressEvent;

/**
 * Outbound capability contract: report the progress of a Module A scan run
 * ({@code devguard.scan.progress}). Absent when messaging is disabled.
 */
public interface ScanProgressPublisher {

    void publish(ScanProgressEvent event);
}
