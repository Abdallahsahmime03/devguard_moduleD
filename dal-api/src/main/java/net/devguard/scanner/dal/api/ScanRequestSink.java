package net.devguard.scanner.dal.api;

import net.devguard.scanner.infra.ScanRunRequest;

/**
 * Inbound contract consumed by the messaging adapter.
 *
 * The Kafka listener lives in {@code dal-messaging}, whose allowed
 * dependencies are {@code dal-api} and {@code infra} only. The listener
 * therefore depends on this port instead of the service facade, and the
 * business layer provides its implementation.
 */
public interface ScanRequestSink {

    /**
     * Accepts one Module A scan request. Returns once the request is stored
     * (the scan itself runs later), so the message offset can be committed.
     * Duplicate {@code (scanRunId, attempt)} deliveries are ignored.
     *
     * @throws IllegalArgumentException when mandatory fields are missing
     */
    void accept(ScanRunRequest request);
}
