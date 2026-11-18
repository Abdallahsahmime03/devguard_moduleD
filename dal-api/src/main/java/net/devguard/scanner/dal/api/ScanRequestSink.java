package net.devguard.scanner.dal.api;

import net.devguard.scanner.infra.SubmitScanRequest;

/**
 * Inbound contract consumed by the messaging adapter.
 *
 * The Kafka listener lives in {@code dal-messaging}, whose allowed
 * dependencies are {@code dal-api} and {@code infra} only. The listener
 * therefore depends on this port instead of the service facade, and the
 * business layer provides its implementation.
 */
public interface ScanRequestSink {

    void accept(SubmitScanRequest request);
}
