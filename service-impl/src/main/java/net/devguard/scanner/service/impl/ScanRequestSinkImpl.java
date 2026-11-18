package net.devguard.scanner.service.impl;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import net.devguard.scanner.dal.api.ScanRequestSink;
import net.devguard.scanner.infra.SubmitScanRequest;
import net.devguard.scanner.service.api.ScanService;
import org.springframework.stereotype.Component;

/**
 * Implementation of the inbound messaging contract: the Kafka listener in
 * {@code dal-messaging} depends on {@link ScanRequestSink} only, and this
 * class forwards received requests to the published service facade.
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class ScanRequestSinkImpl implements ScanRequestSink {

    private final ScanService scanService;

    @Override
    public void accept(SubmitScanRequest request) {
        log.info("Inbound scan request received for image {}", request.getImageName());
        scanService.submitScan(request);
    }
}
