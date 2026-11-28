package net.devguard.scanner.service.impl;

import net.devguard.scanner.infra.ScanStatus;
import org.junit.jupiter.api.Test;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * Pure mapping rules of the analysis contract (no Spring, no database).
 */
class ScanFacadeMappingTest {

    @Test
    void scanIdsRoundTrip() {
        assertEquals("scan-001", ScanFacadeServiceImpl.toContractId(1L));
        assertEquals("scan-1234", ScanFacadeServiceImpl.toContractId(1234L));
        assertEquals(Optional.of(1L), ScanFacadeServiceImpl.fromContractId("scan-001"));
        assertEquals(Optional.of(7L), ScanFacadeServiceImpl.fromContractId("SCAN-7"));
        assertEquals(Optional.of(42L), ScanFacadeServiceImpl.fromContractId("42"));
        assertEquals(Optional.empty(), ScanFacadeServiceImpl.fromContractId("nginx"));
        assertEquals(Optional.empty(), ScanFacadeServiceImpl.fromContractId(null));
    }

    @Test
    void completedMapsToTerminated() {
        assertEquals("TERMINATED", ScanFacadeServiceImpl.toContractStatus(ScanStatus.COMPLETED));
        assertEquals("RUNNING", ScanFacadeServiceImpl.toContractStatus(ScanStatus.RUNNING));
        assertEquals("FAILED", ScanFacadeServiceImpl.toContractStatus(ScanStatus.FAILED));
    }

    @Test
    void descriptionIsCutToOneSentence() {
        assertEquals("Issue summary: overflow in X.",
                ScanFacadeServiceImpl.firstSentence("Issue summary: overflow in X.\n\nImpact summary: bad. More."));
        assertEquals("No full stop here", ScanFacadeServiceImpl.firstSentence("No full stop here"));
        assertNull(ScanFacadeServiceImpl.firstSentence("  "));
    }
}
