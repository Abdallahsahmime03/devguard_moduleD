package net.devguard.scanner.dal.trivy;

import net.devguard.scanner.dal.api.ScannerException;
import net.devguard.scanner.infra.DetectedVulnerability;
import net.devguard.scanner.infra.Severity;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies the Trivy report mapping without requiring a Trivy installation
 * or a Docker engine: the JSON fixtures mirror the real {@code --format json}
 * output of the engine.
 */
class TrivyScannerAdapterTest {

    @Test
    void trivyJsonReportIsMappedOntoVulnerabilities() throws Exception {
        String json = """
                {
                  "SchemaVersion": 2,
                  "ArtifactName": "nginx:1.25.3",
                  "Results": [
                    {
                      "Target": "nginx:1.25.3 (debian 12.6)",
                      "Class": "os-pkgs",
                      "Type": "debian",
                      "Vulnerabilities": [
                        {
                          "VulnerabilityID": "CVE-2024-5535",
                          "PkgName": "openssl",
                          "InstalledVersion": "3.0.14-1~deb12u1",
                          "FixedVersion": "3.0.15-1~deb12u1",
                          "Severity": "CRITICAL",
                          "Description": "A vulnerability in OpenSSL allows buffer underrun.",
                          "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2024-5535"
                        },
                        {
                          "VulnerabilityID": "CVE-2024-2511",
                          "PkgName": "libssl3",
                          "Severity": "HIGH",
                          "Title": "Unbounded memory growth"
                        }
                      ]
                    },
                    {
                      "Target": "package-lock.json",
                      "Class": "lang-pkgs",
                      "Type": "npm",
                      "Vulnerabilities": null
                    }
                  ]
                }
                """;

        List<DetectedVulnerability> found = TrivyScannerAdapter.parseReport(json);

        assertEquals(2, found.size());

        DetectedVulnerability critical = found.get(0);
        assertEquals("CVE-2024-5535", critical.getCveId());
        assertEquals(Severity.CRITICAL, critical.getSeverity());
        assertEquals("openssl", critical.getPackageName());
        assertEquals("3.0.14-1~deb12u1", critical.getPackageVersion());
        assertEquals("3.0.15-1~deb12u1", critical.getFixedInVersion());
        assertTrue(critical.getDescription().contains("OpenSSL"));
        assertEquals("https://avd.aquasec.com/nvd/cve-2024-5535", critical.getLink());
        assertEquals("debian", critical.getDistribution());

        DetectedVulnerability high = found.get(1);
        assertEquals(Severity.HIGH, high.getSeverity());
        assertNull(high.getFixedInVersion());
        assertEquals("Unbounded memory growth", high.getDescription());
        assertNull(high.getLink());
    }

    @Test
    void blankOrResultlessOutputMeansNoVulnerabilities() throws Exception {
        assertTrue(TrivyScannerAdapter.parseReport("").isEmpty());
        assertTrue(TrivyScannerAdapter.parseReport("{\"Results\": null}").isEmpty());
        assertTrue(TrivyScannerAdapter.parseReport("{\"SchemaVersion\": 2}").isEmpty());
    }

    @Test
    void unknownSeverityFallsBackToUnknownLevel() throws Exception {
        String json = """
                {"Results":[{"Target":"img","Type":"debian","Vulnerabilities":[
                  {"VulnerabilityID":"CVE-2024-0001","PkgName":"x","Severity":"NEGLIGIBLE"}]}]}
                """;

        List<DetectedVulnerability> found = TrivyScannerAdapter.parseReport(json);

        assertEquals(1, found.size());
        assertEquals(Severity.UNKNOWN, found.get(0).getSeverity());
    }

    @Test
    void unparsableOutputIsReportedAsScannerFailure() {
        assertThrows(ScannerException.class,
                () -> TrivyScannerAdapter.parseReport("this is not json"));
    }

    @Test
    void missingBinaryIsReportedAsScannerFailure() throws Exception {
        TrivyScannerAdapter adapter = new TrivyScannerAdapter();
        set(adapter, "binary", "devguard-trivy-binary-that-does-not-exist");
        set(adapter, "timeoutSeconds", 5L);

        ScannerException error = assertThrows(ScannerException.class,
                () -> adapter.scan("nginx", "latest"));

        assertTrue(error.getMessage().contains("devguard-trivy-binary-that-does-not-exist"));
    }

    private void set(Object target, String fieldName, Object value) throws Exception {
        Field field = target.getClass().getDeclaredField(fieldName);
        field.setAccessible(true);
        field.set(target, value);
    }
}
