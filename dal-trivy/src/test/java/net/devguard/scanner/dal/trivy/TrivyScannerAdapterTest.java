package net.devguard.scanner.dal.trivy;

import net.devguard.scanner.dal.api.ScannerException;
import net.devguard.scanner.infra.DetectedVulnerability;
import net.devguard.scanner.infra.ImageSource;
import net.devguard.scanner.infra.ScanTarget;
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
    void commandScansVulnerabilitiesOnlyWithTheConfiguredTimeout() throws Exception {
        TrivyScannerAdapter adapter = new TrivyScannerAdapter();
        Field binary = TrivyScannerAdapter.class.getDeclaredField("binary");
        binary.setAccessible(true);
        binary.set(adapter, "trivy");
        Field timeout = TrivyScannerAdapter.class.getDeclaredField("timeoutSeconds");
        timeout.setAccessible(true);
        timeout.set(adapter, 600L);

        List<String> base = List.of("trivy", "image", "--format", "json", "--scanners", "vuln",
                "--timeout", "600s", "--quiet", "--no-progress");

        assertEquals(concat(base, "nginx:1.24"),
                adapter.buildCommand(ScanTarget.builder().imageName("nginx").imageTag("1.24").build()));

        assertEquals(concat(base, "--image-src", "remote", "ghcr.io/acme/app:2.0"),
                adapter.buildCommand(ScanTarget.builder().imageName("ghcr.io/acme/app").imageTag("2.0")
                        .source(ImageSource.REGISTRY).build()));

        assertEquals(concat(base, "--input", "/data/app.tar"),
                adapter.buildCommand(ScanTarget.builder().imageName("app").imageTag("latest")
                        .source(ImageSource.ARCHIVE).archivePath("/data/app.tar").build()));
    }

    @Test
    void registryCredentialsGoToTheEnvironmentNeverToTheCommandLine() throws Exception {
        TrivyScannerAdapter adapter = new TrivyScannerAdapter();
        Field binary = TrivyScannerAdapter.class.getDeclaredField("binary");
        binary.setAccessible(true);
        binary.set(adapter, "trivy");

        ScanTarget privateImage = ScanTarget.builder().imageName("ghcr.io/acme/app").imageTag("2.0")
                .source(ImageSource.REGISTRY).registryUsername("bot").registryPassword("s3cret").build();

        assertEquals(java.util.Map.of("TRIVY_USERNAME", "bot", "TRIVY_PASSWORD", "s3cret"),
                TrivyScannerAdapter.credentialEnvironment(privateImage));
        assertTrue(adapter.buildCommand(privateImage).stream().noneMatch(a -> a.contains("s3cret")));
        assertTrue(!privateImage.toString().contains("s3cret"));
        assertTrue(TrivyScannerAdapter.credentialEnvironment(
                ScanTarget.builder().imageName("nginx").imageTag("1").registryUsername("bot")
                        .registryPassword("x").build()).isEmpty());
    }

    private static List<String> concat(List<String> base, String... extra) {
        List<String> all = new java.util.ArrayList<>(base);
        all.addAll(List.of(extra));
        return all;
    }

    @Test
    void layerAndScannerVersionAreMappedForTheAnalysisContract() throws Exception {
        String json = """
                {
                  "SchemaVersion": 2,
                  "Trivy": {"Version": "0.76.2"},
                  "Results": [
                    {
                      "Target": "postgres:16-alpine (alpine 3.24.4)",
                      "Type": "alpine",
                      "Vulnerabilities": [
                        {
                          "VulnerabilityID": "CVE-2025-0001",
                          "PkgName": "libcrypto3",
                          "Severity": "HIGH",
                          "Layer": {"Digest": "sha256:881fc9", "DiffID": "sha256:75f1d9"}
                        },
                        {
                          "VulnerabilityID": "CVE-2025-0002",
                          "PkgName": "busybox",
                          "Severity": "LOW"
                        }
                      ]
                    }
                  ]
                }
                """;

        List<DetectedVulnerability> found = TrivyScannerAdapter.parseReport(json);
        assertEquals("layer:sha256:75f1d9", found.get(0).getLayerOrSource());
        assertEquals("source:postgres:16-alpine (alpine 3.24.4)", found.get(1).getLayerOrSource());

        assertEquals("Trivy 0.76.2", TrivyScannerAdapter.parseScannerVersion(json));
        assertEquals("Trivy", TrivyScannerAdapter.parseScannerVersion("{}"));
    }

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
