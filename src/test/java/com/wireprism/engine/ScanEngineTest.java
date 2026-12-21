package com.wireprism.engine;

import com.wireprism.config.ScanConfig;
import com.wireprism.config.ScopeValidator;
import com.wireprism.http.HttpClientService;
import com.wireprism.http.JdkHttpClientService;
import com.wireprism.model.Confidence;
import com.wireprism.model.CvssV31Calculator;
import com.wireprism.model.Finding;
import com.wireprism.model.HttpMethod;
import com.wireprism.model.HttpResponse;
import com.wireprism.model.ReportFormat;
import com.wireprism.model.ScanReport;
import com.wireprism.model.Severity;
import com.wireprism.model.TargetEndpoint;
import com.wireprism.modules.SqlInjectionScanner;
import com.wireprism.modules.VulnerabilityModule;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ScanEngineTest {

    @Test
    void sharesSingleBaselineRequestDeduplicatesSortsAndIsolatesFaultyModule(@TempDir Path tempDir) throws Exception {
        try (MockWebServer server = new MockWebServer()) {
            server.start(java.net.InetAddress.getByName("127.0.0.1"), 0);
            server.enqueue(new MockResponse()
                    .setResponseCode(200)
                    .setHeader("Content-Type", "text/html; charset=UTF-8")
                    .setBody("ok"));

            String url = "http://127.0.0.1:" + server.getPort() + "/page";
            TargetEndpoint target = new TargetEndpoint(java.net.URI.create(url), url);
            ScopeValidator validator = new ScopeValidator(List.of("127.0.0.1"), true);

            VulnerabilityModule lowMod = stubModule("low-mod", (t, r) -> List.of(
                    new Finding("R-LOW", "low-mod", "Low issue", Severity.LOW, Confidence.HIGH,
                            CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"),
                            t.sanitizedUrl(), "ev-low", "desc", "fix", List.of(), List.of())
            ));
            VulnerabilityModule dupHighMod = stubModule("high-mod", (t, r) -> {
                Finding high = new Finding("R-HIGH", "high-mod", "High issue", Severity.HIGH, Confidence.HIGH,
                        CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
                        t.sanitizedUrl(), "ev-high", "desc", "fix", List.of(), List.of());
                return List.of(high, high); // duplicate should collapse
            });
            VulnerabilityModule brokenMod = stubModule("broken-mod", (t, r) -> {
                throw new IllegalStateException("Boom\r\ninjected");
            });

            ScanConfig config = new ScanConfig(
                    List.of(target), List.of("127.0.0.1"), true, null, HttpMethod.GET, Map.of(),
                    List.of("low-mod", "high-mod", "broken-mod"),
                    2, true, 0L, 5, 2, 64, Set.of(ReportFormat.JSON), tempDir, Severity.HIGH, false, true);

            ScanReport report;
            try (JdkHttpClientService client = new JdkHttpClientService(validator, null, 5, 2, 64)) {
                report = new ScanEngine(client, List.of(lowMod, dupHighMod, brokenMod), config).execute();
            }

            assertEquals(1, server.getRequestCount(), "Must execute exactly one baseline HTTP request per target");
            assertEquals(2, report.findings().size(), "Duplicate findings must be deduplicated");
            assertEquals("R-HIGH", report.findings().get(0).ruleId());
            assertEquals("R-LOW", report.findings().get(1).ruleId());
            assertEquals(1, report.warnings().size());
            assertEquals("broken-mod", report.warnings().getFirst().moduleId());
        }
    }

    @Test
    void enforcesRateLimitAcrossTargets(@TempDir Path tempDir) throws Exception {
        try (MockWebServer server = new MockWebServer()) {
            server.start(java.net.InetAddress.getByName("127.0.0.1"), 0);
            server.enqueue(new MockResponse().setResponseCode(200).setBody("1"));
            server.enqueue(new MockResponse().setResponseCode(200).setBody("2"));

            String url1 = "http://127.0.0.1:" + server.getPort() + "/1";
            String url2 = "http://127.0.0.1:" + server.getPort() + "/2";
            List<TargetEndpoint> targets = List.of(
                    new TargetEndpoint(java.net.URI.create(url1), url1),
                    new TargetEndpoint(java.net.URI.create(url2), url2)
            );
            ScanConfig config = new ScanConfig(
                    targets, List.of("127.0.0.1"), true, null, HttpMethod.GET, Map.of(),
                    List.of("noop"), 2, false, 150L, 5, 0, 64, Set.of(ReportFormat.JSON), tempDir, null, false, true);

            ScopeValidator validator = new ScopeValidator(List.of("127.0.0.1"), true);
            long startMs = System.currentTimeMillis();
            try (JdkHttpClientService client = new JdkHttpClientService(validator, null, 5, 0, 64)) {
                ScanReport report = new ScanEngine(client, List.of(stubModule("noop", (t, r) -> List.of())), config).execute();
                assertEquals(2, report.summary().targetsSucceeded());
            }
            long elapsedMs = System.currentTimeMillis() - startMs;
            assertTrue(elapsedMs >= 130L, "Expected monotonic rate limiter pacing; elapsed=" + elapsedMs + "ms");
        }
    }

    @Test
    void recordsUnreachableTargetsCleanly(@TempDir Path tempDir) {
        TargetEndpoint target = new TargetEndpoint(
                java.net.URI.create("http://127.0.0.1:1/unreachable"), "http://127.0.0.1:1/unreachable");
        ScanConfig config = new ScanConfig(
                List.of(target), List.of("127.0.0.1"), true, null, HttpMethod.GET, Map.of(),
                List.of("noop"), 1, false, 0L, 3, 0, 64, Set.of(ReportFormat.JSON), tempDir, Severity.HIGH, false, true);
        HttpClientService failing = req -> {
            throw new IOException("Connection refused");
        };
        ScanReport report = new ScanEngine(failing, List.of(stubModule("noop", (t, r) -> List.of())), config).execute();
        assertEquals(0, report.summary().targetsSucceeded());
        assertEquals(1, report.summary().targetsFailed());
        assertEquals(1, report.errors().size());
    }

    @Test
    void preservesDistinctDbErrorFindingsOnShortBodyAndAvoidsDedupKeyCollision(@TempDir Path tempDir) throws Exception {
        try (MockWebServer server = new MockWebServer()) {
            server.start(java.net.InetAddress.getByName("127.0.0.1"), 0);
            server.enqueue(new MockResponse()
                    .setResponseCode(200)
                    .setHeader("Content-Type", "text/html; charset=UTF-8")
                    .setBody("Error: java.sql.SQLException: ORA-01756: quoted string not properly terminated"));

            String url = "http://127.0.0.1:" + server.getPort() + "/err";
            TargetEndpoint target = new TargetEndpoint(java.net.URI.create(url), url);
            ScopeValidator validator = new ScopeValidator(List.of("127.0.0.1"), true);
            ScanConfig config = new ScanConfig(
                    List.of(target), List.of("127.0.0.1"), true, null, HttpMethod.GET, Map.of(),
                    List.of(SqlInjectionScanner.ID), 2, false, 0L, 5, 0, 64,
                    Set.of(ReportFormat.JSON), tempDir, Severity.HIGH, false, true);

            ScanReport report;
            try (JdkHttpClientService client = new JdkHttpClientService(validator, null, 5, 0, 64)) {
                report = new ScanEngine(client, List.of(new SqlInjectionScanner()), config).execute();
            }

            assertEquals(2, report.findings().size(), "Distinct DB signatures in a short body must not collapse");
            assertTrue(report.findings().stream().anyMatch(f -> f.ruleId().equals("SQLI-PASSIVE-JDBC_SQLEXCEPTION")));
            assertTrue(report.findings().stream().anyMatch(f -> f.ruleId().equals("SQLI-PASSIVE-ORACLE_ORA_ERROR")));
        }

        var cvss = CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N");
        Finding f1 = new Finding("A|B", "m", "t", Severity.LOW, Confidence.HIGH, cvss, "C", "D", "", "", List.of(), List.of());
        Finding f2 = new Finding("A", "m", "t", Severity.LOW, Confidence.HIGH, cvss, "B|C", "D", "", "", List.of(), List.of());
        assertNotEquals(f1.deduplicationKey(), f2.deduplicationKey());
    }

    @Test
    void enforcesRateLimitUpperBoundAndIncludesPacingInTimeoutBudget(@TempDir Path tempDir) {
        TargetEndpoint t1 = new TargetEndpoint(
                java.net.URI.create("https://example.com/1"), "https://example.com/1");
        TargetEndpoint t2 = new TargetEndpoint(
                java.net.URI.create("https://example.com/2"), "https://example.com/2");

        assertThrows(IllegalArgumentException.class, () -> new ScanConfig(
                List.of(t1), List.of("example.com"), false, null, HttpMethod.GET, Map.of(),
                List.of("noop"), 1, false, ScanConfig.MAX_RATE_LIMIT_MS + 1L, 5, 0, 64,
                Set.of(ReportFormat.JSON), tempDir, Severity.HIGH, false, true));

        ScanConfig paced = new ScanConfig(
                List.of(t1, t2), List.of("example.com"), false, null, HttpMethod.GET, Map.of(),
                List.of("noop"), 2, true, 6500L, 1, 0, 64,
                Set.of(ReportFormat.JSON), tempDir, Severity.HIGH, false, true);
        assertEquals(13L, ScanEngine.computePerTargetTimeoutSec(paced));

        HttpClientService okClient = req -> new HttpResponse(
                req.uri(), 200, Map.of("Content-Type", List.of("text/plain")), "ok", false, 1L, List.of());
        ScanReport report = new ScanEngine(okClient, List.of(stubModule("noop", (t, r) -> List.of())), paced).execute();
        assertEquals(2, report.summary().targetsSucceeded());
        assertEquals(0, report.summary().targetsFailed());
    }

    private static VulnerabilityModule stubModule(
            String id,
            java.util.function.BiFunction<TargetEndpoint, HttpResponse, List<Finding>> fn
    ) {
        return new VulnerabilityModule() {
            @Override
            public String id() {
                return id;
            }

            @Override
            public String name() {
                return id;
            }

            @Override
            public String description() {
                return "Test module";
            }

            @Override
            public List<Finding> scan(TargetEndpoint target, HttpResponse response) {
                return fn.apply(target, response);
            }
        };
    }
}
