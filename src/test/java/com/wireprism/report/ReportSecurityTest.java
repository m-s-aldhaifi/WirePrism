package com.wireprism.report;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.openhtmltopdf.util.XRLog;
import com.wireprism.config.Sanitizer;
import com.wireprism.model.Confidence;
import com.wireprism.model.CvssV31Calculator;
import com.wireprism.model.Finding;
import com.wireprism.model.ModuleWarning;
import com.wireprism.model.ReportFormat;
import com.wireprism.model.ScanReport;
import com.wireprism.model.ScanSummary;
import com.wireprism.model.Severity;
import com.wireprism.model.TargetError;
import com.wireprism.model.TargetScanResult;
import okhttp3.mockwebserver.MockWebServer;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.EnumMap;
import java.util.List;
import java.util.logging.Level;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ReportSecurityTest {

    @Test
    void escapesXssBlocksXxeAndSsrfAndProducesValidReports(@TempDir Path tempDir) throws Exception {
        try (MockWebServer ssrfTrap = new MockWebServer()) {
            ssrfTrap.start();
            String ssrfUrl = ssrfTrap.url("/ssrf").toString();
            String hostilePayload = "<script>alert(1)</script> <!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]> "
                    + "<img src=\"" + ssrfUrl + "\"/> " + "Z".repeat(400);

            String sanitizedTarget = Sanitizer.sanitizeUrl("https://example.com/app?token=TOP_SECRET_VALUE&page=1");
            Finding finding = new Finding(
                    "SQLI-PASSIVE-DB-ERROR",
                    "sqli-passive",
                    "Test " + hostilePayload,
                    Severity.MEDIUM,
                    Confidence.MEDIUM,
                    CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
                    sanitizedTarget,
                    Sanitizer.sanitizeEvidence(hostilePayload),
                    "Description " + hostilePayload,
                    "Remediation " + hostilePayload,
                    List.of("CWE-209"),
                    List.of("https://cwe.mitre.org/data/definitions/209.html")
            );

            EnumMap<Severity, Integer> counts = new EnumMap<>(Severity.class);
            counts.put(Severity.MEDIUM, 1);
            ScanSummary summary = new ScanSummary(1, 1, 0, 1, counts, 0, "MEDIUM", 42L);
            TargetScanResult targetResult = new TargetScanResult(
                    sanitizedTarget, sanitizedTarget, 200, false, 42L, List.of(), List.of(finding), List.of());
            ScanReport report = new ScanReport(
                    ScanReport.TOOL_NAME, ScanReport.TOOL_VERSION, Instant.parse("2026-12-19T12:00:00Z"),
                    ScanReport.SCAN_MODE, ScanReport.DEFAULT_DISCLAIMER, List.of("sqli-passive"),
                    summary, List.of(targetResult), List.of(finding), List.of(), List.of());

            Path htmlPath = new HtmlReportGenerator().generate(report, tempDir);
            String html = Files.readString(htmlPath, StandardCharsets.UTF_8);
            assertTrue(html.contains("default-src 'none'"));
            assertFalse(html.contains("<script>alert(1)</script>"));
            assertTrue(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
            assertFalse(html.contains("TOP_SECRET_VALUE"));
            assertTrue(html.contains("Baseline Posture Estimate"));

            Path pdfPath = new PdfReportGenerator().generate(report, tempDir);
            byte[] pdfBytes = Files.readAllBytes(pdfPath);
            assertTrue(pdfBytes.length > 500);
            String magic = new String(pdfBytes, 0, 4, StandardCharsets.US_ASCII);
            assertEquals("%PDF", magic);
            assertEquals(0, ssrfTrap.getRequestCount(), "PDF renderer must never make external HTTP/SSRF callbacks");

            ObjectMapper mapper = new ObjectMapper();
            Path jsonPath = new JsonReportGenerator().generate(report, tempDir);
            JsonNode json = mapper.readTree(jsonPath.toFile());
            assertEquals("WirePrism", json.get("toolName").asText());
            assertEquals(1, json.get("findings").size());
            assertFalse(jsonPath.toFile().length() == 0);
            assertTrue(json.get("findings").get(0).get("evidence").asText().length() <= Sanitizer.MAX_EVIDENCE_LENGTH);
            assertFalse(Files.readString(jsonPath, StandardCharsets.UTF_8).contains("TOP_SECRET_VALUE"));

            Path sarifPath = new SarifReportGenerator().generate(report, tempDir);
            JsonNode sarif = mapper.readTree(sarifPath.toFile());
            assertEquals(SarifReportGenerator.SARIF_SCHEMA, sarif.get("$schema").asText());
            assertEquals("2.1.0", sarif.get("version").asText());
            assertEquals("WirePrism", sarif.get("runs").get(0).get("tool").get("driver").get("name").asText());
            assertEquals(1, sarif.get("runs").get(0).get("tool").get("driver").get("rules").size());
            assertEquals(1, sarif.get("runs").get(0).get("results").size());
            assertEquals("warning", sarif.get("runs").get(0).get("results").get(0).get("level").asText());
            assertFalse(sarif.get("runs").get(0).get("results").get(0)
                    .get("partialFingerprints").get("wireprismFingerprint/v1").asText().isBlank());
            assertTrue(sarif.get("runs").get(0).get("results").get(0)
                    .get("partialFingerprints").get("primaryLocationLineHash") == null);
            assertTrue(sarif.get("runs").get(0).get("invocations").get(0).get("executionSuccessful").asBoolean());
            assertFalse(Files.readString(sarifPath, StandardCharsets.UTF_8).contains("TOP_SECRET_VALUE"));
            assertTrue(XRLog.isLoggingEnabled(), "XRLog must not be globally disabled");
        }
    }

    @Test
    void handlesIllegalXmlCharsIncludesSarifInvocationsAndWritesAtomically(@TempDir Path tempDir) throws Exception {
        String hostile = "bad\uFFFE\uFFFF\uD800\u202Etext";
        String url = Sanitizer.sanitizeUrl("https://example.com/?token=TOP_SECRET_2");
        var cvss = CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N");
        Finding f1 = new Finding("SQLI-PASSIVE-JDBC_SQLEXCEPTION", "sqli-passive", "JDBC " + hostile,
                Severity.MEDIUM, Confidence.MEDIUM, cvss, url, Sanitizer.sanitizeEvidence(hostile),
                "Desc " + hostile, "Fix", List.of("CWE-209"), List.of());
        Finding f2 = new Finding("SQLI-PASSIVE-ORACLE_ORA_ERROR", "sqli-passive", "Oracle " + hostile,
                Severity.MEDIUM, Confidence.MEDIUM, cvss, url, Sanitizer.sanitizeEvidence(hostile),
                "Desc " + hostile, "Fix", List.of("CWE-209"), List.of());
        Finding f3 = new Finding("INFO-SERVER-VERSION", "info-leak", "Software version disclosed in server header",
                Severity.LOW, Confidence.HIGH, cvss, url, "server: nginx/1.24.0", "Desc", "Fix", List.of("CWE-200"), List.of());
        Finding f4 = new Finding("INFO-SERVER-VERSION", "info-leak", "Software version disclosed in x-powered-by header",
                Severity.LOW, Confidence.HIGH, cvss, url, "x-powered-by: PHP/8.3", "Desc", "Fix", List.of("CWE-200"), List.of());

        EnumMap<Severity, Integer> counts = new EnumMap<>(Severity.class);
        counts.put(Severity.MEDIUM, 2);
        counts.put(Severity.LOW, 2);
        ScanSummary summary = new ScanSummary(2, 1, 1, 4, counts, 1, "MEDIUM", 10L);
        ScanReport report = new ScanReport(
                ScanReport.TOOL_NAME, ScanReport.TOOL_VERSION, Instant.parse("2026-12-19T12:00:00Z"),
                ScanReport.SCAN_MODE, ScanReport.DEFAULT_DISCLAIMER, List.of("sqli-passive", "info-leak"),
                summary, List.of(), List.of(f1, f2, f3, f4),
                List.of(new TargetError("https://fail.example/?key=TOP_SECRET_3", "timeout")),
                List.of(new ModuleWarning("broken", url, "boom\u001B[31m")));

        Path pdfPath = new PdfReportGenerator().generate(report, tempDir);
        byte[] pdfBytes = Files.readAllBytes(pdfPath);
        assertEquals("%PDF", new String(pdfBytes, 0, 4, StandardCharsets.US_ASCII));

        Path sarifPath = new SarifReportGenerator().generate(report, tempDir);
        String sarifRaw = Files.readString(sarifPath, StandardCharsets.UTF_8);
        assertFalse(sarifRaw.contains("TOP_SECRET_2"));
        assertFalse(sarifRaw.contains("TOP_SECRET_3"));
        JsonNode sarif = new ObjectMapper().readTree(sarifRaw);
        JsonNode rules = sarif.get("runs").get(0).get("tool").get("driver").get("rules");
        assertEquals(3, rules.size());
        JsonNode notifications = sarif.get("runs").get(0).get("invocations").get(0).get("toolExecutionNotifications");
        assertEquals(2, notifications.size());
        String warnText = notifications.get(1).get("message").get("text").asText();
        assertTrue(warnText.contains("boom"));
        assertFalse(warnText.contains("\u001B[31m"));
        assertFalse(warnText.contains("\u001B"));
        assertEquals("Software version disclosed in HTTP response header",
                rules.get(2).get("shortDescription").get("text").asText());

        // Emoji straddling MAX_EVIDENCE_LENGTH must still generate valid PDF.
        String emojiEvidence = "E".repeat(Sanitizer.MAX_EVIDENCE_LENGTH - 4) + "\uD83D\uDE00" + "X".repeat(20);
        Finding emojiFinding = new Finding("INFO-EMOJI", "info-leak", "Emoji test",
                Severity.INFO, Confidence.LOW, cvss, url, Sanitizer.sanitizeEvidence(emojiEvidence),
                "Desc", "Fix", List.of(), List.of());
        ScanSummary emojiSummary = new ScanSummary(1, 1, 0, 1, counts, 0, "INFO", 5L);
        ScanReport emojiReport = new ScanReport(
                ScanReport.TOOL_NAME, ScanReport.TOOL_VERSION, Instant.parse("2026-12-19T12:00:00Z"),
                ScanReport.SCAN_MODE, ScanReport.DEFAULT_DISCLAIMER, List.of("info-leak"),
                emojiSummary, List.of(), List.of(emojiFinding), List.of(), List.of());
        Path emojiPdf = new PdfReportGenerator().generate(emojiReport, tempDir);
        assertEquals("%PDF", new String(Files.readAllBytes(emojiPdf), 0, 4, StandardCharsets.US_ASCII));

        // Slf4jXrLogger drops INFO/FINE, forwards WARNING with ANSI/CRLF/throwable sanitized.
        Logger xrTestLogger = (Logger) LoggerFactory.getLogger("com.openhtmltopdf.test_cat");
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        xrTestLogger.addAppender(appender);
        try {
            PdfReportGenerator.Slf4jXrLogger bridge = new PdfReportGenerator.Slf4jXrLogger();
            bridge.log("test/cat", Level.INFO, "ignore-info");
            bridge.log("test/cat", Level.FINE, "ignore-fine");
            bridge.log("test/cat", Level.WARNING, "warn\r\n\u001B[31mmsg", new IOException("err\r\nline"));
            assertEquals(1, appender.list.size());
            String logged = appender.list.getFirst().getFormattedMessage();
            assertFalse(logged.contains("\r"));
            assertFalse(logged.contains("\n"));
            assertFalse(logged.contains("\u001B"));
            assertTrue(logged.contains("warn"));
            assertTrue(logged.contains("err"));
            assertTrue(appender.list.getFirst().getThrowableProxy() == null,
                    "Raw throwable must not bypass sanitization");
            assertFalse(bridge.isLogLevelEnabled(null));
        } finally {
            xrTestLogger.detachAppender(appender);
            appender.stop();
        }

        // Atomic write failure preserves existing file and cleans up temporary sibling file.
        Path target = tempDir.resolve("existing.pdf");
        Files.writeString(target, "ORIGINAL");
        assertThrows(IOException.class, () -> ReportContextSupport.writeAtomically(target, tmp -> {
            Files.writeString(tmp, "PARTIAL");
            throw new IOException("simulated render error");
        }));
        assertEquals("ORIGINAL", Files.readString(target, StandardCharsets.UTF_8));
        try (Stream<Path> files = Files.list(tempDir)) {
            assertFalse(files.anyMatch(p -> p.getFileName().toString().endsWith(".tmp")));
        }

        // Pre-existing symlink at report path is rejected (run last so atomic-write checks always execute).
        Path realTarget = tempDir.resolve("real-target.txt");
        Files.writeString(realTarget, "keep");
        Path symlinkReport = tempDir.resolve(ReportFormat.JSON.fileName());
        Files.deleteIfExists(symlinkReport);
        boolean symlinkCreated = false;
        try {
            Files.createSymbolicLink(symlinkReport, realTarget);
            symlinkCreated = true;
        } catch (UnsupportedOperationException | IOException ignored) {
            // Skip symlink check only if OS forbids creating symlinks.
        }
        Assumptions.assumeTrue(symlinkCreated, "OS does not permit creating symlinks in temp dir");
        assertThrows(IllegalArgumentException.class, () -> Sanitizer.safeReportFile(tempDir.toRealPath(), ReportFormat.JSON));
    }

    @Test
    void generalizesSarifRuleDescriptionsAndIncludesPdfParityMetadata(@TempDir Path tempDir) throws Exception {
        var cvss = CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N");
        String url = "https://example.com/page";
        List<Finding> findings = List.of(
                new Finding("CK-NO-HTTPONLY", "cookies", "Cookie missing HttpOnly attribute",
                        Severity.LOW, Confidence.HIGH, cvss, url, "Cookie: evil<img src",
                        "Cookie 'evil<img src' is readable by client-side JavaScript via document.cookie.",
                        "Add HttpOnly.", List.of("CWE-1004"), List.of("https://cwe.mitre.org/data/definitions/1004.html")),
                new Finding("CK-NO-SECURE", "cookies", "Cookie on HTTPS response missing Secure attribute",
                        Severity.MEDIUM, Confidence.HIGH, cvss, url, "Cookie: __Host-bad",
                        "Cookie '__Host-bad' set over HTTPS lacks the Secure attribute.",
                        "Add Secure.", List.of("CWE-614"), List.of("https://cwe.mitre.org/data/definitions/614.html")),
                new Finding("XSS-DEF-CSP-UNSAFE-EVAL", "xss-defense", "CSP permits 'unsafe-eval' in script-src-elem",
                        Severity.MEDIUM, Confidence.HIGH, cvss, url, "script-src-elem 'unsafe-eval'",
                        "Effective directive 'script-src-elem' allows dynamic code evaluation.",
                        "Remove 'unsafe-eval'.", List.of("CWE-693"), List.of("https://cwe.mitre.org/data/definitions/693.html")),
                new Finding("HDR-HSTS-WEAK", "headers", "HSTS max-age is shorter than recommended 180-day baseline",
                        Severity.LOW, Confidence.HIGH, cvss, url, "Strict-Transport-Security: max-age=3600",
                        "The HSTS max-age (3600s) is below the 15768000s (180-day) minimum baseline.",
                        "Increase max-age.", List.of("CWE-319"), List.of("https://cwe.mitre.org/data/definitions/319.html"))
        );

        EnumMap<Severity, Integer> counts = new EnumMap<>(Severity.class);
        counts.put(Severity.MEDIUM, 2);
        counts.put(Severity.LOW, 2);
        ScanSummary summary = new ScanSummary(1, 1, 0, findings.size(), counts, 1, "MEDIUM", 15L);
        TargetScanResult target = new TargetScanResult(
                url, url, 200, false, 15L, List.of("https://example.com/start -> 302 -> https://example.com/page"),
                findings, List.of(new ModuleWarning("http-transport", url, "Skipped gzip")));
        ScanReport report = new ScanReport(
                ScanReport.TOOL_NAME, ScanReport.TOOL_VERSION, Instant.parse("2026-12-20T16:34:55.123456789Z"),
                ScanReport.SCAN_MODE, ScanReport.DEFAULT_DISCLAIMER, List.of("headers", "cookies", "xss-defense"),
                summary, List.of(target), findings, List.of(), target.moduleWarnings());

        Path htmlPath = new HtmlReportGenerator().generate(report, tempDir);
        String html = Files.readString(htmlPath, StandardCharsets.UTF_8);
        assertTrue(html.contains("2026-12-20T16:34:55Z"));
        assertFalse(html.contains("16:34:55.123456789Z"));

        Path sarifPath = new SarifReportGenerator().generate(report, tempDir);
        JsonNode sarif = new ObjectMapper().readTree(sarifPath.toFile());
        JsonNode rules = sarif.get("runs").get(0).get("tool").get("driver").get("rules");
        for (JsonNode rule : rules) {
            String combined = rule.get("shortDescription").get("text").asText() + " "
                    + rule.get("fullDescription").get("text").asText() + " "
                    + rule.get("help").get("text").asText();
            assertFalse(combined.contains("evil<img"), "Leaked cookie name in rule: " + combined);
            assertFalse(combined.contains("__Host-bad"), "Leaked cookie name in rule: " + combined);
            assertFalse(combined.contains("'script-src-elem'"), "Leaked directive name in rule: " + combined);
            assertFalse(combined.contains("3600s"), "Leaked max-age in rule: " + combined);
        }

        Path pdfPath = new PdfReportGenerator().generate(report, tempDir);
        try (var doc = org.apache.pdfbox.Loader.loadPDF(pdfPath.toFile())) {
            String pdfText = new org.apache.pdfbox.text.PDFTextStripper().getText(doc);
            assertTrue(pdfText.contains("Warnings"), "PDF summary must include Warnings");
            assertTrue(pdfText.contains("Redirects"), "PDF Scanned Targets must include Redirects");
            assertTrue(pdfText.contains("References:"), "PDF finding cards must include References");
            assertTrue(pdfText.contains("2026-12-20T16:34:55Z"), "PDF timestamp must be truncated to whole seconds");
        }
    }
}
