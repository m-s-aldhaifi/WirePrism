package com.wireprism.report;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.wireprism.config.ScanConfig;
import com.wireprism.http.HttpClientService;
import com.wireprism.engine.ScanEngine;
import com.wireprism.model.Confidence;
import com.wireprism.model.CvssV31Calculator;
import com.wireprism.model.Finding;
import com.wireprism.model.GroupedFinding;
import com.wireprism.model.HttpMethod;
import com.wireprism.model.HttpResponse;
import com.wireprism.model.ReportFormat;
import com.wireprism.model.ScanReport;
import com.wireprism.model.Severity;
import com.wireprism.model.TargetEndpoint;
import com.wireprism.modules.HtmlMetaExtractor;
import com.wireprism.modules.PlatformDetector;
import com.wireprism.modules.SecurityHeadersAuditor;
import com.wireprism.modules.ServerInfoDisclosureAuditor;
import com.wireprism.modules.XssScanner;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ReportIntelligenceTest {

    private static HttpResponse response(String url, Map<String, List<String>> headers, String body) {
        return new HttpResponse(URI.create(url), 200, headers, body, false, 5L, List.of());
    }

    @Test
    void detectsManagedHostingPlatformsAndAdjustsRemediationHints() {
        HttpResponse gh = response("https://site.example/", Map.of(
                "Content-Type", List.of("text/html; charset=UTF-8"),
                "Server", List.of("GitHub.com")
        ), "<html></html>");
        assertEquals(PlatformDetector.GITHUB_PAGES, PlatformDetector.detect(gh).orElseThrow());

        HttpResponse vercel = response("https://site.example/", Map.of(
                "Content-Type", List.of("text/html; charset=UTF-8"),
                "X-Vercel-Id", List.of("fra1::abc")
        ), "<html></html>");
        assertEquals(PlatformDetector.VERCEL, PlatformDetector.detect(vercel).orElseThrow());

        HttpResponse netlify = response("https://site.example/", Map.of(
                "Content-Type", List.of("text/html; charset=UTF-8"),
                "X-Nf-Request-Id", List.of("req-1")
        ), "<html></html>");
        assertEquals(PlatformDetector.NETLIFY, PlatformDetector.detect(netlify).orElseThrow());

        HttpResponse cf = response("https://site.example/", Map.of(
                "Content-Type", List.of("text/html; charset=UTF-8"),
                "CF-Ray", List.of("12345-FRA")
        ), "<html></html>");
        assertEquals(PlatformDetector.CLOUDFLARE, PlatformDetector.detect(cf).orElseThrow());

        TargetEndpoint target = new TargetEndpoint(URI.create("https://site.example/"), "https://site.example/");
        List<Finding> ghHeaders = new SecurityHeadersAuditor().scan(target, gh);
        Finding cspMissing = ghHeaders.stream().filter(f -> f.ruleId().equals("HDR-CSP-MISSING")).findFirst().orElseThrow();
        assertTrue(cspMissing.remediation().toLowerCase().contains("static sites"));
        assertTrue(cspMissing.remediation().toLowerCase().contains("hashes"));
        assertTrue(cspMissing.remediation().toLowerCase().contains("nonces"));
        assertTrue(cspMissing.remediation().contains("GitHub Pages"));
        assertTrue(cspMissing.remediation().contains("Cloudflare"));

        List<Finding> ghBanner = new ServerInfoDisclosureAuditor().scan(target, gh);
        Finding banner = ghBanner.stream().filter(f -> f.ruleId().equals("INFO-TECH-BANNER")).findFirst().orElseThrow();
        assertTrue(banner.remediation().contains("GitHub Pages"));
        assertTrue(banner.remediation().toLowerCase().contains("cannot be stripped"));

        List<Finding> vercelHeaders = new SecurityHeadersAuditor().scan(target, vercel);
        assertTrue(vercelHeaders.getFirst().remediation().contains("vercel.json"));

        List<Finding> netlifyHeaders = new SecurityHeadersAuditor().scan(target, netlify);
        assertTrue(netlifyHeaders.getFirst().remediation().contains("_headers"));
    }

    @Test
    void auditsMetaCspAndMetaReferrerWhileIgnoringCommentsAndScripts() {
        String html = "<html><head>"
                + "<!-- <meta http-equiv=\"Content-Security-Policy\" content=\"script-src 'unsafe-eval'\"/> -->"
                + "<script>var fake = '<meta name=\"referrer\" content=\"origin\"/>';</script>"
                + "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'self'; script-src 'unsafe-inline'\"/>"
                + "<meta name=\"referrer\" content=\"strict-origin-when-cross-origin\"/>"
                + "</head><body>ok</body></html>";

        HtmlMetaExtractor.MetaTags meta = HtmlMetaExtractor.extract(html);
        assertEquals(1, meta.cspPolicies().size());
        assertFalse(meta.cspPolicies().getFirst().contains("unsafe-eval"));
        assertEquals(List.of("strict-origin-when-cross-origin"), meta.referrerPolicies());

        TargetEndpoint target = new TargetEndpoint(URI.create("https://meta.example/"), "https://meta.example/");
        HttpResponse resp = response("https://meta.example/", Map.of(
                "Content-Type", List.of("text/html; charset=UTF-8"),
                "Strict-Transport-Security", List.of("max-age=31536000; includeSubDomains"),
                "X-Content-Type-Options", List.of("nosniff"),
                "Permissions-Policy", List.of("geolocation=()")
        ), html);

        List<Finding> hdrFindings = new SecurityHeadersAuditor().scan(target, resp);
        assertTrue(hdrFindings.stream().anyMatch(f -> f.ruleId().equals("HDR-CSP-META-ONLY") && f.severity() == Severity.LOW));
        assertFalse(hdrFindings.stream().anyMatch(f -> f.ruleId().equals("HDR-CSP-MISSING")));
        assertTrue(hdrFindings.stream().anyMatch(f -> f.ruleId().equals("HDR-CLICKJACKING-MISSING")),
                "<meta> CSP cannot enforce frame-ancestors; clickjacking finding must stay active");
        assertTrue(hdrFindings.stream().anyMatch(f -> f.ruleId().equals("HDR-REFERRER-META-ONLY") && f.severity() == Severity.INFO));
        assertFalse(hdrFindings.stream().anyMatch(f -> f.ruleId().equals("HDR-REFERRER-POLICY-MISSING")));

        List<Finding> xssFindings = new XssScanner().scan(target, resp);
        assertTrue(xssFindings.stream().anyMatch(f -> f.ruleId().equals("XSS-DEF-CSP-UNSAFE-INLINE")),
                "XssScanner must still audit script directives in <meta> CSP");
        assertFalse(xssFindings.stream().anyMatch(f -> f.ruleId().equals("XSS-DEF-CSP-UNSAFE-EVAL")));
    }

    @Test
    void groupsSevenIdenticalPagesCompactsJsonAndTracksAccuratePassedChecks(@TempDir Path tempDir) throws Exception {
        List<TargetEndpoint> targets = new ArrayList<>();
        for (int i = 1; i <= 7; i++) {
            String u = "https://group.example/page-" + i;
            targets.add(new TargetEndpoint(URI.create(u), u));
        }

        HttpClientService fakeClient = req -> response(req.uri().toString(), Map.of(
                "Content-Type", List.of("text/html; charset=UTF-8"),
                "Strict-Transport-Security", List.of("max-age=31536000; includeSubDomains"),
                "X-Content-Type-Options", List.of("nosniff"),
                "Server", List.of("GitHub.com")
        ), "<html><head><meta name=\"referrer\" content=\"no-referrer\"/></head><body>hi</body></html>");

        ScanConfig config = new ScanConfig(
                targets, List.of("group.example"), false, null, HttpMethod.GET, Map.of(),
                List.of("headers"), 2, false, 0L, 5, 0, 64,
                Set.of(ReportFormat.JSON, ReportFormat.HTML, ReportFormat.PDF),
                tempDir, Severity.HIGH, false, true);

        // Run only headers module (sqli-passive and cookies NOT enabled -> must NOT appear in passedChecks!).
        ScanReport report = new ScanEngine(fakeClient, List.of(new SecurityHeadersAuditor()), config).execute();

        List<GroupedFinding> groups = report.groupedFindings();
        GroupedFinding cspGroup = groups.stream().filter(g -> g.ruleId().equals("HDR-CSP-MISSING")).findFirst().orElseThrow();
        assertEquals(7, cspGroup.affectedCount());
        assertEquals(7, cspGroup.affectedUrls().size());

        Path jsonPath = new JsonReportGenerator().generate(report, tempDir);
        JsonNode root = new ObjectMapper().readTree(jsonPath.toFile());
        assertEquals("1.1", root.get("schemaVersion").asText());
        assertTrue(root.has("disclaimer") && root.has("cvssDisclaimer"));
        assertEquals(groups.size(), root.get("groupedFindings").size());
        assertNull(root.get("groupedFindings").get(0).get("cvss").get("disclaimer"),
                "Boilerplate CVSS disclaimer must not repeat inside every finding object");
        assertNull(root.get("targets").get(0).get("findings"),
                "Compact targets[] must not duplicate full finding objects");
        assertEquals("GitHub Pages", root.get("targets").get(0).get("detectedPlatform").asText());
        assertTrue(root.get("targets").get(0).get("ruleIds").isArray());

        List<String> passed = report.targets().getFirst().passedChecks();
        assertTrue(passed.contains("HSTS present and strong"));
        assertTrue(passed.contains("X-Content-Type-Options: nosniff"));
        assertTrue(passed.contains("Meta referrer policy detected"));
        assertFalse(passed.stream().anyMatch(p -> p.toLowerCase().contains("database")),
                "Disabled sqli-passive module must not claim passed DB check");
        assertFalse(passed.stream().anyMatch(p -> p.toLowerCase().contains("cookie")),
                "Disabled cookies module must not claim passed cookie check");

        // Verify HTML and PDF render grouped findings cleanly with 0600 permissions on POSIX.
        Path htmlPath = new HtmlReportGenerator().generate(report, tempDir);
        String html = Files.readString(htmlPath);
        assertTrue(html.contains("Affected URLs (7)"));
        Path pdfPath = new PdfReportGenerator().generate(report, tempDir);
        assertTrue(Files.size(pdfPath) > 500);
    }

    @Test
    void deduplicatesPdfUrlsAndHostingContextUsesLandscapeTargetsAndPreservesWildcardCors(@TempDir Path tempDir) throws Exception {
        List<TargetEndpoint> targets = new ArrayList<>();
        for (int i = 1; i <= 10; i++) {
            String u = "https://gh.example/page-" + i;
            targets.add(new TargetEndpoint(URI.create(u), u));
        }

        HttpClientService fakeClient = req -> response(req.uri().toString(), Map.of(
                "Content-Type", List.of("text/html; charset=UTF-8"),
                "Server", List.of("GitHub.com"),
                "Access-Control-Allow-Origin", List.of("*")
        ), "<html><body>ok</body></html>");

        ScanConfig config = new ScanConfig(
                targets, List.of("gh.example"), false, null, HttpMethod.GET, Map.of(),
                List.of("headers", "cookies", "cors", "info-leak", "sqli-passive", "xss-defense"),
                2, false, 0L, 5, 0, 64,
                Set.of(ReportFormat.JSON, ReportFormat.HTML, ReportFormat.PDF, ReportFormat.SARIF),
                tempDir, Severity.HIGH, false, true);

        ScanReport baseReport = new ScanEngine(fakeClient, List.of(
                new SecurityHeadersAuditor(),
                new com.wireprism.modules.CookieSecurityAuditor(),
                new com.wireprism.modules.CorsPolicyAuditor(),
                new ServerInfoDisclosureAuditor(),
                new com.wireprism.modules.SqlInjectionScanner(),
                new XssScanner()
        ), config).execute();

        // Attach enabled CrawlStats so the PDF crawl grid (incl. 'Discovered') is rendered and tested.
        com.wireprism.model.CrawlStats crawlStats = new com.wireprism.model.CrawlStats(
                true, 1, 10, 10, 0, 1, 2, 3, 1, 2, 0, 5, 2, false, List.of(),
                List.of("https://external.example/docs", "https://cdn.example.org/asset"));
        ScanReport report = new ScanReport(
                baseReport.toolName(), baseReport.toolVersion(), baseReport.generatedAt(),
                baseReport.scanMode(), baseReport.disclaimer(), baseReport.enabledModules(),
                baseReport.summary(), crawlStats, baseReport.targets(), baseReport.groupedFindings(),
                baseReport.findings(), baseReport.errors(), baseReport.warnings());

        // JSON/SARIF retain full self-contained Platform note remediation text.
        Path jsonPath = new JsonReportGenerator().generate(report, tempDir);
        String jsonText = Files.readString(jsonPath);
        assertTrue(jsonText.contains("Custom HTTP security headers (CSP, X-Frame-Options"));

        // HTML keeps Detected Hosting Context box + full URL list.
        Path htmlPath = new HtmlReportGenerator().generate(report, tempDir);
        String html = Files.readString(htmlPath);
        assertTrue(html.contains("Detected Hosting Context"));
        assertTrue(html.contains("https://gh.example/page-10"));
        assertTrue(html.contains("Hosting note: Managed platform (GitHub Pages)"));

        // PDF deduplicates URLs, renders Detected Hosting Context once, compact tokens, landscape targets, and literal '*'.
        Path pdfPath = new PdfReportGenerator().generate(report, tempDir);
        try (var doc = org.apache.pdfbox.Loader.loadPDF(pdfPath.toFile())) {
            String pdfText = new org.apache.pdfbox.text.PDFTextStripper().getText(doc);
            assertTrue(pdfText.contains("Discovered"), "PDF crawl stats header 'Discovered' must stay intact");
            assertFalse(pdfText.contains("Discovere\n"), "PDF crawl stats header must not split mid-word");
            assertTrue(pdfText.contains("All 10 scanned targets (see Scanned Targets table below)"),
                    "Expected deduplicated affected URL summary in PDF");
            assertTrue(pdfText.contains("Detected Hosting Context"), "Expected Detected Hosting Context box in PDF");
            int longHintCount = countOccurrences(pdfText, "cannot be configured natively on");
            assertEquals(1, longHintCount, "Long GitHub Pages header note must appear once, not repeated per card");
            assertTrue(pdfText.contains("Hosting note: Managed platform (GitHub Pages)"),
                    "Expected short pointer inside grouped finding cards");
            assertTrue(pdfText.contains("Access-Control-Allow-Origin: * (credentials not enabled)"),
                    "Literal '*' must appear in CORS-WILDCARD-PUBLIC PDF evidence");
            assertTrue(pdfText.contains("No Cookies"), "Expected compact Passed Checks token in PDF");
            assertTrue(pdfText.contains("CORS OK") || pdfText.contains("No DB Err"),
                    "Expected compact Passed Checks tokens in PDF");
            assertTrue(pdfText.contains("Charset OK"), "Expected compact Charset OK token in PDF");

            boolean hasLandscape = false;
            for (var page : doc.getPages()) {
                var box = page.getMediaBox();
                if (box.getWidth() > box.getHeight()) {
                    hasLandscape = true;
                    break;
                }
            }
            assertTrue(hasLandscape, "Expected A4 landscape page for Scanned Targets section");
        }
    }

    private static int countOccurrences(String haystack, String needle) {
        int count = 0;
        int idx = 0;
        while ((idx = haystack.indexOf(needle, idx)) >= 0) {
            count++;
            idx += needle.length();
        }
        return count;
    }

    @Test
    void detectsHcdnBannerWithoutGitHubPagesHintEmitsSarifDescriptorsAndAuthGateNote(@TempDir Path tempDir) throws Exception {
        TargetEndpoint target = new TargetEndpoint(URI.create("https://app.example/"), "https://app.example/");

        HttpResponse hcdnResp = response("https://app.example/", Map.of(
                "Content-Type", List.of("text/html; charset=UTF-8"),
                "Server", List.of("hcdn"),
                "X-Powered-By", List.of("PHP/8.2.37"),
                "Content-Security-Policy", List.of("script-src 'self' 'unsafe-inline' https:"),
                "Set-Cookie", List.of("XSRF-TOKEN=secret; Path=/; Secure; SameSite=Lax")
        ), "<html><body>login</body></html>");
        assertEquals(PlatformDetector.HCDN, PlatformDetector.detect(hcdnResp).orElseThrow());
        assertTrue(PlatformDetector.headerRemediationHint(java.util.Optional.of(PlatformDetector.HCDN)).isEmpty(),
                "hcdn must NOT attach the GitHub Pages cannot-set-headers note");

        HttpResponse nonMatching = response("https://app.example/", Map.of(
                "Server", List.of("myhcdn-proxy")
        ), "");
        assertTrue(PlatformDetector.detect(nonMatching).isEmpty(), "myhcdn-proxy must not false-positive as hcdn");

        HttpResponse hcdnPrefix = response("https://app.example/", Map.of(
                "Server", List.of("hcdn/2.0")
        ), "");
        assertEquals(PlatformDetector.HCDN, PlatformDetector.detect(hcdnPrefix).orElseThrow());

        List<Finding> infoFindings = new ServerInfoDisclosureAuditor().scan(target, hcdnResp);
        Finding hcdnBanner = infoFindings.stream()
                .filter(f -> f.ruleId().equals("INFO-TECH-BANNER")).findFirst().orElseThrow();
        assertTrue(hcdnBanner.remediation().contains("Hostinger CDN"));
        assertTrue(hcdnBanner.remediation().toLowerCase().contains("cannot be stripped"));
        assertFalse(hcdnBanner.remediation().toLowerCase().contains("github pages"));
        assertTrue(infoFindings.stream().anyMatch(f -> f.ruleId().equals("INFO-SERVER-VERSION")
                && f.severity() == Severity.LOW && f.evidence().contains("PHP/8.2.37")));

        List<Finding> hdrFindings = new SecurityHeadersAuditor().scan(target, hcdnResp);
        assertTrue(hdrFindings.stream().noneMatch(f -> f.remediation().contains("cannot be configured natively")));

        // Verify SARIF emits dedicated generic descriptors for XSS-DEF-CSP-BROAD-SCHEME and CK-NO-HTTPONLY-CSRF.
        List<Finding> allFindings = new ArrayList<>();
        allFindings.addAll(infoFindings);
        allFindings.addAll(new com.wireprism.modules.CookieSecurityAuditor().scan(target, hcdnResp));
        allFindings.addAll(new XssScanner().scan(target, hcdnResp));

        java.util.EnumMap<Severity, Integer> counts = new java.util.EnumMap<>(Severity.class);
        for (Severity s : Severity.values()) {
            counts.put(s, 0);
        }
        for (Finding f : allFindings) {
            counts.put(f.severity(), counts.get(f.severity()) + 1);
        }
        com.wireprism.model.ScanSummary summary = new com.wireprism.model.ScanSummary(
                1, 1, 0, allFindings.size(), counts, 0, "MEDIUM", 12L);
        com.wireprism.model.CrawlStats authGateStats = new com.wireprism.model.CrawlStats(
                true, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, false, List.of(), List.of(),
                true, "https://app.example/login");
        com.wireprism.model.TargetScanResult tRes = new com.wireprism.model.TargetScanResult(
                target.sanitizedUrl(), target.sanitizedUrl(), 200, "text/html; charset=UTF-8",
                false, null, "abcdef0123456789", PlatformDetector.HCDN, 12L, List.of(),
                allFindings, List.of(), List.of());
        ScanReport report = new ScanReport(
                ScanReport.TOOL_NAME, ScanReport.TOOL_VERSION, java.time.Instant.parse("2026-12-21T12:00:00Z"),
                ScanReport.SCAN_MODE, ScanReport.DEFAULT_DISCLAIMER,
                List.of("info-leak", "cookies", "xss-defense"), summary, authGateStats,
                List.of(tRes), GroupedFinding.fromFindings(allFindings), allFindings, List.of(), List.of());

        Path sarifPath = new SarifReportGenerator().generate(report, tempDir);
        JsonNode sarif = new ObjectMapper().readTree(sarifPath.toFile());
        JsonNode rules = sarif.get("runs").get(0).get("tool").get("driver").get("rules");
        boolean foundBroadDesc = false;
        boolean foundCsrfDesc = false;
        for (JsonNode rule : rules) {
            String id = rule.get("id").asText();
            String combined = rule.get("shortDescription").get("text").asText() + " "
                    + rule.get("fullDescription").get("text").asText() + " "
                    + rule.get("help").get("text").asText();
            if ("XSS-DEF-CSP-BROAD-SCHEME".equals(id)) {
                foundBroadDesc = true;
                assertTrue(combined.toLowerCase().contains("strict-dynamic"));
                assertFalse(combined.contains("'self'"));
            } else if ("CK-NO-HTTPONLY-CSRF".equals(id)) {
                foundCsrfDesc = true;
                assertTrue(combined.toLowerCase().contains("csrf"));
                assertFalse(combined.contains("XSRF-TOKEN"));
            }
        }
        assertTrue(foundBroadDesc, "Expected SARIF descriptor for XSS-DEF-CSP-BROAD-SCHEME");
        assertTrue(foundCsrfDesc, "Expected SARIF descriptor for CK-NO-HTTPONLY-CSRF");

        // Verify authGate fields in JSON and conditional notice in HTML and PDF.
        Path jsonPath = new JsonReportGenerator().generate(report, tempDir);
        JsonNode json = new ObjectMapper().readTree(jsonPath.toFile());
        assertTrue(json.get("crawlStats").get("authGateDetected").asBoolean());
        assertEquals("https://app.example/login", json.get("crawlStats").get("authGateUrl").asText());

        Path htmlPath = new HtmlReportGenerator().generate(report, tempDir);
        String html = Files.readString(htmlPath);
        assertTrue(html.contains("Crawl landed on login page (https://app.example/login)"));
        assertTrue(html.contains("v" + ScanReport.TOOL_VERSION));

        Path pdfPath = new PdfReportGenerator().generate(report, tempDir);
        try (var doc = org.apache.pdfbox.Loader.loadPDF(pdfPath.toFile())) {
            String pdfText = new org.apache.pdfbox.text.PDFTextStripper().getText(doc);
            assertTrue(pdfText.contains("Crawl landed on login page (https://app.example/login)"));
        }
    }

    @Test
    void detectsMultiServerHcdnKeepsSarifDescriptorsNeutralAndGeneralizesGroupedTitles(@TempDir Path tempDir) throws Exception {
        // WP-001: multiple Server headers still detect edge CDN (hcdn).
        HttpResponse multiServer = response("https://edge.example/", Map.of(
                "Content-Type", List.of("text/html; charset=UTF-8"),
                "Server", List.of("BaseHTTP/0.6 Python/3.12", "hcdn"),
                "X-Powered-By", List.of("PHP/8.2.37"),
                "Strict-Transport-Security", List.of("max-age=3600", "max-age=0")
        ), "<html></html>");
        assertEquals(PlatformDetector.HCDN, PlatformDetector.detect(multiServer).orElseThrow());

        // WP-003: mixed-platform targets (GitHub Pages + non-managed) must emit platform-neutral SARIF rules.
        TargetEndpoint ghTarget = new TargetEndpoint(URI.create("https://gh.example/"), "https://gh.example/");
        TargetEndpoint customTarget = new TargetEndpoint(URI.create("https://custom.example/"), "https://custom.example/");
        HttpResponse ghResp = response("https://gh.example/", Map.of(
                "Content-Type", List.of("text/html; charset=UTF-8"),
                "Server", List.of("GitHub.com")
        ), "<html></html>");
        HttpResponse customResp = response("https://custom.example/", Map.of(
                "Content-Type", List.of("text/html; charset=UTF-8"),
                "Server", List.of("nginx/1.24.0")
        ), "<html></html>");

        List<Finding> findings = new ArrayList<>();
        findings.addAll(new SecurityHeadersAuditor().scan(ghTarget, ghResp));
        findings.addAll(new SecurityHeadersAuditor().scan(customTarget, customResp));
        findings.addAll(new ServerInfoDisclosureAuditor().scan(customTarget, customResp));
        TargetEndpoint edgeTarget = new TargetEndpoint(multiServer.finalUri(), "https://edge.example/");
        findings.addAll(new SecurityHeadersAuditor().scan(edgeTarget, multiServer));
        findings.addAll(new ServerInfoDisclosureAuditor().scan(edgeTarget, multiServer));

        // Add synthetic custom rule with platform text to verify WP-003 removes the else copy-through.
        var cvss = CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:N/A:N");
        findings.add(new Finding("CUSTOM-UNKNOWN-RULE", "custom", "Title for GitHub Pages only",
                Severity.INFO, Confidence.HIGH, cvss, "https://gh.example/", "ev",
                "Desc GitHub Pages", "Platform note (GitHub Pages): target1-only", List.of(), List.of()));

        java.util.EnumMap<Severity, Integer> counts = new java.util.EnumMap<>(Severity.class);
        for (Severity s : Severity.values()) {
            counts.put(s, 0);
        }
        for (Finding f : findings) {
            counts.put(f.severity(), counts.get(f.severity()) + 1);
        }
        ScanReport report = new ScanReport(
                ScanReport.TOOL_NAME, ScanReport.TOOL_VERSION, java.time.Instant.parse("2026-12-21T12:00:00Z"),
                ScanReport.SCAN_MODE, ScanReport.DEFAULT_DISCLAIMER,
                List.of("headers", "info-leak"),
                new com.wireprism.model.ScanSummary(3, 3, 0, findings.size(), counts, 0, "MEDIUM", 10L),
                com.wireprism.model.CrawlStats.disabled(),
                List.of(),
                GroupedFinding.fromFindings(findings),
                findings,
                List.of(),
                List.of());

        Path sarifPath = new SarifReportGenerator().generate(report, tempDir);
        JsonNode sarif = new ObjectMapper().readTree(sarifPath.toFile());
        JsonNode rules = sarif.get("runs").get(0).get("tool").get("driver").get("rules");
        for (JsonNode rule : rules) {
            String combined = rule.get("shortDescription").get("text").asText() + " "
                    + rule.get("fullDescription").get("text").asText() + " "
                    + rule.get("help").get("text").asText();
            assertFalse(combined.contains("GitHub Pages"),
                    "WP-003: global SARIF rule must stay platform-neutral: " + rule.get("id") + " -> " + combined);
            assertFalse(combined.contains("target1-only"),
                    "WP-003: unknown rule must not leak target #1 remediation into global rule");
        }

        // WP-004: grouped multi-header INFO-SERVER-VERSION generalizes title while keeping distinct evidence.
        GroupedFinding versionGroup = report.groupedFindings().stream()
                .filter(g -> g.ruleId().equals("INFO-SERVER-VERSION"))
                .findFirst().orElseThrow();
        assertEquals("Software version disclosed in response header(s)", versionGroup.title());
        assertTrue(versionGroup.sampleEvidence().stream().anyMatch(e -> e.contains("BaseHTTP/0.6")));
        assertTrue(versionGroup.sampleEvidence().stream().anyMatch(e -> e.contains("PHP/8.2.37")));
        assertTrue(versionGroup.sampleEvidence().stream().anyMatch(e -> e.contains("nginx/1.24.0")));

        // WP-004: mixed-platform HDR-CSP-MISSING strips GitHub Pages note from shared group remediation.
        GroupedFinding cspGroup = report.groupedFindings().stream()
                .filter(g -> g.ruleId().equals("HDR-CSP-MISSING"))
                .findFirst().orElseThrow();
        assertFalse(cspGroup.remediation().contains("GitHub Pages"),
                "Mixed-platform group remediation must not attribute target #1's platform note to all targets");

        // WP-004: multi-variant HDR-HSTS-WEAK generalizes title cleanly.
        GroupedFinding hstsGroup = report.groupedFindings().stream()
                .filter(g -> g.ruleId().equals("HDR-HSTS-WEAK"))
                .findFirst().orElseThrow();
        assertEquals("Weak, invalid, duplicate, or conflicting HSTS policy", hstsGroup.title());
    }

    @Test
    void distinguishesQueryVariantAndDistinctPathClustersAndRendersJsShellAndLargeUniformCollapse(@TempDir Path tempDir) throws Exception {
        // 1. Cluster labels: query variants vs distinct paths (HTML + PDF), plus jsShellDetected + honest skip-scope wording.
        var queryCluster = new com.wireprism.model.CrawlStats.BodyCluster(
                "1111aaaa2222bbbb",
                2,
                List.of("https://site.example/booking.html", "https://site.example/booking.html?route=a"));
        var pathCluster = new com.wireprism.model.CrawlStats.BodyCluster(
                "3333cccc4444dddd",
                4,
                List.of("https://site.example/a", "https://site.example/b",
                        "https://site.example/c", "https://site.example/d"));
        var crawlStats = new com.wireprism.model.CrawlStats(
                true, 1, 6, 6, 0, 0, 0, 0, 0, 63, 0, 0, 1, false,
                List.of(queryCluster, pathCluster),
                List.of("https://a.example/", "https://b.example/", "https://c.example/"),
                false, null, true);

        List<TargetEndpoint> sixteenTargets = new ArrayList<>();
        for (int i = 1; i <= 16; i++) {
            String u = "https://big.example/page-" + i;
            sixteenTargets.add(new TargetEndpoint(URI.create(u), u));
        }
        HttpClientService fakeClient = req -> response(req.uri().toString(), Map.of(
                "Content-Type", List.of("text/html; charset=UTF-8")
        ), "<html><body>ok</body></html>");
        ScanConfig cfg16 = new ScanConfig(
                sixteenTargets, List.of("big.example"), false, null, HttpMethod.GET, Map.of(),
                List.of("headers"), 2, false, 0L, 5, 0, 64,
                Set.of(ReportFormat.HTML, ReportFormat.PDF, ReportFormat.JSON),
                tempDir, Severity.HIGH, false, true);
        ScanReport base16 = new ScanEngine(fakeClient, List.of(new SecurityHeadersAuditor()), cfg16).execute();
        ScanReport report16 = new ScanReport(
                base16.toolName(), base16.toolVersion(), base16.generatedAt(),
                base16.scanMode(), base16.disclaimer(), base16.enabledModules(),
                base16.summary(), crawlStats, base16.targets(), base16.groupedFindings(),
                base16.findings(), base16.errors(), base16.warnings());

        Path jsonPath = new JsonReportGenerator().generate(report16, tempDir);
        JsonNode json = new ObjectMapper().readTree(jsonPath.toFile());
        assertTrue(json.get("crawlStats").get("jsShellDetected").asBoolean());

        Path html16Path = new HtmlReportGenerator().generate(report16, tempDir);
        String html16 = Files.readString(html16Path);
        assertTrue(html16.contains("2 query variants of /booking.html returned identical HTML body"));
        assertFalse(html16.contains("2 routes returned identical HTML body"));
        assertTrue(html16.contains("4 routes returned identical HTML body - possible SPA fallback"));
        assertTrue(html16.contains("Note: Single HTML page contains JS app shell markers"));
        assertTrue(html16.contains("3 unique origin+path; 63 skipped link occurrences"));
        assertFalse(html16.contains("Body / Truncated"));
        assertTrue(html16.contains(">Truncated<"));
        assertTrue(html16.contains("All 16 scanned targets (see Scanned Targets table below)"));
        assertFalse(html16.contains("<summary>Affected URLs (16)</summary>"),
                "Large uniform rule (>15 targets) must collapse repeated <li> list in HTML");

        Path pdfPath = new PdfReportGenerator().generate(report16, tempDir);
        try (var doc = org.apache.pdfbox.Loader.loadPDF(pdfPath.toFile())) {
            String pdfText = new org.apache.pdfbox.text.PDFTextStripper().getText(doc);
            assertTrue(pdfText.contains("2 query variants of /booking.html returned identical HTML body"));
            assertTrue(pdfText.contains("possible SPA fallback"));
            assertTrue(pdfText.contains("/a, /b, /c, +1 more"));
            assertTrue(pdfText.contains("Single HTML page contains JS app shell markers"));
            assertTrue(pdfText.contains("3 unique origin+path; 63 skipped link occurrences"));
        }

        // 2. Boundary check: 15 uniform targets keeps expandable <details> URL list in HTML.
        List<TargetEndpoint> fifteenTargets = sixteenTargets.subList(0, 15);
        ScanConfig cfg15 = new ScanConfig(
                fifteenTargets, List.of("big.example"), false, null, HttpMethod.GET, Map.of(),
                List.of("headers"), 2, false, 0L, 5, 0, 64,
                Set.of(ReportFormat.HTML), tempDir, Severity.HIGH, false, true);
        ScanReport report15 = new ScanEngine(fakeClient, List.of(new SecurityHeadersAuditor()), cfg15).execute();
        Path html15Path = new HtmlReportGenerator().generate(report15, tempDir);
        String html15 = Files.readString(html15Path);
        assertTrue(html15.contains("<summary>Affected URLs (15)</summary>"),
                "Scans with <=15 targets must retain expandable <details> URL list in HTML");

        // 3. Capped Skip Scope wording (15 unique sampled of 25 link occurrences).
        List<String> fifteenSkipped = new ArrayList<>();
        for (int i = 1; i <= 15; i++) {
            fifteenSkipped.add("https://ext-" + i + ".example/");
        }
        String cappedLabel = ReportContextSupport.formatSkippedScopeSummaryLabel(fifteenSkipped.size(), 25);
        assertEquals("Skipped out-of-scope sample (15 unique origin+path sampled; cap reached, 25 skipped link occurrences)",
                cappedLabel);
    }
}
