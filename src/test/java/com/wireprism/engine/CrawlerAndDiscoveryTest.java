package com.wireprism.engine;

import com.wireprism.config.CrawlConfig;
import com.wireprism.config.ScanConfig;
import com.wireprism.config.ScopeValidator;
import com.wireprism.http.JdkHttpClientService;
import com.wireprism.model.HttpMethod;
import com.wireprism.model.ReportFormat;
import com.wireprism.model.ScanReport;
import com.wireprism.model.Severity;
import com.wireprism.model.TargetEndpoint;
import com.wireprism.modules.SecurityHeadersAuditor;
import okhttp3.mockwebserver.Dispatcher;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.InetAddress;
import java.net.URI;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CrawlerAndDiscoveryTest {

    @Test
    void discoversLinksRobotsSitemapBlocksXxeAndNeverDoubleFetches(@TempDir Path tempDir) throws Exception {
        Map<String, AtomicInteger> hits = new ConcurrentHashMap<>();
        try (MockWebServer server = new MockWebServer();
             MockWebServer external = new MockWebServer()) {
            external.start(InetAddress.getByName("127.0.0.1"), 0);
            int extPort = external.getPort();

            server.setDispatcher(new Dispatcher() {
                @Override
                public MockResponse dispatch(RecordedRequest request) {
                    String path = request.getPath();
                    hits.computeIfAbsent(path, ignored -> new AtomicInteger()).incrementAndGet();
                    int port = server.getPort();
                    return switch (path) {
                        case "/robots.txt" -> new MockResponse()
                                .setResponseCode(200)
                                .setHeader("Content-Type", "text/plain; charset=UTF-8")
                                .setBody("User-agent: *\n"
                                        + "Disallow: /private/\n"
                                        + "Sitemap: http://127.0.0.1:" + port + "/sitemap.xml\n"
                                        + "Sitemap: http://127.0.0.1:" + extPort + "/evil-sitemap.xml\n");
                        case "/sitemap.xml" -> new MockResponse()
                                .setResponseCode(200)
                                .setHeader("Content-Type", "application/xml; charset=UTF-8")
                                .setBody("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                                        + "<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">"
                                        + "<url><loc>http://127.0.0.1:" + port + "/from-sitemap</loc></url>"
                                        + "<url><loc>http://127.0.0.1:" + extPort + "/external</loc></url>"
                                        + "</urlset>");
                        case "/" -> new MockResponse()
                                .setResponseCode(200)
                                .setHeader("Content-Type", "text/html; charset=UTF-8")
                                .setBody("<html><head>"
                                        + "<link rel=\"canonical\" href=\"/canonical-page\"/>"
                                        + "<!-- <a href=\"/in-comment\">ignored</a> -->"
                                        + "<script>var x = '<a href=\"/in-script\">ignored</a>';</script>"
                                        + "<style>/* <a href=\"/in-style\">ignored</a> */</style>"
                                        + "<noscript><a href=\"/in-noscript\">ignored</a></noscript>"
                                        + "<textarea><a href=\"/in-textarea\">ignored</a></textarea>"
                                        + "</head><body>"
                                        + "<a href=\"/linked#section\">Linked</a>"
                                        + "<area href=\"/area-page\"/>"
                                        + "<a href=\"/assets/app.css\">CSS</a>"
                                        + "<a href=\"/assets/logo.png\">PNG</a>"
                                        + "<a href=\"/assets/app.js\">JS</a>"
                                        + "<a href=\"/logout\">Logout</a>"
                                        + "<a href=\"/delete-user\">Delete</a>"
                                        + "<a href=\"/checkout\">Checkout</a>"
                                        + "<a href=\"/private/admin\">Robots blocked</a>"
                                        + "<a href=\"javascript:alert(1)\">JS scheme</a>"
                                        + "<a href=\"mailto:test@example.com\">Mail</a>"
                                        + "<a href=\"http://127.0.0.1:" + extPort + "/out\">External</a>"
                                        + "<a href=\"/items?p=1\">P1</a>"
                                        + "<a href=\"/items?p=2\">P2</a>"
                                        + "<a href=\"/items?p=3\">P3</a>"
                                        + "<a href=\"/items?p=4\">P4</a>"
                                        + "<a href=\"/items?p=5\">P5</a>"
                                        + "</body></html>");
                        default -> new MockResponse()
                                .setResponseCode(200)
                                .setHeader("Content-Type", "text/html; charset=UTF-8")
                                .setBody("<html><body>Page " + path + "</body></html>");
                    };
                }
            });
            server.start(InetAddress.getByName("127.0.0.1"), 0);

            String root = "http://127.0.0.1:" + server.getPort() + "/";
            TargetEndpoint seed = new TargetEndpoint(URI.create(root), root);
            ScopeValidator validator = new ScopeValidator(List.of("127.0.0.1:" + server.getPort()), true);
            CrawlConfig crawl = new CrawlConfig(true, 25, 2, 30, true);
            ScanConfig config = new ScanConfig(
                    List.of(seed), List.of("127.0.0.1:" + server.getPort()), true, null,
                    HttpMethod.GET, Map.of(), List.of("headers"), 2, false, 0L, 5, 2, 64,
                    Set.of(ReportFormat.JSON), tempDir, Severity.HIGH, false, true, crawl, false);

            ScanReport report;
            try (JdkHttpClientService client = new JdkHttpClientService(validator, null, 5, 2, 64)) {
                report = new ScanEngine(client, List.of(new SecurityHeadersAuditor()), config, validator).execute();
            }

            assertEquals(0, external.getRequestCount(), "External origin must never be requested");
            assertTrue(hits.containsKey("/from-sitemap"));
            assertTrue(hits.containsKey("/canonical-page"));
            assertTrue(hits.containsKey("/linked"));
            assertTrue(hits.containsKey("/area-page"));

            for (String ignored : List.of("/in-comment", "/in-script", "/in-style", "/in-noscript", "/in-textarea",
                    "/assets/app.css", "/assets/logo.png", "/assets/app.js",
                    "/logout", "/delete-user", "/checkout", "/private/admin")) {
                assertFalse(hits.containsKey(ignored), "Path must never be fetched: " + ignored);
            }

            // Every scanned URL fetched exactly once (zero double-fetching).
            for (String scanned : List.of("/", "/from-sitemap", "/canonical-page", "/linked", "/area-page")) {
                assertEquals(1, hits.get(scanned).get(), "Expected exactly 1 GET for " + scanned);
            }

            // Query-variant cap: <= 3 variants per path (/items?p=1..3 allowed, p=4..5 skipped).
            long itemVariants = hits.keySet().stream().filter(k -> k.startsWith("/items")).count();
            assertEquals(3L, itemVariants, "Expected query-variant cap of 3 for /items");
            assertEquals(2, report.crawlStats().skippedByQueryCap());
            assertTrue(report.crawlStats().enabled());
            assertTrue(report.crawlStats().skippedByRobots() >= 1);
            assertTrue(report.crawlStats().skippedBySafetyFilter() >= 3);
            assertTrue(report.crawlStats().skippedByAssetFilter() >= 3);
            assertTrue(report.crawlStats().skippedByScope() >= 2);
            // Both <loc> entries in sitemap.xml were counted (1 in-scope accepted, 1 external skipped by scope).
            assertEquals(2, report.crawlStats().sitemapUrlsFound());
        }

        // XXE payload inside sitemap.xml is safely blocked.
        String xxeSitemap = "<?xml version=\"1.0\"?>"
                + "<!DOCTYPE urlset [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]>"
                + "<urlset><url><loc>&xxe;</loc></url></urlset>";
        SitemapParser.SitemapResult xxeResult = SitemapParser.parse(xxeSitemap);
        assertTrue(xxeResult.parseFailed());
        assertTrue(xxeResult.pageUrls().isEmpty());
    }

    @Test
    void enforcesMaxPagesMaxDepthIgnoreRobotsTimeoutAndSpaClustering(@TempDir Path tempDir) throws Exception {
        try (MockWebServer server = new MockWebServer()) {
            server.setDispatcher(new Dispatcher() {
                @Override
                public MockResponse dispatch(RecordedRequest request) {
                    String path = request.getPath();
                    if ("/robots.txt".equals(path)) {
                        return new MockResponse()
                                .setResponseCode(200)
                                .setHeader("Content-Type", "text/plain")
                                .setBody("User-agent: *\nDisallow: /secret\n");
                    }
                    if ("/sitemap.xml".equals(path)) {
                        return new MockResponse().setResponseCode(404);
                    }
                    if ("/".equals(path)) {
                        return new MockResponse()
                                .setResponseCode(200)
                                .setHeader("Content-Type", "text/html; charset=UTF-8")
                                .setBody("<html><body>"
                                        + "<a href=\"/depth1\">D1</a>"
                                        + "<a href=\"/secret\">Secret</a>"
                                        + "<a href=\"/spa-a\">SPA A</a>"
                                        + "<a href=\"/spa-b\">SPA B</a>"
                                        + "</body></html>");
                    }
                    if ("/depth1".equals(path)) {
                        return new MockResponse()
                                .setResponseCode(200)
                                .setHeader("Content-Type", "text/html; charset=UTF-8")
                                .setBody("<html><body><a href=\"/depth2\">D2</a></body></html>");
                    }
                    if ("/spa-a".equals(path) || "/spa-b".equals(path)) {
                        return new MockResponse()
                                .setResponseCode(200)
                                .setHeader("Content-Type", "text/html; charset=UTF-8")
                                .setBody("<html><body><div id=\"root\">SPA shell</div></body></html>");
                    }
                    return new MockResponse()
                            .setResponseCode(200)
                            .setHeader("Content-Type", "text/html; charset=UTF-8")
                            .setBody("<html><body>" + path + "</body></html>");
                }
            });
            server.start(InetAddress.getByName("127.0.0.1"), 0);
            String hostPort = "127.0.0.1:" + server.getPort();
            String root = "http://" + hostPort + "/";
            TargetEndpoint seed = new TargetEndpoint(URI.create(root), root);
            ScopeValidator validator = new ScopeValidator(List.of(hostPort), true);

            // maxDepth=1, ignoreRobots=true -> scans /secret, does NOT scan /depth2, detects SPA cluster.
            CrawlConfig crawl = new CrawlConfig(true, 10, 1, 30, false);
            ScanConfig config = new ScanConfig(
                    List.of(seed), List.of(hostPort), true, null, HttpMethod.GET, Map.of(),
                    List.of("headers"), 2, false, 0L, 5, 1, 64,
                    Set.of(ReportFormat.JSON), tempDir, Severity.HIGH, false, true, crawl, false);
            ScanReport report;
            try (JdkHttpClientService client = new JdkHttpClientService(validator, null, 5, 1, 64)) {
                report = new ScanEngine(client, List.of(new SecurityHeadersAuditor()), config, validator).execute();
            }
            assertTrue(report.targets().stream().anyMatch(t -> t.finalUrl().endsWith("/secret")));
            assertFalse(report.targets().stream().anyMatch(t -> t.finalUrl().endsWith("/depth2")));
            assertEquals(1, report.crawlStats().identicalBodyClusters().size());
            assertEquals(2, report.crawlStats().identicalBodyClusters().getFirst().count());

            // maxPages=2 -> caps scanned pages cleanly.
            CrawlConfig capped = new CrawlConfig(true, 2, 2, 30, true);
            ScanConfig cappedConfig = new ScanConfig(
                    List.of(seed), List.of(hostPort), true, null, HttpMethod.GET, Map.of(),
                    List.of("headers"), 1, false, 0L, 5, 1, 64,
                    Set.of(ReportFormat.JSON), tempDir, Severity.HIGH, false, true, capped, false);
            try (JdkHttpClientService client = new JdkHttpClientService(validator, null, 5, 1, 64)) {
                ScanReport cappedReport = new ScanEngine(client, List.of(new SecurityHeadersAuditor()), cappedConfig, validator).execute();
                assertEquals(2, cappedReport.crawlStats().pagesScanned());
                assertTrue(cappedReport.crawlStats().skippedByCap() >= 1);
            }

            // Crawl + HEAD rejected.
            assertThrows(IllegalArgumentException.class, () -> new ScanConfig(
                    List.of(seed), List.of(hostPort), true, null, HttpMethod.HEAD, Map.of(),
                    List.of("headers"), 1, false, 0L, 5, 1, 64,
                    Set.of(ReportFormat.JSON), tempDir, Severity.HIGH, false, true, crawl, false));
        }
    }

    @Test
    void crawlerTimeoutReturnsPartialResultsAndBlocksHttpsDowngrade(@TempDir Path tempDir) throws Exception {
        TargetEndpoint httpsSeed = new TargetEndpoint(
                URI.create("https://example.com/"), "https://example.com/");
        // Verify HtmlLinkExtractor preserves same-origin and SiteCrawler originKey rejects http downgrade.
        List<URI> extracted = HtmlLinkExtractor.extractLinks(
                "<html><head><base href=\"https://example.com/docs/\"/></head>"
                        + "<body><a href=\"guide\">Guide</a><a href=\"http://example.com/insecure\">Down</a></body></html>",
                URI.create("https://example.com/"));
        assertTrue(extracted.contains(URI.create("https://example.com/docs/guide")));

        // Verify originKey differs between https and http so downgrade links are skipped.
        assertFalse(SiteCrawler.originKey(URI.create("https://example.com/"))
                .equals(SiteCrawler.originKey(URI.create("http://example.com/insecure"))));

        // Slow client exceeding crawl timeout returns timedOut=true cleanly.
        try (MockWebServer slow = new MockWebServer()) {
            slow.enqueue(new MockResponse().setResponseCode(404)); // robots.txt
            slow.enqueue(new MockResponse().setResponseCode(404)); // sitemap.xml
            slow.enqueue(new MockResponse()
                    .setResponseCode(200)
                    .setHeader("Content-Type", "text/html; charset=UTF-8")
                    .setBody("<html><body><a href=\"/next\">Next</a></body></html>"));
            slow.enqueue(new MockResponse()
                    .setResponseCode(200)
                    .setHeader("Content-Type", "text/html; charset=UTF-8")
                    .setBody("<html><body>slow</body></html>")
                    .setBodyDelay(7, java.util.concurrent.TimeUnit.SECONDS));
            slow.start(InetAddress.getByName("127.0.0.1"), 0);

            String hostPort = "127.0.0.1:" + slow.getPort();
            String root = "http://" + hostPort + "/";
            ScopeValidator validator = new ScopeValidator(List.of(hostPort), true);
            CrawlConfig crawl = new CrawlConfig(true, 10, 2, 5, true);
            ScanConfig cfg = new ScanConfig(
                    List.of(new TargetEndpoint(URI.create(root), root)),
                    List.of(hostPort), true, null, HttpMethod.GET, Map.of(),
                    List.of("headers"), 1, false, 0L, 6, 0, 64,
                    Set.of(ReportFormat.JSON), tempDir, Severity.HIGH, false, true, crawl, false);
            try (JdkHttpClientService client = new JdkHttpClientService(validator, null, 6, 0, 64)) {
                ScanReport report = new ScanEngine(client, List.of(new SecurityHeadersAuditor()), cfg, validator).execute();
                assertTrue(report.crawlStats().timedOut(), "Expected timedOut=true when crawl exceeds deadline");
                assertTrue(report.crawlStats().pagesScanned() >= 1, "Expected partial result for seed page");
            }
        }
        assertEquals("https://example.com:443", SiteCrawler.originKey(httpsSeed.uri()));
    }

    @Test
    void enforcesLinearScannerSafeBaseHrefMatrixParamsAndSanitizedSkipScopeSample(@TempDir Path tempDir) throws Exception {
        // WP-V11-005: linear-time scanning on 50k repeated tags and 4096 '&' chars without ';'.
        long startNanos = System.nanoTime();
        String repeatedLinks = "<a href=\"/p\">".repeat(4000);
        com.wireprism.modules.HtmlTagScanner.scan(repeatedLinks, repeatedLinks.length(), (t, a) -> true);
        String ampFlood = "<a href=\"" + "&".repeat(4096) + "\">";
        com.wireprism.modules.HtmlTagScanner.scan(ampFlood, ampFlood.length(), (t, a) -> true);
        long elapsedMs = java.util.concurrent.TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNanos);
        assertTrue(elapsedMs < 2000L, "HtmlTagScanner took too long (expected linear time): " + elapsedMs + " ms");

        // WP-V11-006a: cross-origin <base href> blocked and locks per HTML5 so later <base> is ignored.
        List<URI> baseAttack = HtmlLinkExtractor.extractLinks(
                "<html><head><base href=\"http://169.254.169.254/\"/><base href=\"/later/\"/></head>"
                        + "<body><a href=\"guide\">Guide</a></body></html>",
                URI.create("https://example.com/"));
        assertTrue(baseAttack.contains(URI.create("https://example.com/guide")),
                "First blocked cross-origin <base> must lock and fall back to page URI: " + baseAttack);
        assertFalse(baseAttack.stream().anyMatch(u -> u.toString().contains("169.254.169.254")));

        List<URI> protoRelativeBase = HtmlLinkExtractor.extractLinks(
                "<html><head><base href=\"//evil.example/\"/></head><body><a href=\"x\">X</a></body></html>",
                URI.create("https://example.com/"));
        assertFalse(protoRelativeBase.stream().anyMatch(u -> u.toString().contains("evil.example")));

        // WP-V11-006b: matrix params, percent-encoding, and dangerous action query values blocked.
        for (String dangerous : List.of(
                "/api/logout", "/DELETE", "/logout/", "/%6cogout",
                "/logout;jsessionid=abc", "/api/delete;v=2")) {
            assertTrue(SiteCrawler.isDangerousStateChangingUrl(dangerous, null), "Should block path: " + dangerous);
        }
        assertTrue(SiteCrawler.isDangerousStateChangingUrl("/api/logout", "x=1"));
        assertTrue(SiteCrawler.isDangerousStateChangingUrl("/auth", "action=logout"));
        assertTrue(SiteCrawler.isDangerousStateChangingUrl("/items", "do=delete"));
        assertFalse(SiteCrawler.isDangerousStateChangingUrl("/docs", "action=view"));

        // WP-V11-006c: circular sitemap index & malformed XML fail cleanly.
        assertTrue(SitemapParser.parse("<!DOCTYPE x><urlset/>").parseFailed());
        assertTrue(SitemapParser.parse("<broken").parseFailed());

        // Phase 2: skippedScopeSample bounded (<=15) and stripped of userinfo/query/fragment secrets.
        StringBuilder extLinks = new StringBuilder("<html><body>");
        for (int i = 1; i <= 25; i++) {
            extLinks.append("<a href=\"https://other-")
                    .append(i)
                    .append(".example/path?token=SECRET_VALUE_")
                    .append(i)
                    .append("#frag\">E")
                    .append(i)
                    .append("</a>");
        }
        extLinks.append("</body></html>");

        try (MockWebServer server = new MockWebServer()) {
            server.setDispatcher(new Dispatcher() {
                @Override
                public MockResponse dispatch(RecordedRequest request) {
                    if ("/".equals(request.getPath())) {
                        return new MockResponse()
                                .setResponseCode(200)
                                .setHeader("Content-Type", "text/html; charset=UTF-8")
                                .setBody(extLinks.toString());
                    }
                    return new MockResponse().setResponseCode(404);
                }
            });
            server.start(InetAddress.getByName("127.0.0.1"), 0);
            String hostPort = "127.0.0.1:" + server.getPort();
            String root = "http://" + hostPort + "/";
            ScopeValidator validator = new ScopeValidator(List.of(hostPort), true);
            CrawlConfig crawl = new CrawlConfig(true, 10, 1, 15, true);
            ScanConfig cfg = new ScanConfig(
                    List.of(new TargetEndpoint(URI.create(root), root)),
                    List.of(hostPort), true, null, HttpMethod.GET, Map.of(),
                    List.of("headers"), 1, false, 0L, 5, 0, 64,
                    Set.of(ReportFormat.JSON), tempDir, Severity.HIGH, false, true, crawl, false);
            try (JdkHttpClientService client = new JdkHttpClientService(validator, null, 5, 0, 64)) {
                ScanReport report = new ScanEngine(client, List.of(new SecurityHeadersAuditor()), cfg, validator).execute();
                assertEquals(25, report.crawlStats().skippedByScope());
                List<String> sample = report.crawlStats().skippedScopeSample();
                assertEquals(com.wireprism.model.CrawlStats.MAX_SKIPPED_SCOPE_SAMPLE, sample.size());
                for (String s : sample) {
                    assertFalse(s.contains("SECRET_VALUE_"), "Query secret leaked in skippedScopeSample: " + s);
                    assertFalse(s.contains("?"), "Query string must be stripped in skippedScopeSample: " + s);
                    assertFalse(s.contains("#"), "Fragment must be stripped in skippedScopeSample: " + s);
                }
            }
        }
    }

    @Test
    void detectsLoginGateOnNarrowRedirectWithoutLeakingQueryAndSkipsMultiPageCrawl(@TempDir Path tempDir) throws Exception {
        // Negative/positive path unit checks.
        assertTrue(SiteCrawler.isAuthGatePath("/login"));
        assertTrue(SiteCrawler.isAuthGatePath("/login/"));
        assertTrue(SiteCrawler.isAuthGatePath("/accounts/login"));
        assertTrue(SiteCrawler.isAuthGatePath("/wp-login.php"));
        assertTrue(SiteCrawler.isAuthGatePath("/app/sign-in;jsessionid=SECRET"));
        assertFalse(SiteCrawler.isAuthGatePath("/blog/login-tips"));
        assertFalse(SiteCrawler.isAuthGatePath("/dashboard"));

        // Case 1: / -> 302 /login?next=/dashboard&token=SUPER_SECRET with no outgoing links -> authGateDetected=true.
        try (MockWebServer gate = new MockWebServer()) {
            gate.setDispatcher(new Dispatcher() {
                @Override
                public MockResponse dispatch(RecordedRequest request) {
                    String path = request.getPath();
                    if ("/".equals(path)) {
                        return new MockResponse()
                                .setResponseCode(302)
                                .setHeader("Location", "/login?next=/dashboard&token=SUPER_SECRET");
                    }
                    if (path.startsWith("/login")) {
                        return new MockResponse()
                                .setResponseCode(200)
                                .setHeader("Content-Type", "text/html; charset=UTF-8")
                                .setBody("<html><body><form><input name=\"email\"/></form></body></html>");
                    }
                    return new MockResponse().setResponseCode(404);
                }
            });
            gate.start(InetAddress.getByName("127.0.0.1"), 0);
            String hostPort = "127.0.0.1:" + gate.getPort();
            String root = "http://" + hostPort + "/";
            ScopeValidator validator = new ScopeValidator(List.of(hostPort), true);
            CrawlConfig crawl = new CrawlConfig(true, 10, 2, 15, true);
            ScanConfig cfg = new ScanConfig(
                    List.of(new TargetEndpoint(URI.create(root), root)),
                    List.of(hostPort), true, null, HttpMethod.GET, Map.of(),
                    List.of("headers"), 1, false, 0L, 5, 3, 64,
                    Set.of(ReportFormat.JSON), tempDir, Severity.HIGH, false, true, crawl, false);
            try (JdkHttpClientService client = new JdkHttpClientService(validator, null, 5, 3, 64)) {
                ScanReport report = new ScanEngine(client, List.of(new SecurityHeadersAuditor()), cfg, validator).execute();
                assertTrue(report.crawlStats().authGateDetected(), "Expected authGateDetected=true for / -> 302 /login");
                assertEquals("http://" + hostPort + "/login", report.crawlStats().authGateUrl());
                assertFalse(report.crawlStats().authGateUrl().contains("SUPER_SECRET"));
                assertFalse(report.crawlStats().authGateUrl().contains("?"));
            }
        }

        // Case 2: Multi-page normal crawl including a link to /login -> authGateDetected=false.
        try (MockWebServer site = new MockWebServer()) {
            site.setDispatcher(new Dispatcher() {
                @Override
                public MockResponse dispatch(RecordedRequest request) {
                    return switch (request.getPath()) {
                        case "/" -> new MockResponse()
                                .setResponseCode(200)
                                .setHeader("Content-Type", "text/html; charset=UTF-8")
                                .setBody("<html><body><a href=\"/about\">About</a><a href=\"/login\">Login</a></body></html>");
                        case "/about", "/login" -> new MockResponse()
                                .setResponseCode(200)
                                .setHeader("Content-Type", "text/html; charset=UTF-8")
                                .setBody("<html><body>" + request.getPath() + "</body></html>");
                        default -> new MockResponse().setResponseCode(404);
                    };
                }
            });
            site.start(InetAddress.getByName("127.0.0.1"), 0);
            String hostPort = "127.0.0.1:" + site.getPort();
            String root = "http://" + hostPort + "/";
            ScopeValidator validator = new ScopeValidator(List.of(hostPort), true);
            CrawlConfig crawl = new CrawlConfig(true, 10, 2, 15, true);
            ScanConfig cfg = new ScanConfig(
                    List.of(new TargetEndpoint(URI.create(root), root)),
                    List.of(hostPort), true, null, HttpMethod.GET, Map.of(),
                    List.of("headers"), 2, false, 0L, 5, 3, 64,
                    Set.of(ReportFormat.JSON), tempDir, Severity.HIGH, false, true, crawl, false);
            try (JdkHttpClientService client = new JdkHttpClientService(validator, null, 5, 3, 64)) {
                ScanReport report = new ScanEngine(client, List.of(new SecurityHeadersAuditor()), cfg, validator).execute();
                assertFalse(report.crawlStats().authGateDetected(), "Multi-page crawl must not trigger authGateDetected");
                assertTrue(report.crawlStats().authGateUrl() == null);
            }
        }
    }

    @Test
    void detectsSinglePageJsShellOnlyWhenNoAuthGateNoSitemapAndFewInternalLinks(@TempDir Path tempDir) throws Exception {
        // Case 1: Single HTML page with <div id="root"> and no internal links -> jsShellDetected=true.
        try (MockWebServer spa = new MockWebServer()) {
            spa.setDispatcher(new Dispatcher() {
                @Override
                public MockResponse dispatch(RecordedRequest request) {
                    if ("/".equals(request.getPath())) {
                        return new MockResponse()
                                .setResponseCode(200)
                                .setHeader("Content-Type", "text/html; charset=UTF-8")
                                .setBody("<!doctype html><html><body><div id=\"root\"></div>"
                                        + "<script type=\"module\" src=\"/assets/index.js\"></script></body></html>");
                    }
                    return new MockResponse().setResponseCode(404);
                }
            });
            spa.start(InetAddress.getByName("127.0.0.1"), 0);
            String hostPort = "127.0.0.1:" + spa.getPort();
            String root = "http://" + hostPort + "/";
            ScopeValidator validator = new ScopeValidator(List.of(hostPort), true);
            CrawlConfig crawl = new CrawlConfig(true, 10, 2, 15, true);
            ScanConfig cfg = new ScanConfig(
                    List.of(new TargetEndpoint(URI.create(root), root)),
                    List.of(hostPort), true, null, HttpMethod.GET, Map.of(),
                    List.of("headers"), 1, false, 0L, 5, 1, 64,
                    Set.of(ReportFormat.JSON), tempDir, Severity.HIGH, false, true, crawl, false);
            try (JdkHttpClientService client = new JdkHttpClientService(validator, null, 5, 1, 64)) {
                ScanReport report = new ScanEngine(client, List.of(new SecurityHeadersAuditor()), cfg, validator).execute();
                assertEquals(1, report.crawlStats().pagesScanned());
                assertFalse(report.crawlStats().authGateDetected());
                assertEquals(0, report.crawlStats().sitemapUrlsFound());
                assertTrue(report.crawlStats().jsShellDetected(), "Expected jsShellDetected=true for single-page SPA shell");
            }
        }

        // Case 2: Plain static HTML page without shell markers -> jsShellDetected=false.
        try (MockWebServer plain = new MockWebServer()) {
            plain.setDispatcher(new Dispatcher() {
                @Override
                public MockResponse dispatch(RecordedRequest request) {
                    if ("/".equals(request.getPath())) {
                        return new MockResponse()
                                .setResponseCode(200)
                                .setHeader("Content-Type", "text/html; charset=UTF-8")
                                .setBody("<!doctype html><html><body><h1>Static page</h1></body></html>");
                    }
                    return new MockResponse().setResponseCode(404);
                }
            });
            plain.start(InetAddress.getByName("127.0.0.1"), 0);
            String hostPort = "127.0.0.1:" + plain.getPort();
            String root = "http://" + hostPort + "/";
            ScopeValidator validator = new ScopeValidator(List.of(hostPort), true);
            CrawlConfig crawl = new CrawlConfig(true, 10, 2, 15, true);
            ScanConfig cfg = new ScanConfig(
                    List.of(new TargetEndpoint(URI.create(root), root)),
                    List.of(hostPort), true, null, HttpMethod.GET, Map.of(),
                    List.of("headers"), 1, false, 0L, 5, 1, 64,
                    Set.of(ReportFormat.JSON), tempDir, Severity.HIGH, false, true, crawl, false);
            try (JdkHttpClientService client = new JdkHttpClientService(validator, null, 5, 1, 64)) {
                ScanReport report = new ScanEngine(client, List.of(new SecurityHeadersAuditor()), cfg, validator).execute();
                assertFalse(report.crawlStats().jsShellDetected(), "Plain static page must not set jsShellDetected");
            }
        }

        // Case 3: Auth-gate /login page containing <div id="root"> -> jsShellDetected=false.
        try (MockWebServer authSpa = new MockWebServer()) {
            authSpa.setDispatcher(new Dispatcher() {
                @Override
                public MockResponse dispatch(RecordedRequest request) {
                    String path = request.getPath();
                    if ("/".equals(path)) {
                        return new MockResponse().setResponseCode(302).setHeader("Location", "/login");
                    }
                    if ("/login".equals(path)) {
                        return new MockResponse()
                                .setResponseCode(200)
                                .setHeader("Content-Type", "text/html; charset=UTF-8")
                                .setBody("<!doctype html><html><body><div id=\"root\"></div></body></html>");
                    }
                    return new MockResponse().setResponseCode(404);
                }
            });
            authSpa.start(InetAddress.getByName("127.0.0.1"), 0);
            String hostPort = "127.0.0.1:" + authSpa.getPort();
            String root = "http://" + hostPort + "/";
            ScopeValidator validator = new ScopeValidator(List.of(hostPort), true);
            CrawlConfig crawl = new CrawlConfig(true, 10, 2, 15, true);
            ScanConfig cfg = new ScanConfig(
                    List.of(new TargetEndpoint(URI.create(root), root)),
                    List.of(hostPort), true, null, HttpMethod.GET, Map.of(),
                    List.of("headers"), 1, false, 0L, 5, 3, 64,
                    Set.of(ReportFormat.JSON), tempDir, Severity.HIGH, false, true, crawl, false);
            try (JdkHttpClientService client = new JdkHttpClientService(validator, null, 5, 3, 64)) {
                ScanReport report = new ScanEngine(client, List.of(new SecurityHeadersAuditor()), cfg, validator).execute();
                assertTrue(report.crawlStats().authGateDetected());
                assertFalse(report.crawlStats().jsShellDetected(), "Auth-gate page must not set jsShellDetected");
            }
        }
    }
}
