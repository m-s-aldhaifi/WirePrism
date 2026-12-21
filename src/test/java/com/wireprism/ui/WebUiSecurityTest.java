package com.wireprism.ui;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.wireprism.config.ScanConfig;
import com.wireprism.config.ScopeValidator;
import com.wireprism.engine.ScanEngine;
import com.wireprism.http.JdkHttpClientService;
import com.wireprism.model.HttpMethod;
import com.wireprism.model.ReportFormat;
import com.wireprism.model.ScanReport;
import com.wireprism.model.Severity;
import com.wireprism.model.TargetEndpoint;
import com.wireprism.modules.ModuleRegistry;
import okhttp3.mockwebserver.Dispatcher;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.InputStream;
import java.net.InetAddress;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class WebUiSecurityTest {

    @Test
    void enforcesHostTokenOriginPathTraversalBoundsAndStaticAssetHardening(@TempDir Path tempDir) throws Exception {
        // Static bundle hygiene check (zero DOM XSS sinks, zero inline style/script blocks).
        try (InputStream jsIn = getClass().getResourceAsStream("/ui/app.js");
             InputStream htmlIn = getClass().getResourceAsStream("/ui/index.html")) {
            String js = new String(jsIn.readAllBytes(), StandardCharsets.UTF_8);
            String html = new String(htmlIn.readAllBytes(), StandardCharsets.UTF_8);
            for (String forbidden : List.of("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "Function(")) {
                assertFalse(js.contains(forbidden), "Forbidden sink in app.js: " + forbidden);
            }
            assertFalse(html.contains("style="), "Inline style= attribute forbidden in index.html");
            assertFalse(html.matches("(?s).*<script(?![^>]*\\bsrc=).*>.*"), "Inline <script> block forbidden in index.html");
            assertTrue(html.contains("id=\"advanced-options\""), "Expected collapsible Advanced Options section");
            assertTrue(html.contains("modules-grid"), "Expected balanced modules-grid layout");
            assertTrue(html.contains("id=\"cli-preview\""), "Expected Equivalent CLI Command preview");
            assertTrue(html.contains("min=\"1\" max=\"64\""), "WP-002: threads input must allow 1-64");
            assertTrue(html.contains("id=\"yaml-ignored-notice\""), "WP-009: expected ignoredFields notice element");
            assertTrue(js.contains("shellQuote"), "Expected POSIX single-quote escaping helper in app.js");
            assertFalse(js.contains("vercel.json"), "WP-009: app.js must use server-derived hostingContexts, not duplicated PlatformDetector copy");
            assertFalse(js.contains("netlify.toml"), "WP-009: app.js must not duplicate PlatformDetector copy");
            assertTrue(js.contains("Threads\", 1, 64"), "WP-002: app.js must validate threads 1-64");
        }

        try (WirePrismWebUiServer ui = new WirePrismWebUiServer(0, tempDir)) {
            ui.start();
            int port = ui.port();
            String token = ui.sessionToken();

            // 1. Spoofed Host header, trailing dot, missing port -> 403; uppercase localhost -> allowed.
            String spoofResp = sendRawHttp(port,
                    "GET / HTTP/1.1\r\nHost: evil.com\r\nConnection: close\r\n\r\n");
            assertTrue(spoofResp.startsWith("HTTP/1.1 403"), "Expected 403 for spoofed Host, got: " + spoofResp);
            String trailingDotResp = sendRawHttp(port,
                    "GET / HTTP/1.1\r\nHost: localhost.:" + port + "\r\nConnection: close\r\n\r\n");
            assertTrue(trailingDotResp.startsWith("HTTP/1.1 403"), "Expected 403 for trailing-dot Host");
            String noPortResp = sendRawHttp(port,
                    "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
            assertTrue(noPortResp.startsWith("HTTP/1.1 403"), "Expected 403 for Host missing port");
            String upperHostResp = sendRawHttp(port,
                    "GET / HTTP/1.1\r\nHost: LOCALHOST:" + port + "\r\nConnection: close\r\n\r\n");
            assertTrue(upperHostResp.startsWith("HTTP/1.1 200"), "Expected 200 for uppercase LOCALHOST:<port>");
            String dupHostResp = sendRawHttp(port,
                    "GET / HTTP/1.1\r\nHost: 127.0.0.1:" + port + "\r\nHost: evil.com\r\nConnection: close\r\n\r\n");
            assertTrue(dupHostResp.startsWith("HTTP/1.1 403") || dupHostResp.startsWith("HTTP/1.1 400"),
                    "Expected 403/400 for duplicate Host headers");

            HttpClient client = HttpClient.newHttpClient();

            // 2. Missing token -> 401; invalid or duplicate token -> 403.
            HttpResponse<String> noTok = client.send(
                    HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/api/meta")).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(401, noTok.statusCode());
            assertTrue(noTok.headers().firstValue("Content-Security-Policy").orElse("")
                    .contains("default-src 'none'"));

            HttpResponse<String> badTok = client.send(
                    HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/api/meta"))
                            .header("X-WirePrism-Token", "wrong-token")
                            .GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(403, badTok.statusCode());

            // Token query fallback must never authenticate.
            HttpResponse<String> queryTok = client.send(
                    HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/api/meta?token=" + token))
                            .GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(401, queryTok.statusCode());

            // Duplicate X-WirePrism-Token headers (first empty, second valid) -> 403 (WP-V11-002).
            String dupTokResp = sendRawHttp(port,
                    "GET /api/meta HTTP/1.1\r\nHost: 127.0.0.1:" + port
                            + "\r\nX-WirePrism-Token: \r\nX-WirePrism-Token: " + token
                            + "\r\nConnection: close\r\n\r\n");
            assertTrue(dupTokResp.startsWith("HTTP/1.1 403"), "Expected 403 for duplicate token headers, got: " + dupTokResp);

            // 3. Cross-origin, cross-port, null Origin, duplicate Origin, Sec-Fetch-Site, and invalid Content-Type -> 403/415 (WP-V11-002).
            for (String origin : List.of("https://evil.example", "http://127.0.0.1:9999",
                    "http://localhost:" + port, "null")) {
                HttpResponse<String> crossOrigin = client.send(
                        HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/api/scan"))
                                .header("X-WirePrism-Token", token)
                                .header("Content-Type", "application/json")
                                .header("Origin", origin)
                                .POST(HttpRequest.BodyPublishers.ofString("{}"))
                                .build(),
                        HttpResponse.BodyHandlers.ofString());
                assertEquals(403, crossOrigin.statusCode(), "Origin should be blocked: " + origin);
            }

            String dupOriginResp = sendRawHttp(port,
                    "POST /api/scan HTTP/1.1\r\nHost: 127.0.0.1:" + port
                            + "\r\nX-WirePrism-Token: " + token
                            + "\r\nContent-Type: application/json"
                            + "\r\nOrigin: http://127.0.0.1:" + port
                            + "\r\nOrigin: https://evil.example"
                            + "\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
            assertTrue(dupOriginResp.startsWith("HTTP/1.1 403"), "Expected 403 for duplicate Origin headers");

            String badSecFetchResp = sendRawHttp(port,
                    "POST /api/scan HTTP/1.1\r\nHost: 127.0.0.1:" + port
                            + "\r\nX-WirePrism-Token: " + token
                            + "\r\nContent-Type: application/json"
                            + "\r\nSec-Fetch-Site: cross-site"
                            + "\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
            assertTrue(badSecFetchResp.startsWith("HTTP/1.1 403"), "Expected 403 for Sec-Fetch-Site: cross-site");

            HttpResponse<String> badCt = client.send(
                    HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/api/scan"))
                            .header("X-WirePrism-Token", token)
                            .header("Content-Type", "application/json-evil")
                            .POST(HttpRequest.BodyPublishers.ofString("{}"))
                            .build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(415, badCt.statusCode(), "Content-Type prefix spoof must be rejected");

            // Oversized POST /api/scan body -> 413.
            String oversized = "{\"targets\":[\"https://example.com/" + "a".repeat(WirePrismWebUiServer.MAX_SCAN_BODY_BYTES + 100) + "\"]}";
            HttpResponse<String> tooLarge = client.send(
                    HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/api/scan"))
                            .header("X-WirePrism-Token", token)
                            .header("Content-Type", "application/json")
                            .POST(HttpRequest.BodyPublishers.ofString(oversized))
                            .build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(413, tooLarge.statusCode());

            // Non-textual JSON header value rejected without echoing secret value (WP-V11-003, WP-V11-008).
            String badHeaderJson = "{\"targets\":[\"http://127.0.0.1:1/\"],\"headers\":{\"Authorization\":123456789}}";
            HttpResponse<String> badHdrResp = client.send(
                    HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/api/scan"))
                            .header("X-WirePrism-Token", token)
                            .header("Content-Type", "application/json")
                            .POST(HttpRequest.BodyPublishers.ofString(badHeaderJson))
                            .build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(400, badHdrResp.statusCode());
            assertFalse(badHdrResp.body().contains("123456789"));

            // Float-to-int coercion rejected (WP-V11-004).
            HttpResponse<String> floatResp = client.send(
                    HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/api/scan"))
                            .header("X-WirePrism-Token", token)
                            .header("Content-Type", "application/json")
                            .POST(HttpRequest.BodyPublishers.ofString(
                                    "{\"targets\":[\"https://example.com/\"],\"threads\":4.9}"))
                            .build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(400, floatResp.statusCode());

            // 4. Path traversal scanId, unowned pre-existing UUID dir, and invalid format rejected.
            HttpResponse<String> trav = client.send(
                    HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/api/runs/..%2Fetc/report/json"))
                            .header("X-WirePrism-Token", token)
                            .GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(400, trav.statusCode());

            String foreignUuid = "11111111-1111-1111-1111-111111111111";
            Path foreignDir = tempDir.resolve(foreignUuid);
            Files.createDirectories(foreignDir);
            Files.writeString(foreignDir.resolve("wireprism-report.json"), "{\"stale\":true}");
            HttpResponse<String> foreignResp = client.send(
                    HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port
                                    + "/api/runs/" + foreignUuid + "/report/json"))
                            .header("X-WirePrism-Token", token)
                            .GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(404, foreignResp.statusCode(), "Unregistered pre-existing run dir must not be served");

            HttpResponse<String> badFmt = client.send(
                    HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port
                                    + "/api/runs/" + foreignUuid + "/report/exe"))
                            .header("X-WirePrism-Token", token)
                            .GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            assertTrue(badFmt.statusCode() == 400 || badFmt.statusCode() == 404);

            // 5. Bundled favicon.svg served strictly with image/svg+xml, nosniff, img-src 'self' (no data:), traversal blocked.
            HttpResponse<String> favResp = client.send(
                    HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/favicon.svg")).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(200, favResp.statusCode());
            assertTrue(favResp.headers().firstValue("Content-Type").orElse("").toLowerCase(java.util.Locale.ROOT)
                    .startsWith("image/svg+xml"), "Expected image/svg+xml Content-Type");
            assertEquals("nosniff", favResp.headers().firstValue("X-Content-Type-Options").orElse(""));
            String favCsp = favResp.headers().firstValue("Content-Security-Policy").orElse("");
            assertTrue(favCsp.contains("img-src 'self'"), "Expected img-src 'self' CSP: " + favCsp);
            assertFalse(favCsp.contains("data:"), "CSP must not relax img-src with data:");
            assertTrue(favResp.body().contains("<svg") && favResp.body().contains("WirePrism"));

            for (String badPath : List.of("/../favicon.svg", "/%2e%2e/favicon.svg", "/ui/favicon.svg")) {
                String rawFav = sendRawHttp(port,
                        "GET " + badPath + " HTTP/1.1\r\nHost: 127.0.0.1:" + port + "\r\nConnection: close\r\n\r\n");
                assertTrue(rawFav.startsWith("HTTP/1.1 404") || rawFav.startsWith("HTTP/1.1 400"),
                        "Expected 404/400 for traversal path " + badPath + ", got: " + rawFav);
            }
        }
    }

    @Test
    void scansLocalMultiPageSiteRetrievesAllFormatsAndPassesDogfoodingSelfScan(@TempDir Path tempDir) throws Exception {
        try (WirePrismWebUiServer ui = new WirePrismWebUiServer(0, tempDir);
             MockWebServer targetSite = new MockWebServer()) {
            ui.start();
            int uiPort = ui.port();
            String token = ui.sessionToken();

            // Dogfooding self-scan: WirePrism's OWN ScanEngine (all 8 modules!) against live wireprism ui.
            String uiUrl = "http://127.0.0.1:" + uiPort + "/";
            ScopeValidator selfValidator = new ScopeValidator(List.of("127.0.0.1:" + uiPort), true);
            ModuleRegistry registry = new ModuleRegistry();
            assertEquals(8, registry.allModules().size(), "Expected all 8 passive modules registered");
            ScanConfig selfConfig = new ScanConfig(
                    List.of(new TargetEndpoint(URI.create(uiUrl), uiUrl)),
                    List.of("127.0.0.1:" + uiPort), true, null, HttpMethod.GET, Map.of(),
                    registry.allModules().stream().map(m -> m.id()).toList(),
                    1, false, 0L, 5, 0, 128, Set.of(ReportFormat.JSON),
                    tempDir.resolve("self"), Severity.MEDIUM, false, true);
            try (JdkHttpClientService http = new JdkHttpClientService(selfValidator, null, 5, 0, 128)) {
                ScanReport selfReport = new ScanEngine(http, registry.allModules(), selfConfig, selfValidator).execute();
                assertEquals(1, selfReport.summary().targetsSucceeded());
                assertEquals(0, selfReport.summary().countsBySeverity().get(Severity.CRITICAL),
                        "UI self-scan findings: " + selfReport.findings());
                assertEquals(0, selfReport.summary().countsBySeverity().get(Severity.HIGH),
                        "UI self-scan findings: " + selfReport.findings());
                assertEquals(0, selfReport.summary().countsBySeverity().get(Severity.MEDIUM),
                        "UI self-scan findings: " + selfReport.findings());
            }

            // Real multi-page scan via POST /api/scan with crawl enabled and all 4 formats.
            targetSite.setDispatcher(new Dispatcher() {
                @Override
                public MockResponse dispatch(RecordedRequest request) {
                    return switch (request.getPath()) {
                        case "/robots.txt" -> new MockResponse().setResponseCode(404);
                        case "/sitemap.xml" -> new MockResponse().setResponseCode(404);
                        case "/" -> new MockResponse()
                                .setResponseCode(200)
                                .setHeader("Content-Type", "text/html; charset=UTF-8")
                                .setHeader("Server", "GitHub.com")
                                .setBody("<html><body><a href=\"/page2\">Page 2</a></body></html>");
                        default -> new MockResponse()
                                .setResponseCode(200)
                                .setHeader("Content-Type", "text/html; charset=UTF-8")
                                .setHeader("Server", "GitHub.com")
                                .setBody("<html><body>Page 2</body></html>");
                    };
                }
            });
            targetSite.start(InetAddress.getByName("127.0.0.1"), 0);
            String siteUrl = "http://127.0.0.1:" + targetSite.getPort() + "/";

            String payload = String.format("""
                    {
                      "targets": ["%s"],
                      "allowPrivateIps": true,
                      "method": "GET",
                      "modules": ["headers", "info-leak", "xss-defense"],
                      "formats": ["html", "pdf", "json", "sarif"],
                      "failOn": "high",
                      "threads": 3,
                      "rateLimitMs": 25,
                      "timeoutSec": 7,
                      "maxRedirects": 2,
                      "crawl": { "enabled": true, "maxPages": 5, "maxDepth": 1, "timeoutSec": 15, "respectRobots": true }
                    }
                    """, siteUrl);

            HttpClient client = HttpClient.newHttpClient();
            // Validate out-of-range Advanced Options rejected 400.
            for (String badAdv : List.of(
                    "\"threads\": 65",
                    "\"maxRedirects\": 6",
                    "\"timeoutSec\": 0",
                    "\"rateLimitMs\": -1",
                    "\"crawl\": { \"enabled\": true, \"maxPages\": 201 }")) {
                String badPayload = String.format("{\"targets\":[\"%s\"],\"allowPrivateIps\":true,%s}", siteUrl, badAdv);
                HttpResponse<String> badAdvResp = client.send(
                        HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + uiPort + "/api/scan"))
                                .header("X-WirePrism-Token", token)
                                .header("Content-Type", "application/json")
                                .POST(HttpRequest.BodyPublishers.ofString(badPayload))
                                .build(),
                        HttpResponse.BodyHandlers.ofString());
                assertEquals(400, badAdvResp.statusCode(), "Expected 400 for " + badAdv);
            }

            // Validate /api/parse-config returns Advanced Options fields and ignoredFields[] without secret values (WP-009).
            String yamlReq = "{\"yaml\":\"targets:\\n  - https://example.com/\\nthreads: 32\\nrateLimitMs: 150\\ntimeoutSec: 12\\nmaxRedirects: 2\\nmaxBodyKb: 1024\\nvirtualThreads: true\\nheaders:\\n  Authorization: \\\"Bearer UI_SECRET_NEVER_ECHO\\\"\\nheaderEnv:\\n  X-Token: MY_TOKEN_ENV\\nout: ./custom-out\\nbaseline: prev.json\\n\"}";
            HttpResponse<String> parseResp = client.send(
                    HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + uiPort + "/api/parse-config"))
                            .header("X-WirePrism-Token", token)
                            .header("Content-Type", "application/json")
                            .POST(HttpRequest.BodyPublishers.ofString(yamlReq))
                            .build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(200, parseResp.statusCode(), parseResp.body());
            assertFalse(parseResp.body().contains("UI_SECRET_NEVER_ECHO"), "WP-009: must never echo YAML secret values");
            JsonNode parseRoot = new ObjectMapper().readTree(parseResp.body());
            JsonNode parsedCfg = parseRoot.get("config");
            assertEquals(32, parsedCfg.get("threads").asInt());
            assertEquals(150, parsedCfg.get("rateLimitMs").asInt());
            assertEquals(12, parsedCfg.get("timeoutSec").asInt());
            assertEquals(2, parsedCfg.get("maxRedirects").asInt());
            assertEquals(1024, parsedCfg.get("maxBodyKb").asInt());
            List<String> ignoredFields = new java.util.ArrayList<>();
            parseRoot.get("ignoredFields").forEach(n -> ignoredFields.add(n.asText()));
            for (String expected : List.of("virtualThreads", "headers", "headerEnv", "maxBodyKb", "out", "baseline")) {
                assertTrue(ignoredFields.contains(expected), "Expected ignoredFields to include " + expected + ": " + ignoredFields);
            }

            HttpResponse<String> scanResp = client.send(
                    HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + uiPort + "/api/scan"))
                            .header("X-WirePrism-Token", token)
                            .header("Content-Type", "application/json")
                            .POST(HttpRequest.BodyPublishers.ofString(payload))
                            .build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(200, scanResp.statusCode(), scanResp.body());

            ObjectMapper mapper = new ObjectMapper();
            JsonNode json = mapper.readTree(scanResp.body());
            String scanId = json.get("scanId").asText();
            assertTrue(json.get("report").get("crawlStats").get("enabled").asBoolean());
            assertEquals(2, json.get("report").get("crawlStats").get("pagesScanned").asInt());
            assertTrue(json.get("report").get("groupedFindings").size() >= 1);
            assertTrue(json.has("hostingContexts") && json.get("hostingContexts").size() == 1,
                    "WP-009: /api/scan must return server-derived hostingContexts");
            assertEquals("GitHub Pages", json.get("hostingContexts").get(0).get("platform").asText());
            assertTrue(json.get("hostingContexts").get(0).get("guidance").asText().contains("GitHub Pages"));

            // WP-002: threads=32 submits cleanly to /api/scan.
            String t32Payload = String.format("{\"targets\":[\"%s\"],\"allowPrivateIps\":true,\"threads\":32,\"formats\":[\"json\"]}", siteUrl);
            HttpResponse<String> t32Resp = client.send(
                    HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + uiPort + "/api/scan"))
                            .header("X-WirePrism-Token", token)
                            .header("Content-Type", "application/json")
                            .POST(HttpRequest.BodyPublishers.ofString(t32Payload))
                            .build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(200, t32Resp.statusCode(), "WP-002: threads=32 must succeed: " + t32Resp.body());

            // WP-009: report download exceeding 32 MiB cap is rejected with 413 (sparse file to avoid disk bloat).
            String oversizedScanId = mapper.readTree(t32Resp.body()).get("scanId").asText();
            Path hugeReport = tempDir.resolve(oversizedScanId).resolve("wireprism-report.json");
            try (java.io.RandomAccessFile raf = new java.io.RandomAccessFile(hugeReport.toFile(), "rw")) {
                raf.setLength(WirePrismWebUiServer.MAX_DOWNLOAD_BYTES + 1024L);
            }
            HttpResponse<String> tooBigDl = client.send(
                    HttpRequest.newBuilder(URI.create(
                                    "http://127.0.0.1:" + uiPort + "/api/runs/" + oversizedScanId + "/report/json"))
                            .header("X-WirePrism-Token", token)
                            .GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(413, tooBigDl.statusCode(), "WP-009: >32 MiB download must return 413");

            for (String fmt : List.of("html", "pdf", "json", "sarif")) {
                HttpResponse<byte[]> dl = client.send(
                        HttpRequest.newBuilder(URI.create(
                                        "http://127.0.0.1:" + uiPort + "/api/runs/" + scanId + "/report/" + fmt))
                                .header("X-WirePrism-Token", token)
                                .GET().build(),
                        HttpResponse.BodyHandlers.ofByteArray());
                assertEquals(200, dl.statusCode());
                if ("pdf".equals(fmt)) {
                    assertEquals("%PDF", new String(dl.body(), 0, 4, StandardCharsets.US_ASCII));
                }
                if ("json".equals(fmt) || "sarif".equals(fmt)) {
                    assertTrue(dl.headers().firstValue("Content-Disposition").orElse("").startsWith("attachment"));
                }
                if ("sarif".equals(fmt)) {
                    assertEquals("2.1.0", mapper.readTree(dl.body()).get("version").asText());
                }
            }
        }
    }

    private static String sendRawHttp(int port, String rawRequest) throws Exception {
        try (Socket socket = new Socket("127.0.0.1", port)) {
            socket.getOutputStream().write(rawRequest.getBytes(StandardCharsets.US_ASCII));
            socket.getOutputStream().flush();
            return new String(socket.getInputStream().readAllBytes(), StandardCharsets.US_ASCII);
        }
    }
}
