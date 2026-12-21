package com.wireprism.http;

import com.wireprism.config.ScopeValidator;
import com.wireprism.config.ScopeViolationException;
import com.wireprism.config.ScanConfig;
import com.wireprism.config.TargetLoader;
import com.wireprism.engine.ScanEngine;
import com.wireprism.model.HttpMethod;
import com.wireprism.model.HttpRequest;
import com.wireprism.model.HttpResponse;
import com.wireprism.model.ReportFormat;
import com.wireprism.model.ScanReport;
import com.wireprism.model.Severity;
import com.wireprism.model.TargetEndpoint;
import com.wireprism.modules.SqlInjectionScanner;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ScopeAndRedirectTest {

    @Test
    void blocksPrivateLoopbackMetadataAndIpv6UlaByDefault() throws Exception {
        ScopeValidator.HostResolver fakeResolver = host -> switch (host) {
            case "loop.test" -> new InetAddress[]{InetAddress.getByName("127.0.0.1")};
            case "rfc1918-10.test" -> new InetAddress[]{InetAddress.getByName("10.0.0.5")};
            case "rfc1918-172.test" -> new InetAddress[]{InetAddress.getByName("172.16.4.2")};
            case "rfc1918-192.test" -> new InetAddress[]{InetAddress.getByName("192.168.1.10")};
            case "meta.test" -> new InetAddress[]{InetAddress.getByName("169.254.169.254")};
            case "unspec.test" -> new InetAddress[]{InetAddress.getByName("0.0.0.0")};
            case "mcast.test" -> new InetAddress[]{InetAddress.getByName("224.0.0.1")};
            case "cgnat.test" -> new InetAddress[]{InetAddress.getByName("100.64.0.1")};
            case "ula.test" -> new InetAddress[]{InetAddress.getByName("fd12:3456:789a::1")};
            case "public.test" -> new InetAddress[]{InetAddress.getByName("93.184.216.34")};
            default -> throw new java.net.UnknownHostException(host);
        };

        List<String> hosts = List.of(
                "loop.test,rfc1918-10.test,rfc1918-172.test,rfc1918-192.test,"
                        + "meta.test,unspec.test,mcast.test,cgnat.test,ula.test,public.test");
        ScopeValidator strict = new ScopeValidator(hosts, false, fakeResolver);

        for (String blocked : List.of("loop.test", "rfc1918-10.test", "rfc1918-172.test",
                "rfc1918-192.test", "meta.test", "unspec.test", "mcast.test", "cgnat.test", "ula.test")) {
            assertThrows(ScopeViolationException.class,
                    () -> strict.validateScopeAndResolve(URI.create("https://" + blocked + "/")),
                    "Expected private/internal host to be blocked: " + blocked);
        }

        // Public IP succeeds.
        URI ok = strict.validateScopeAndResolve(URI.create("https://public.test/"));
        assertEquals("https://public.test/", ok.toString());

        // With --allow-private-ips, private host is allowed.
        ScopeValidator permissive = new ScopeValidator(hosts, true, fakeResolver);
        assertEquals("https://loop.test/",
                permissive.validateScopeAndResolve(URI.create("https://loop.test/")).toString());
    }

    @Test
    void normalizesCaseTrailingDotIdnAndMatchesExplicitPorts() {
        ScopeValidator portScoped = new ScopeValidator(
                List.of("EXAMPLE.COM.:8443", "münchen.example", "[::1]:8080"),
                true,
                host -> new InetAddress[]{InetAddress.getByName("93.184.216.34")}
        );
        URI normalized = ScopeValidator.normalizeAndValidateUri("HTTPS://Example.COM.:8443/path#frag");
        assertEquals("https://example.com:8443/path", normalized.toString());
        portScoped.validateAllowlist(normalized);

        // Wrong port rejected.
        assertThrows(ScopeViolationException.class,
                () -> portScoped.validateAllowlist(URI.create("https://example.com:9443/path")));
        // Out-of-scope host rejected.
        assertThrows(ScopeViolationException.class,
                () -> portScoped.validateAllowlist(URI.create("https://evil.example/")));
        // IDN normalized to punycode.
        URI idn = ScopeValidator.normalizeAndValidateUri("https://MÜNCHEN.EXAMPLE./");
        assertTrue(idn.getHost().startsWith("xn--"));
        portScoped.validateAllowlist(idn);
        // IPv6 bracket handling.
        URI ipv6 = ScopeValidator.normalizeAndValidateUri("http://[::1]:8080/health");
        portScoped.validateAllowlist(ipv6);
    }

    @Test
    void targetsFileDeduplicatesAndFailsClosedOnOutOfScope(@TempDir Path tempDir) throws Exception {
        ScopeValidator validator = new ScopeValidator(List.of("example.com"), false);
        Path good = tempDir.resolve("good.txt");
        Files.writeString(good, "# comment\n\nhttps://example.com/a\nhttps://EXAMPLE.COM./a\nhttps://example.com/b\n");
        List<TargetEndpoint> loaded = TargetLoader.loadTargets(List.of(), good, validator);
        assertEquals(2, loaded.size());

        Path bad = tempDir.resolve("bad.txt");
        Files.writeString(bad, "https://example.com/a\nhttps://evil.example/b\n");
        assertThrows(ScopeViolationException.class, () -> TargetLoader.loadTargets(List.of(), bad, validator));
    }

    @Test
    void blocksCrossHostRedirectAndTerminatesLoops() throws Exception {
        try (MockWebServer primary = new MockWebServer();
             MockWebServer external = new MockWebServer()) {
            primary.start(InetAddress.getByName("127.0.0.1"), 0);
            external.start(InetAddress.getByName("127.0.0.1"), 0);

            primary.enqueue(new MockResponse()
                    .setResponseCode(302)
                    .setHeader("Location", "http://127.0.0.1:" + external.getPort() + "/secret"));
            primary.enqueue(new MockResponse()
                    .setResponseCode(302)
                    .setHeader("Location", "/loop-b"));
            primary.enqueue(new MockResponse()
                    .setResponseCode(302)
                    .setHeader("Location", "/loop-a"));

            ScopeValidator validator = new ScopeValidator(
                    List.of("127.0.0.1:" + primary.getPort()), true);
            try (JdkHttpClientService client = new JdkHttpClientService(validator, null, 5, 3, 64)) {
                HttpRequest crossHost = new HttpRequest(
                        HttpMethod.GET, URI.create("http://127.0.0.1:" + primary.getPort() + "/out"), Map.of());
                assertThrows(ScopeViolationException.class, () -> client.execute(crossHost));
                assertEquals(0, external.getRequestCount(), "External server must never receive a request");

                HttpRequest loop = new HttpRequest(
                        HttpMethod.GET, URI.create("http://127.0.0.1:" + primary.getPort() + "/loop-a"), Map.of());
                IOException ex = assertThrows(IOException.class, () -> client.execute(loop));
                assertTrue(ex.getMessage().toLowerCase().contains("loop"));
            }
        }
    }

    @Test
    void enforcesAcceptEncodingIdentityBodyCapAndBinarySkip() throws Exception {
        try (MockWebServer server = new MockWebServer()) {
            server.start(InetAddress.getByName("127.0.0.1"), 0);
            // 1. Oversized text body (> 64 KB cap)
            String bigBody = "X".repeat(80 * 1024);
            server.enqueue(new MockResponse()
                    .setResponseCode(200)
                    .setHeader("Content-Type", "text/plain; charset=UTF-8")
                    .setBody(bigBody));
            // 2. Binary response
            server.enqueue(new MockResponse()
                    .setResponseCode(200)
                    .setHeader("Content-Type", "image/png")
                    .setBody("fake-binary-bytes-java.sql.SQLException"));

            ScopeValidator validator = new ScopeValidator(List.of("127.0.0.1"), true);
            try (JdkHttpClientService client = new JdkHttpClientService(validator, null, 5, 2, 64)) {
                HttpResponse truncated = client.execute(new HttpRequest(
                        HttpMethod.GET, URI.create("http://127.0.0.1:" + server.getPort() + "/big"), Map.of()));
                assertTrue(truncated.bodyTruncated());
                assertEquals(64 * 1024, truncated.body().length());
                var recorded = server.takeRequest();
                assertEquals("identity", recorded.getHeader("Accept-Encoding"));

                HttpResponse binary = client.execute(new HttpRequest(
                        HttpMethod.GET, URI.create("http://127.0.0.1:" + server.getPort() + "/img"), Map.of()));
                assertFalse(binary.bodyTruncated());
                assertEquals("", binary.body());
            }
        }
    }

    @Test
    void blocksTransitionSpecialIpsRejectsParserDifferentialsAndCanonicalizesIpv6() throws Exception {
        ScopeValidator.HostResolver fakeResolver = host -> switch (host) {
            case "v4compat.test" -> new InetAddress[]{InetAddress.getByAddress(
                    new byte[]{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 127, 0, 0, 1})};
            case "nat64-wk.test" -> new InetAddress[]{InetAddress.getByName("64:ff9b::127.0.0.1")};
            case "nat64-local.test" -> new InetAddress[]{InetAddress.getByName("64:ff9b:1::1")};
            case "sixtofour.test" -> new InetAddress[]{InetAddress.getByName("2002:7f00:1::")};
            case "teredo.test" -> new InetAddress[]{InetAddress.getByName("2001:0000::1")};
            case "discard.test" -> new InetAddress[]{InetAddress.getByName("100::1")};
            case "doc6.test" -> new InetAddress[]{InetAddress.getByName("2001:db8::1")};
            case "ietf.test" -> new InetAddress[]{InetAddress.getByName("192.0.0.1")};
            case "testnet1.test" -> new InetAddress[]{InetAddress.getByName("192.0.2.1")};
            case "bench.test" -> new InetAddress[]{InetAddress.getByName("198.18.0.1")};
            case "testnet2.test" -> new InetAddress[]{InetAddress.getByName("198.51.100.1")};
            case "testnet3.test" -> new InetAddress[]{InetAddress.getByName("203.0.113.1")};
            default -> throw new java.net.UnknownHostException(host);
        };
        List<String> all = List.of("v4compat.test,nat64-wk.test,nat64-local.test,sixtofour.test,teredo.test,"
                + "discard.test,doc6.test,ietf.test,testnet1.test,bench.test,testnet2.test,testnet3.test");
        ScopeValidator strict = new ScopeValidator(all, false, fakeResolver);
        for (String blocked : List.of("v4compat.test", "nat64-wk.test", "nat64-local.test", "sixtofour.test",
                "teredo.test", "discard.test", "doc6.test", "ietf.test", "testnet1.test", "bench.test",
                "testnet2.test", "testnet3.test")) {
            assertThrows(ScopeViolationException.class,
                    () -> strict.validateScopeAndResolve(URI.create("https://" + blocked + "/")),
                    "Expected blocked address for " + blocked);
        }

        // Fullwidth delimiters, percent-encoded authority, backslashes, NBSP, empty trailing ':' port.
        for (String badUrl : List.of(
                "https://allowed.com\uFF20evil.com/",
                "https://allowed.com\uFF0Fevil.com/",
                "https://allowed.com\uFF3Cevil.com/",
                "https://allowed.com\uFF1A8443/",
                "https://allowed.com\uFF1Ffoo=1",
                "https://allowed.com\uFF03frag",
                "https://allowed.com%40evil.com/",
                "https://allowed.com\\@evil.com/",
                "https://allowed\u00A0.com/",
                "http://allowed.com:/",
                "http://[::1]:/"
        )) {
            assertThrows(ScopeViolationException.class,
                    () -> ScopeValidator.normalizeAndValidateUri(badUrl),
                    "Expected parser rejection for " + badUrl);
        }
        assertThrows(IllegalArgumentException.class, () -> ScopeValidator.parseAllowHosts(List.of("allowed.com\\x")));
        assertThrows(IllegalArgumentException.class, () -> ScopeValidator.parseAllowHosts(List.of("allowed%2ecom")));
        assertThrows(IllegalArgumentException.class, () -> ScopeValidator.parseAllowHosts(List.of("allowed\u00A0.com")));
        assertThrows(IllegalArgumentException.class, () -> ScopeValidator.parseAllowHosts(List.of("[example.com]")));
        assertThrows(IllegalArgumentException.class, () -> ScopeValidator.parseAllowHosts(List.of("[127.0.0.1]")));

        // Malformed IPv6 edge cases, leading-zero embedded IPv4, oversized literal, bracketed non-IPv6, trailing dot.
        for (String badHost : List.of(
                "::ffff:010.0.0.1",
                "0:".repeat(10_000),
                "[example.com]",
                "[127.0.0.1]",
                "::1.",
                ":::",
                "1::2::3",
                "fe80::1%eth0"
        )) {
            assertThrows(ScopeViolationException.class,
                    () -> ScopeValidator.normalizeHost(badHost),
                    "Expected host/IPv6 rejection for length=" + badHost.length());
        }
        // RFC 5952: single zero run NOT compressed; tied zero runs compress leftmost.
        assertEquals("2001:db8:0:1:1:1:1:1", ScopeValidator.normalizeHost("2001:0db8:0000:0001:0001:0001:0001:0001"));
        assertEquals("2001::1:0:0:1:1", ScopeValidator.normalizeHost("2001:0:0:1:0:0:1:1"));

        // Canonical IPv6 literal matching (0:0:0:0:0:0:0:1 == ::1).
        ScopeValidator ipv6Scope = new ScopeValidator(List.of("[::1]:8443"), true);
        URI expanded = ScopeValidator.normalizeAndValidateUri("https://[0:0:0:0:0:0:0:1]:8443/ok");
        assertEquals("https://[::1]:8443/ok", expanded.toString());
        ipv6Scope.validateAllowlist(expanded);
    }

    @Test
    void stripsSensitiveHeadersCrossPortBlocksHttpsDowngradeAndRejectsMultipleLocations(@TempDir Path tempDir) throws Exception {
        try (MockWebServer primary = new MockWebServer();
             MockWebServer secondary = new MockWebServer()) {
            primary.start(InetAddress.getByName("127.0.0.1"), 0);
            secondary.start(InetAddress.getByName("127.0.0.1"), 0);

            primary.enqueue(new MockResponse()
                    .setResponseCode(302)
                    .setHeader("Location", "http://127.0.0.1:" + secondary.getPort() + "/dest"));
            secondary.enqueue(new MockResponse()
                    .setResponseCode(302)
                    .setHeader("Location", "http://127.0.0.1:" + primary.getPort() + "/back"));
            primary.enqueue(new MockResponse().setResponseCode(200).setBody("returned"));
            primary.enqueue(new MockResponse()
                    .setResponseCode(302)
                    .setHeader("Location", "/same-hop"));
            primary.enqueue(new MockResponse().setResponseCode(200).setBody("same-origin"));
            primary.enqueue(new MockResponse()
                    .setResponseCode(302)
                    .addHeader("Location", "/a")
                    .addHeader("Location", "/b"));
            primary.enqueue(new MockResponse()
                    .setResponseCode(302)
                    .addHeader("Location", "/a")
                    .addHeader("Location", " "));

            ScopeValidator validator = new ScopeValidator(
                    List.of("127.0.0.1:" + primary.getPort(), "127.0.0.1:" + secondary.getPort()), true);
            try (JdkHttpClientService client = new JdkHttpClientService(validator, null, 5, 3, 64)) {
                Map<String, String> headers = Map.of(
                        "Authorization", "Bearer SECRET_AUTH_TOKEN",
                        "Proxy-Authorization", "Basic SECRET_PROXY_AUTH",
                        "Cookie", "sid=SECRET_COOKIE",
                        "X-Api-Key", "SECRET_API_KEY",
                        "X-Auth-Token", "SECRET_X_AUTH",
                        "X-Audit-Run", "ci-check"
                );
                // 2-hop redirect primary -> secondary -> primary: headers must STAY stripped on hop 2.
                HttpResponse resp = client.execute(new HttpRequest(
                        HttpMethod.GET, URI.create("http://127.0.0.1:" + primary.getPort() + "/start"), headers));
                assertEquals(200, resp.statusCode());
                RecordedRequest first = primary.takeRequest();
                assertEquals("Bearer SECRET_AUTH_TOKEN", first.getHeader("Authorization"));
                RecordedRequest second = secondary.takeRequest();
                assertEquals(null, second.getHeader("Authorization"));
                assertEquals(null, second.getHeader("Proxy-Authorization"));
                assertEquals(null, second.getHeader("Cookie"));
                assertEquals(null, second.getHeader("X-Api-Key"));
                assertEquals(null, second.getHeader("X-Auth-Token"));
                assertEquals("ci-check", second.getHeader("X-Audit-Run"));
                RecordedRequest bounceBack = primary.takeRequest();
                assertEquals(null, bounceBack.getHeader("Authorization"));
                assertEquals(null, bounceBack.getHeader("Proxy-Authorization"));
                assertEquals(null, bounceBack.getHeader("Cookie"));
                assertEquals(null, bounceBack.getHeader("X-Api-Key"));
                assertEquals(null, bounceBack.getHeader("X-Auth-Token"));
                assertEquals("ci-check", bounceBack.getHeader("X-Audit-Run"));

                // Same-origin/same-port redirect preserves headers.
                HttpResponse sameResp = client.execute(new HttpRequest(
                        HttpMethod.GET, URI.create("http://127.0.0.1:" + primary.getPort() + "/same"), headers));
                assertEquals(200, sameResp.statusCode());
                primary.takeRequest();
                RecordedRequest sameHop = primary.takeRequest();
                assertEquals("Bearer SECRET_AUTH_TOKEN", sameHop.getHeader("Authorization"));
                assertEquals("SECRET_X_AUTH", sameHop.getHeader("X-Auth-Token"));

                assertThrows(IOException.class, () -> client.execute(new HttpRequest(
                        HttpMethod.GET, URI.create("http://127.0.0.1:" + primary.getPort() + "/multi"), Map.of())));
                assertThrows(IOException.class, () -> client.execute(new HttpRequest(
                        HttpMethod.GET, URI.create("http://127.0.0.1:" + primary.getPort() + "/multi-blank"), Map.of())));
            }
        }

        // HTTPS -> HTTPS -> HTTP downgrade test using an ephemeral self-signed cert generated with JDK keytool.
        Path keystore = tempDir.resolve("server.p12");
        Path certPem = tempDir.resolve("server.pem");
        generateTestCert(keystore, certPem, "changeit");
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(keystore)) {
            ks.load(in, "changeit".toCharArray());
        }
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, "changeit".toCharArray());
        SSLContext serverSsl = SSLContext.getInstance("TLS");
        serverSsl.init(kmf.getKeyManagers(), null, null);

        try (MockWebServer httpsServer = new MockWebServer();
             MockWebServer plainServer = new MockWebServer()) {
            httpsServer.useHttps(serverSsl.getSocketFactory(), false);
            httpsServer.start(InetAddress.getByName("127.0.0.1"), 0);
            plainServer.start(InetAddress.getByName("127.0.0.1"), 0);
            httpsServer.enqueue(new MockResponse()
                    .setResponseCode(302)
                    .setHeader("Location", "https://127.0.0.1:" + httpsServer.getPort() + "/step2"));
            httpsServer.enqueue(new MockResponse()
                    .setResponseCode(302)
                    .setHeader("Location", "http://127.0.0.1:" + plainServer.getPort() + "/downgraded"));

            ScopeValidator validator = new ScopeValidator(List.of("127.0.0.1"), true);
            try (JdkHttpClientService client = new JdkHttpClientService(validator, certPem, 5, 3, 64)) {
                ScopeViolationException downgradeEx = assertThrows(ScopeViolationException.class, () -> client.execute(new HttpRequest(
                        HttpMethod.GET, URI.create("https://127.0.0.1:" + httpsServer.getPort() + "/start"), Map.of())));
                assertTrue(downgradeEx.getMessage().toLowerCase().contains("downgrade"),
                        "Expected downgrade message, got: " + downgradeEx.getMessage());
                assertEquals(0, plainServer.getRequestCount());
            }
        }
    }

    @Test
    void acceptsExactly1000TargetLinesWithTrailingNewlineAndRejects1001(@TempDir Path tempDir) throws Exception {
        ScopeValidator validator = new ScopeValidator(List.of("example.com"), false);
        StringBuilder thousand = new StringBuilder();
        for (int i = 0; i < 1000; i++) {
            thousand.append("https://example.com/p/").append(i).append('\n');
        }
        Path okFile = tempDir.resolve("thousand.txt");
        Files.writeString(okFile, thousand.toString());
        assertEquals(1000, TargetLoader.loadTargets(List.of(), okFile, validator).size());

        // 1,000 lines without trailing newline accepted.
        Path noTrailingNl = tempDir.resolve("thousand-no-nl.txt");
        Files.writeString(noTrailingNl, thousand.substring(0, thousand.length() - 1));
        assertEquals(1000, TargetLoader.loadTargets(List.of(), noTrailingNl, validator).size());

        // Leading UTF-8 BOM stripped cleanly.
        Path bomFile = tempDir.resolve("bom.txt");
        Files.writeString(bomFile, "\uFEFFhttps://example.com/bom\n");
        assertEquals(1, TargetLoader.loadTargets(List.of(), bomFile, validator).size());

        thousand.append("https://example.com/p/1000\n");
        Path tooMany = tempDir.resolve("thousand-one.txt");
        Files.writeString(tooMany, thousand.toString());
        assertThrows(IllegalArgumentException.class, () -> TargetLoader.loadTargets(List.of(), tooMany, validator));
    }

    @Test
    void skipsNonIdentityContentEncodingBodyAndSurfacesModuleWarning(@TempDir Path tempDir) throws Exception {
        java.io.ByteArrayOutputStream gzBuf = new java.io.ByteArrayOutputStream();
        try (java.util.zip.GZIPOutputStream gz = new java.util.zip.GZIPOutputStream(gzBuf)) {
            gz.write("<html><body>java.sql.SQLException: gzip-body</body></html>".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        }
        try (MockWebServer server = new MockWebServer()) {
            server.start(InetAddress.getByName("127.0.0.1"), 0);
            okio.Buffer body = new okio.Buffer().write(gzBuf.toByteArray());
            server.enqueue(new MockResponse()
                    .setResponseCode(200)
                    .setHeader("Content-Type", "text/html; charset=UTF-8")
                    .setHeader("Content-Encoding", "gzip")
                    .setBody(body));

            String url = "http://127.0.0.1:" + server.getPort() + "/gzip";
            TargetEndpoint target = new TargetEndpoint(URI.create(url), url);
            ScopeValidator validator = new ScopeValidator(List.of("127.0.0.1"), true);
            ScanConfig config = new ScanConfig(
                    List.of(target), List.of("127.0.0.1"), true, null, HttpMethod.GET, Map.of(),
                    List.of(SqlInjectionScanner.ID), 1, false, 0L, 5, 0, 64,
                    java.util.Set.of(ReportFormat.JSON), tempDir, Severity.HIGH, false, true);
            try (JdkHttpClientService client = new JdkHttpClientService(validator, null, 5, 0, 64)) {
                ScanReport report = new ScanEngine(client, List.of(new SqlInjectionScanner()), config).execute();
                assertEquals(1, report.summary().targetsSucceeded());
                assertTrue(report.findings().isEmpty(), "Compressed body must not be decoded or scanned as raw UTF-8");
                assertEquals(1, report.warnings().size());
                assertTrue(report.warnings().getFirst().message().toLowerCase().contains("gzip"));
            }
        }
    }

    private static void generateTestCert(Path keystore, Path certPem, String password) throws Exception {
        String keytool = Path.of(System.getProperty("java.home"), "bin", "keytool").toString();
        Process p1 = new ProcessBuilder(keytool, "-genkeypair", "-alias", "test",
                "-keyalg", "RSA", "-keysize", "2048", "-validity", "1",
                "-storetype", "PKCS12", "-keystore", keystore.toString(),
                "-storepass", password, "-keypass", password,
                "-dname", "CN=127.0.0.1", "-ext", "SAN=IP:127.0.0.1")
                .redirectErrorStream(true).start();
        assertEquals(0, p1.waitFor(), "keytool -genkeypair failed");
        Process p2 = new ProcessBuilder(keytool, "-exportcert", "-rfc", "-alias", "test",
                "-keystore", keystore.toString(), "-storepass", password, "-file", certPem.toString())
                .redirectErrorStream(true).start();
        assertEquals(0, p2.waitFor(), "keytool -exportcert failed");
    }
}
