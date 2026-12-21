package com.wireprism.modules;

import com.wireprism.model.Finding;
import com.wireprism.model.HttpResponse;
import com.wireprism.model.Severity;
import com.wireprism.model.TargetEndpoint;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class HtmlHygieneAndLeaksTest {
    private static final String HTTPS_URL = "https://app.example.com/page";
    private static final TargetEndpoint HTTPS_TARGET = new TargetEndpoint(URI.create(HTTPS_URL), HTTPS_URL);

    private static HttpResponse htmlResp(String url, Map<String, List<String>> headers, String body) {
        return new HttpResponse(URI.create(url), 200, headers, body, false, 5L, List.of());
    }

    @Test
    void detectsMixedContentMissingSriTabnabbingAndIgnoresCommentsAndScriptBodies() {
        HtmlHygieneAuditor auditor = new HtmlHygieneAuditor();
        String html = "<html><head>"
                + "<!-- <script src=\"http://comment.example/x.js\"></script> -->"
                + "<link rel=\"stylesheet\" href=\"https://cdn.example.org/app.css?token=CSS_TOK\"/>"
                + "<link rel=\"stylesheet\" href=\"/local.css\"/>"
                + "<script src=\"http://insecure.example.org/bad.js?api_key=JS_KEY\"></script>"
                + "<script>var fake = '<img src=\"http://fake-in-script.example/a.png\"/>';</script>"
                + "<script src=\"https://app.example.com/same.js\"></script>"
                + "<script src=\"https://cdn.example.org/with-sri.js\" integrity=\"sha384-abc\"></script>"
                + "<script src=\"https://cdn.example.org/no-sri.js\"></script>"
                + "</head><body>"
                + "<img src=\"http://media.example.org/pic.png\"/>"
                + "<form action=\"http://submit.example.org/send\"></form>"
                + "<a target=\"_blank\" href=\"https://ext.example.org/?secret=LINK_SEC\">No rel</a>"
                + "<a target=\"_blank\" rel=\"noopener\" href=\"https://ext.example.org/ok\">Safe</a>"
                + "</body></html>";

        List<Finding> findings = auditor.scan(HTTPS_TARGET, htmlResp(HTTPS_URL,
                Map.of("Content-Type", List.of("text/html; charset=UTF-8")), html));

        assertTrue(findings.stream().anyMatch(f -> f.ruleId().equals("HTML-MIXED-CONTENT-ACTIVE")
                && f.severity() == Severity.MEDIUM && f.evidence().contains("insecure.example.org")));
        assertTrue(findings.stream().anyMatch(f -> f.ruleId().equals("HTML-MIXED-CONTENT-ACTIVE")
                && f.evidence().contains("submit.example.org")));
        assertTrue(findings.stream().anyMatch(f -> f.ruleId().equals("HTML-MIXED-CONTENT-PASSIVE")
                && f.severity() == Severity.LOW && f.evidence().contains("media.example.org")));
        assertTrue(findings.stream().anyMatch(f -> f.ruleId().equals("HTML-SRI-MISSING-SCRIPT")
                && f.severity() == Severity.LOW && f.evidence().contains("no-sri.js")));
        assertFalse(findings.stream().anyMatch(f -> f.ruleId().equals("HTML-SRI-MISSING-SCRIPT")
                && (f.evidence().contains("same.js") || f.evidence().contains("with-sri.js"))));
        assertTrue(findings.stream().anyMatch(f -> f.ruleId().equals("HTML-SRI-MISSING-STYLE")
                && f.severity() == Severity.INFO && f.evidence().contains("app.css")));
        assertFalse(findings.stream().anyMatch(f -> f.ruleId().equals("HTML-SRI-MISSING-STYLE")
                && f.evidence().contains("local.css")));
        assertEquals(1L, findings.stream().filter(f -> f.ruleId().equals("HTML-TABNABBING-NOOPENER")
                && f.severity() == Severity.INFO).count());

        // Comments and script bodies are ignored; query secrets sanitized.
        for (Finding f : findings) {
            assertFalse(f.evidence().contains("comment.example"));
            assertFalse(f.evidence().contains("fake-in-script.example"));
            assertFalse(f.evidence().contains("CSS_TOK"));
            assertFalse(f.evidence().contains("JS_KEY"));
            assertFalse(f.evidence().contains("LINK_SEC"));
        }

        // Truncated HTML body is skipped cleanly.
        HttpResponse truncated = new HttpResponse(URI.create(HTTPS_URL), 200,
                Map.of("Content-Type", List.of("text/html; charset=UTF-8")), html, true, 5L, List.of());
        assertTrue(auditor.scan(HTTPS_TARGET, truncated).isEmpty());
    }

    @Test
    void checksIsolationHeadersAuthCacheControlAndCookieBroadDomain() {
        SecurityHeadersAuditor hdrAuditor = new SecurityHeadersAuditor();

        // Public static page -> COOP/COEP/CORP INFO only, NO Cache-Control finding.
        HttpResponse publicPage = htmlResp(HTTPS_URL, Map.of(
                "Content-Type", List.of("text/html; charset=UTF-8"),
                "Strict-Transport-Security", List.of("max-age=31536000; includeSubDomains"),
                "Content-Security-Policy", List.of("default-src 'self'; frame-ancestors 'none'"),
                "X-Content-Type-Options", List.of("nosniff"),
                "Referrer-Policy", List.of("no-referrer"),
                "Permissions-Policy", List.of("camera=()")
        ), "<html><body>static</body></html>");
        List<Finding> pubFindings = hdrAuditor.scan(HTTPS_TARGET, publicPage);
        assertTrue(pubFindings.stream().anyMatch(f -> f.ruleId().equals("HDR-COOP-MISSING") && f.severity() == Severity.INFO));
        assertTrue(pubFindings.stream().anyMatch(f -> f.ruleId().equals("HDR-COEP-MISSING") && f.severity() == Severity.INFO));
        assertTrue(pubFindings.stream().anyMatch(f -> f.ruleId().equals("HDR-CORP-MISSING") && f.severity() == Severity.INFO));
        assertFalse(pubFindings.stream().anyMatch(f -> f.ruleId().equals("HDR-CACHE-SENSITIVE-NOSTORE")));

        // /login without Cache-Control -> LOW HDR-CACHE-SENSITIVE-NOSTORE.
        TargetEndpoint loginTarget = new TargetEndpoint(URI.create("https://app.example.com/login"), "https://app.example.com/login");
        List<Finding> loginFindings = hdrAuditor.scan(loginTarget, htmlResp("https://app.example.com/login",
                Map.of("Content-Type", List.of("text/html; charset=UTF-8")), "<html></html>"));
        assertTrue(loginFindings.stream().anyMatch(f -> f.ruleId().equals("HDR-CACHE-SENSITIVE-NOSTORE")
                && f.severity() == Severity.LOW));

        // private, no-cache (partial) -> INFO HDR-CACHE-SENSITIVE-NOSTORE.
        List<Finding> partialCache = hdrAuditor.scan(HTTPS_TARGET, htmlResp(HTTPS_URL, Map.of(
                "Content-Type", List.of("text/html; charset=UTF-8"),
                "Set-Cookie", List.of("sid=abc; Secure; HttpOnly; SameSite=Lax"),
                "Cache-Control", List.of("private, no-cache")
        ), "<html></html>"));
        assertTrue(partialCache.stream().anyMatch(f -> f.ruleId().equals("HDR-CACHE-SENSITIVE-NOSTORE")
                && f.severity() == Severity.INFO));

        // CSRF-only cookie on public page -> NO HDR-CACHE-SENSITIVE-NOSTORE.
        List<Finding> csrfOnly = hdrAuditor.scan(HTTPS_TARGET, htmlResp(HTTPS_URL, Map.of(
                "Content-Type", List.of("text/html; charset=UTF-8"),
                "Set-Cookie", List.of("XSRF-TOKEN=abc; Secure; SameSite=Lax")
        ), "<html></html>"));
        assertFalse(csrfOnly.stream().anyMatch(f -> f.ruleId().equals("HDR-CACHE-SENSITIVE-NOSTORE")));

        // Broad cookie Domain scoping.
        CookieSecurityAuditor ckAuditor = new CookieSecurityAuditor();
        HttpResponse domainResp = htmlResp(HTTPS_URL, Map.of(
                "Set-Cookie", List.of(
                        "sid=SECRET_VAL; Domain=.example.com; Secure; HttpOnly; SameSite=Lax",
                        "XSRF-TOKEN=SECRET_VAL; Domain=example.com; Secure; SameSite=Lax",
                        "exact=SECRET_VAL; Domain=app.example.com; Secure; HttpOnly; SameSite=Lax"
                )
        ), "");
        List<Finding> ckFindings = ckAuditor.scan(HTTPS_TARGET, domainResp);
        assertTrue(ckFindings.stream().anyMatch(f -> f.ruleId().equals("CK-BROAD-DOMAIN")
                && f.severity() == Severity.LOW && f.evidence().contains("sid")));
        assertTrue(ckFindings.stream().anyMatch(f -> f.ruleId().equals("CK-BROAD-DOMAIN")
                && f.severity() == Severity.INFO && f.evidence().contains("XSRF-TOKEN")));
        assertFalse(ckFindings.stream().anyMatch(f -> f.ruleId().equals("CK-BROAD-DOMAIN")
                && f.evidence().contains("exact")));
        assertTrue(ckFindings.stream().noneMatch(f -> f.evidence().contains("SECRET_VAL")));
    }

    @Test
    void detectsExpandedHeadersStackTracesRedactedCommentSecretsAndCarefulInternalIps() {
        ServerInfoDisclosureAuditor auditor = new ServerInfoDisclosureAuditor();
        String rawCommentSecret = "VERY_REAL_COMMENT_SECRET_99999";
        String awsMarker = "AKIA1234567890ABCDEF";

        String body = "<html><body>"
                + "<!-- api_key = \"" + rawCommentSecret + "\" -->"
                + "<!-- " + awsMarker + " -->"
                + "<p>Fatal error: Uncaught Error in /var/www/app/index.php on line 42</p>"
                + "<p>Traceback (most recent call last):\n  File \"/srv/app.py\", line 12, in main</p>"
                + "<p>Exception in thread \"main\" java.lang.NullPointerException</p>"
                + "<p>Error at Object.handler (/app/server.js:12:4)</p>"
                + "<p>System.InvalidOperationException: boom at App.Program.Main()</p>"
                + "<p>Internal upstream: 10.24.0.15 and 192.168.10.2</p>"
                + "<p>False positives: version 10.1.2.3, v192.168.1.1, font-size:10.0.0.1, loopback 127.0.0.1</p>"
                + "<svg><path d=\"M 10.1.2.3 172.16.0.5\"/></svg>"
                + "</body></html>";

        HttpResponse resp = htmlResp(HTTPS_URL, Map.of(
                "Content-Type", List.of("text/html; charset=UTF-8"),
                "X-Runtime", List.of("0.042123"),
                "Via", List.of("1.1 varnish"),
                "X-Redirect-By", List.of("WordPress")
        ), body);
        List<Finding> findings = auditor.scan(HTTPS_TARGET, resp);

        assertTrue(findings.stream().anyMatch(f -> f.ruleId().equals("INFO-SERVER-VERSION") && f.evidence().contains("x-runtime")));
        assertTrue(findings.stream().anyMatch(f -> f.ruleId().equals("INFO-TECH-BANNER")
                && f.severity() == Severity.INFO && f.evidence().contains("via: 1.1 varnish")));
        assertFalse(findings.stream().anyMatch(f -> f.ruleId().equals("INFO-SERVER-VERSION")
                && f.evidence().contains("via: 1.1 varnish")));
        assertTrue(findings.stream().anyMatch(f -> f.ruleId().equals("INFO-TECH-BANNER") && f.evidence().contains("x-redirect-by")));
        assertEquals(5L, findings.stream().filter(f -> f.ruleId().equals("INFO-STACK-TRACE")
                && f.severity() == Severity.MEDIUM).count());
        assertTrue(findings.stream().anyMatch(f -> f.ruleId().equals("INFO-HTML-COMMENT-SECRET")
                && f.evidence().contains("api_key=[REDACTED]")));
        assertTrue(findings.stream().anyMatch(f -> f.ruleId().equals("INFO-HTML-COMMENT-SECRET")
                && f.evidence().contains("AKIA[REDACTED]")));

        // Raw secret & AWS key suffix must NEVER appear in ANY finding field.
        for (Finding f : findings) {
            assertFalse(f.evidence().contains(rawCommentSecret), "Comment secret leaked in evidence");
            assertFalse(f.description().contains(rawCommentSecret), "Comment secret leaked in description");
            assertFalse(f.evidence().contains(awsMarker), "AWS marker leaked in evidence");
            assertFalse(f.description().contains(awsMarker), "AWS marker leaked in description");
        }

        // RFC1918 positives vs version/SVG/CSS/loopback negatives.
        List<Finding> ipFindings = findings.stream().filter(f -> f.ruleId().equals("INFO-INTERNAL-IP")).toList();
        assertTrue(ipFindings.stream().anyMatch(f -> f.evidence().contains("10.24.0.15")));
        assertTrue(ipFindings.stream().anyMatch(f -> f.evidence().contains("192.168.10.2")));
        assertFalse(ipFindings.stream().anyMatch(f -> f.evidence().contains("10.1.2.3")));
        assertFalse(ipFindings.stream().anyMatch(f -> f.evidence().contains("192.168.1.1")));
        assertFalse(ipFindings.stream().anyMatch(f -> f.evidence().contains("10.0.0.1")));
        assertFalse(ipFindings.stream().anyMatch(f -> f.evidence().contains("172.16.0.5")));
        assertFalse(ipFindings.stream().anyMatch(f -> f.evidence().contains("127.0.0.1")));
    }

    @Test
    void parsesViaProtocolVersionsAccuratelyWithoutWeakeningOtherHeaders() {
        ServerInfoDisclosureAuditor auditor = new ServerInfoDisclosureAuditor();

        // Protocol-only Via entries -> INFO-TECH-BANNER (INFO), never INFO-SERVER-VERSION (LOW).
        HttpResponse protoOnly = htmlResp(HTTPS_URL, Map.of(
                "Via", List.of("1.1 varnish", "1.1 google", "2.0 cloudfront", "HTTP/1.1 varnish"),
                "X-Powered-By", List.of("PHP/8.5.14")
        ), "");
        List<Finding> protoFindings = auditor.scan(HTTPS_TARGET, protoOnly);
        assertEquals(4L, protoFindings.stream()
                .filter(f -> f.ruleId().equals("INFO-TECH-BANNER") && f.severity() == Severity.INFO
                        && f.evidence().startsWith("via: "))
                .count());
        assertFalse(protoFindings.stream()
                .anyMatch(f -> f.ruleId().equals("INFO-SERVER-VERSION") && f.evidence().startsWith("via: ")));
        assertTrue(protoFindings.stream()
                .anyMatch(f -> f.ruleId().equals("INFO-SERVER-VERSION") && f.severity() == Severity.LOW
                        && f.evidence().contains("PHP/8.5.14")));

        // Real software versions inside received-by or comment -> INFO-SERVER-VERSION (LOW).
        HttpResponse versionedVia = htmlResp(HTTPS_URL, Map.of(
                "Via", List.of("1.1 squid/5.7", "1.1 varnish (Varnish/7.3)", "HTTP/2.0 proxy (Foo/1.2, bar)")
        ), "");
        List<Finding> versionFindings = auditor.scan(HTTPS_TARGET, versionedVia);
        assertEquals(3L, versionFindings.stream()
                .filter(f -> f.ruleId().equals("INFO-SERVER-VERSION") && f.severity() == Severity.LOW
                        && f.evidence().startsWith("via: "))
                .count());
        assertFalse(versionFindings.stream()
                .anyMatch(f -> f.ruleId().equals("INFO-TECH-BANNER") && f.evidence().startsWith("via: ")));

        // Mixed comma-separated Via value classifies each entry accurately.
        HttpResponse mixedVia = htmlResp(HTTPS_URL, Map.of(
                "Via", List.of("1.1 varnish, 1.1 squid/5.7")
        ), "");
        List<Finding> mixedFindings = auditor.scan(HTTPS_TARGET, mixedVia);
        assertTrue(mixedFindings.stream().anyMatch(f -> f.ruleId().equals("INFO-TECH-BANNER")
                && f.severity() == Severity.INFO && f.evidence().equals("via: 1.1 varnish")));
        assertTrue(mixedFindings.stream().anyMatch(f -> f.ruleId().equals("INFO-SERVER-VERSION")
                && f.severity() == Severity.LOW && f.evidence().equals("via: 1.1 squid/5.7")));
    }

    @Test
    void addsPracticalMutableAssetNotesWhileKeepingSriRulesAndSeveritiesActive() {
        HtmlHygieneAuditor auditor = new HtmlHygieneAuditor();
        String html = "<html><head>"
                + "<script src=\"https://www.googletagmanager.com/gtag/js?id=G-TEST123\"></script>"
                + "<script src=\"https://cdn.example.com/lib-1.2.3.js\"></script>"
                + "<script src=\"https://evilgoogletagmanager.com/gtag/js?id=1\"></script>"
                + "<script src=\"https://connect.facebook.net/en_US/fbevents.js\"></script>"
                + "<link rel=\"stylesheet\" href=\"https://fonts.googleapis.com/css2?family=Inter\"/>"
                + "<link rel=\"stylesheet\" href=\"https://cdn.example.com/style-1.2.3.css\"/>"
                + "</head><body></body></html>";

        List<Finding> findings = auditor.scan(HTTPS_TARGET, htmlResp(HTTPS_URL,
                Map.of("Content-Type", List.of("text/html; charset=UTF-8")), html));

        Finding gtag = findings.stream()
                .filter(f -> f.ruleId().equals("HTML-SRI-MISSING-SCRIPT") && f.evidence().contains("googletagmanager.com"))
                .findFirst().orElseThrow();
        assertEquals(Severity.LOW, gtag.severity());
        assertTrue(gtag.remediation().contains("Practical note:"));
        assertTrue(gtag.remediation().toLowerCase().contains("auto-updating"));
        assertTrue(gtag.remediation().toLowerCase().contains("csp"));

        Finding fb = findings.stream()
                .filter(f -> f.ruleId().equals("HTML-SRI-MISSING-SCRIPT") && f.evidence().contains("connect.facebook.net"))
                .findFirst().orElseThrow();
        assertEquals(Severity.LOW, fb.severity());
        assertTrue(fb.remediation().contains("Practical note:"));

        Finding pinnedScript = findings.stream()
                .filter(f -> f.ruleId().equals("HTML-SRI-MISSING-SCRIPT") && f.evidence().contains("cdn.example.com/lib-1.2.3.js"))
                .findFirst().orElseThrow();
        assertEquals(Severity.LOW, pinnedScript.severity());
        assertFalse(pinnedScript.remediation().contains("Practical note:"));

        Finding spoofHost = findings.stream()
                .filter(f -> f.ruleId().equals("HTML-SRI-MISSING-SCRIPT") && f.evidence().contains("evilgoogletagmanager.com"))
                .findFirst().orElseThrow();
        assertFalse(spoofHost.remediation().contains("Practical note:"));

        Finding gfonts = findings.stream()
                .filter(f -> f.ruleId().equals("HTML-SRI-MISSING-STYLE") && f.evidence().contains("fonts.googleapis.com"))
                .findFirst().orElseThrow();
        assertEquals(Severity.INFO, gfonts.severity());
        assertTrue(gfonts.remediation().contains("Practical note:"));
        assertTrue(gfonts.remediation().toLowerCase().contains("user-agent"));
        assertTrue(gfonts.remediation().toLowerCase().contains("style-src"));

        Finding pinnedStyle = findings.stream()
                .filter(f -> f.ruleId().equals("HTML-SRI-MISSING-STYLE") && f.evidence().contains("cdn.example.com/style-1.2.3.css"))
                .findFirst().orElseThrow();
        assertEquals(Severity.INFO, pinnedStyle.severity());
        assertFalse(pinnedStyle.remediation().contains("Practical note:"));

        // Also cover gtm.js and analytics.js prefixes.
        String extraHtml = "<html><head>"
                + "<script src=\"https://www.googletagmanager.com/gtm.js?id=GTM-1\"></script>"
                + "<script src=\"https://www.google-analytics.com/analytics.js\"></script>"
                + "</head><body></body></html>";
        List<Finding> extraFindings = auditor.scan(HTTPS_TARGET, htmlResp(HTTPS_URL,
                Map.of("Content-Type", List.of("text/html; charset=UTF-8")), extraHtml));
        assertEquals(2L, extraFindings.stream()
                .filter(f -> f.ruleId().equals("HTML-SRI-MISSING-SCRIPT")
                        && f.severity() == Severity.LOW
                        && f.remediation().contains("Practical note:"))
                .count());
    }
}
