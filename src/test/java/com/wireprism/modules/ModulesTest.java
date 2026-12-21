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
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ModulesTest {

    private static TargetEndpoint httpsTarget() {
        return new TargetEndpoint(URI.create("https://app.example.com/"), "https://app.example.com/");
    }

    private static HttpResponse response(String url, Map<String, List<String>> headers, String body) {
        return new HttpResponse(URI.create(url), 200, headers, body, false, 10, List.of());
    }

    @Test
    void securityHeadersAuditorHandlesEnforcingVsReportOnlyAndFrameAncestors() {
        SecurityHeadersAuditor auditor = new SecurityHeadersAuditor();

        // Fully hardened HTTPS HTML page -> zero findings.
        HttpResponse clean = response("https://app.example.com/", Map.of(
                "Content-Type", List.of("text/html; charset=UTF-8"),
                "Strict-Transport-Security", List.of("max-age=31536000; includeSubDomains"),
                "Content-Security-Policy", List.of("default-src 'self'; frame-ancestors 'none'"),
                "X-Content-Type-Options", List.of("nosniff"),
                "Referrer-Policy", List.of("strict-origin-when-cross-origin"),
                "Permissions-Policy", List.of("geolocation=()"),
                "Cross-Origin-Opener-Policy", List.of("same-origin"),
                "Cross-Origin-Embedder-Policy", List.of("require-corp"),
                "Cross-Origin-Resource-Policy", List.of("same-origin")
        ), "<html></html>");
        assertTrue(auditor.scan(httpsTarget(), clean).isEmpty());

        // Report-Only CSP is NOT treated as enforcing; JSON API does not trigger missing HTML CSP.
        HttpResponse reportOnly = response("https://app.example.com/", Map.of(
                "Content-Type", List.of("text/html; charset=UTF-8"),
                "Strict-Transport-Security", List.of("max-age=3600"),
                "Content-Security-Policy-Report-Only", List.of("default-src 'self'"),
                "X-Frame-Options", List.of("ALLOW-FROM https://partner.example")
        ), "<html></html>");
        List<Finding> findings = auditor.scan(httpsTarget(), reportOnly);
        assertTrue(findings.stream().anyMatch(f -> f.ruleId().equals("HDR-CSP-REPORT-ONLY") && f.severity() == Severity.INFO));
        assertTrue(findings.stream().anyMatch(f -> f.ruleId().equals("HDR-CSP-MISSING")));
        assertTrue(findings.stream().anyMatch(f -> f.ruleId().equals("HDR-HSTS-WEAK")));
        assertTrue(findings.stream().anyMatch(f -> f.ruleId().equals("HDR-HSTS-NO-SUBDOMAINS") && f.severity() == Severity.INFO));
        assertTrue(findings.stream().anyMatch(f -> f.ruleId().equals("HDR-XFO-OBSOLETE")));

        HttpResponse jsonApi = response("https://app.example.com/", Map.of(
                "Content-Type", List.of("application/json"),
                "Strict-Transport-Security", List.of("max-age=31536000; includeSubDomains"),
                "X-Content-Type-Options", List.of("nosniff"),
                "Referrer-Policy", List.of("no-referrer"),
                "Permissions-Policy", List.of("camera=()")
        ), "{}");
        assertFalse(auditor.scan(httpsTarget(), jsonApi).stream()
                .anyMatch(f -> f.ruleId().equals("HDR-CSP-MISSING") || f.ruleId().equals("HDR-CLICKJACKING-MISSING")));
    }

    @Test
    void cookieAuditorChecksPrefixesAndNeverLeaksValues() {
        CookieSecurityAuditor auditor = new CookieSecurityAuditor();
        String secretValue = "SUPER_SECRET_COOKIE_VALUE_987654";

        HttpResponse valid = response("https://app.example.com/", Map.of(
                "Set-Cookie", List.of("__Host-sid=" + secretValue + "; Path=/; Secure; HttpOnly; SameSite=\"Lax\"")
        ), "");
        assertTrue(auditor.scan(httpsTarget(), valid).isEmpty());

        HttpResponse bad = response("https://app.example.com/", Map.of(
                "Set-Cookie", List.of(
                        "__Host-bad=" + secretValue + "; Domain=app.example.com; Path=/admin; SameSite=None",
                        "__Secure-tok=" + secretValue + "; HttpOnly; SameSite=Lax"
                )
        ), "");
        List<Finding> findings = auditor.scan(httpsTarget(), bad);
        assertTrue(findings.stream().anyMatch(f -> f.ruleId().equals("CK-PREFIX-HOST-VIOLATION")));
        assertTrue(findings.stream().anyMatch(f -> f.ruleId().equals("CK-PREFIX-SECURE-VIOLATION")));
        assertTrue(findings.stream().anyMatch(f -> f.ruleId().equals("CK-SAMESITE-NONE-INSECURE")));
        assertTrue(findings.stream().anyMatch(f -> f.ruleId().equals("CK-NO-HTTPONLY")));
        for (Finding f : findings) {
            assertFalse(f.evidence().contains(secretValue));
            assertFalse(f.description().contains(secretValue));
        }
    }

    @Test
    void corsAuditorCalibratesPublicWildcardAsInfoAndFlagsCredentials() {
        CorsPolicyAuditor auditor = new CorsPolicyAuditor();

        HttpResponse publicWildcard = response("https://app.example.com/", Map.of(
                "Access-Control-Allow-Origin", List.of("*")
        ), "");
        List<Finding> pub = auditor.scan(httpsTarget(), publicWildcard);
        assertEquals(1, pub.size());
        assertEquals("CORS-WILDCARD-PUBLIC", pub.getFirst().ruleId());
        assertEquals(Severity.INFO, pub.getFirst().severity());

        HttpResponse credWildcard = response("https://app.example.com/", Map.of(
                "Access-Control-Allow-Origin", List.of("*"),
                "Access-Control-Allow-Credentials", List.of("true")
        ), "");
        assertTrue(auditor.scan(httpsTarget(), credWildcard).stream()
                .anyMatch(f -> f.ruleId().equals("CORS-WILDCARD-CREDENTIALS") && f.severity() == Severity.HIGH));

        HttpResponse credNull = response("https://app.example.com/", Map.of(
                "Access-Control-Allow-Origin", List.of("null"),
                "Access-Control-Allow-Credentials", List.of("true"),
                "Vary", List.of("Origin")
        ), "");
        assertTrue(auditor.scan(httpsTarget(), credNull).stream()
                .anyMatch(f -> f.ruleId().equals("CORS-NULL-CREDENTIALS") && f.severity() == Severity.HIGH));

        HttpResponse missingVary = response("https://app.example.com/", Map.of(
                "Access-Control-Allow-Origin", List.of("https://partner.example.com")
        ), "");
        assertTrue(auditor.scan(httpsTarget(), missingVary).stream()
                .anyMatch(f -> f.ruleId().equals("CORS-MISSING-VARY-ORIGIN") && f.severity() == Severity.LOW));
    }

    @Test
    void serverInfoDisclosureAuditorDistinguishesVersionFromGenericBanner() {
        ServerInfoDisclosureAuditor auditor = new ServerInfoDisclosureAuditor();
        HttpResponse resp = response("https://app.example.com/", Map.of(
                "Server", List.of("nginx/1.24.0"),
                "X-Powered-By", List.of("Express"),
                "X-AspNet-Version", List.of("4.0.30319")
        ), "");
        List<Finding> findings = auditor.scan(httpsTarget(), resp);
        assertEquals(2, findings.stream().filter(f -> f.ruleId().equals("INFO-SERVER-VERSION") && f.severity() == Severity.LOW).count());
        assertEquals(1, findings.stream().filter(f -> f.ruleId().equals("INFO-TECH-BANNER") && f.severity() == Severity.INFO).count());
    }

    @Test
    void sqlInjectionScannerDetectsDbErrorsSkipsBinaryAndResistsRedos() {
        SqlInjectionScanner scanner = new SqlInjectionScanner();
        assertTrue(scanner.description().toUpperCase().contains("PASSIVE ONLY"));

        HttpResponse errResp = response("https://app.example.com/", Map.of(
                "Content-Type", List.of("text/html; charset=UTF-8")
        ), "Error: java.sql.SQLException: ORA-01756: quoted string not properly terminated");
        List<Finding> found = scanner.scan(httpsTarget(), errResp);
        assertEquals(2, found.size());
        assertTrue(found.stream().anyMatch(f -> f.ruleId().equals("SQLI-PASSIVE-JDBC_SQLEXCEPTION")));
        assertTrue(found.stream().anyMatch(f -> f.ruleId().equals("SQLI-PASSIVE-ORACLE_ORA_ERROR")));
        assertTrue(found.stream().allMatch(f -> f.cwes().contains("CWE-209")));

        HttpResponse binary = response("https://app.example.com/", Map.of(
                "Content-Type", List.of("application/pdf")
        ), "java.sql.SQLException");
        assertTrue(scanner.scan(httpsTarget(), binary).isEmpty());

        // Large repetitive adversarial body must finish quickly without backtracking stalls.
        String huge = "ORA-".repeat(200_000);
        long startMs = System.currentTimeMillis();
        assertTrue(scanner.scan(httpsTarget(), response("https://app.example.com/",
                Map.of("Content-Type", List.of("text/plain")), huge)).isEmpty());
        assertTrue(System.currentTimeMillis() - startMs < 2000, "Regex scan took too long");
    }

    @Test
    void xssScannerSkipsNonHtmlAndRespectsCspLevel3NonceAndHash() {
        XssScanner scanner = new XssScanner();
        assertTrue(scanner.description().toUpperCase().contains("PASSIVE ONLY"));

        // JSON response is skipped completely.
        HttpResponse json = response("https://app.example.com/", Map.of(
                "Content-Type", List.of("application/json"),
                "Content-Security-Policy", List.of("script-src 'unsafe-inline'")
        ), "{}");
        assertTrue(scanner.scan(httpsTarget(), json).isEmpty());

        // Nonce alongside 'unsafe-inline' does NOT emit active MEDIUM unsafe-inline finding.
        HttpResponse nonced = response("https://app.example.com/", Map.of(
                "Content-Type", List.of("text/html; charset=UTF-8"),
                "Content-Security-Policy", List.of("default-src 'self'; script-src 'unsafe-inline' 'nonce-AbC123+/='")
        ), "<html></html>");
        List<Finding> noncedFindings = scanner.scan(httpsTarget(), nonced);
        assertFalse(noncedFindings.stream().anyMatch(f -> f.ruleId().equals("XSS-DEF-CSP-UNSAFE-INLINE")));
        assertTrue(noncedFindings.stream().anyMatch(f -> f.ruleId().equals("XSS-DEF-CSP-LEGACY-UNSAFE-INLINE")
                && f.severity() == Severity.INFO));

        // CSP Level 3 script-src-elem fallback & missing charset & unsafe directives.
        HttpResponse weak = response("https://app.example.com/", Map.of(
                "Content-Type", List.of("text/html"),
                "Content-Security-Policy", List.of("script-src-elem 'unsafe-inline' 'unsafe-eval' * data: http://cdn.example.com")
        ), "<html></html>");
        List<Finding> weakFindings = scanner.scan(httpsTarget(), weak);
        assertTrue(weakFindings.stream().anyMatch(f -> f.ruleId().equals("XSS-DEF-MISSING-CHARSET")));
        assertTrue(weakFindings.stream().anyMatch(f -> f.ruleId().equals("XSS-DEF-CSP-UNSAFE-INLINE")));
        assertTrue(weakFindings.stream().anyMatch(f -> f.ruleId().equals("XSS-DEF-CSP-UNSAFE-EVAL")));
        assertTrue(weakFindings.stream().anyMatch(f -> f.ruleId().equals("XSS-DEF-CSP-WILDCARD-SCRIPT")));
        assertTrue(weakFindings.stream().anyMatch(f -> f.ruleId().equals("XSS-DEF-CSP-DATA-SCRIPT")));
        assertTrue(weakFindings.stream().anyMatch(f -> f.ruleId().equals("XSS-DEF-CSP-HTTP-SCRIPT")));
    }

    @Test
    void handlesUnmatchedCookieQuotesInvalidSameSiteUppercaseNonceAndDuplicateHeaders() {
        CookieSecurityAuditor cookieAuditor = new CookieSecurityAuditor();
        String secret = "UNMATCHED_QUOTE_SECRET";
        HttpResponse quotedCookie = response("https://app.example.com/", Map.of(
                "Set-Cookie", List.of(
                        "sid=abc\"" + secret + "; Secure; HttpOnly; SameSite=Strict",
                        "bad=val; Secure; HttpOnly; SameSite=Bogus"
                )
        ), "");
        List<Finding> cookieFindings = cookieAuditor.scan(httpsTarget(), quotedCookie);
        assertFalse(cookieFindings.stream().anyMatch(f -> f.evidence().contains("sid")
                && (f.ruleId().equals("CK-NO-SECURE") || f.ruleId().equals("CK-NO-HTTPONLY") || f.ruleId().equals("CK-NO-SAMESITE"))));
        assertTrue(cookieFindings.stream().anyMatch(f -> f.ruleId().equals("CK-INVALID-SAMESITE") && f.severity() == Severity.LOW));
        assertTrue(cookieFindings.stream().noneMatch(f -> f.evidence().contains(secret) || f.description().contains(secret)));

        XssScanner xssScanner = new XssScanner();
        HttpResponse upperNonce = response("https://app.example.com/", Map.of(
                "Content-Type", List.of("text/html; charset=UTF-8"),
                "Content-Security-Policy", List.of("script-src 'unsafe-inline' 'NONCE-AbC123'")
        ), "<html></html>");
        assertFalse(xssScanner.scan(httpsTarget(), upperNonce).stream()
                .anyMatch(f -> f.ruleId().equals("XSS-DEF-CSP-UNSAFE-INLINE")));

        SecurityHeadersAuditor headerAuditor = new SecurityHeadersAuditor();
        HttpResponse dupHeaders = response("https://app.example.com/", Map.of(
                "Content-Type", List.of("text/html; charset=UTF-8"),
                "Strict-Transport-Security", List.of("max-age=31536000; includeSubDomains"),
                "Content-Security-Policy", List.of("default-src 'self'"),
                "X-Content-Type-Options", List.of("nosniff,"),
                "X-Frame-Options", List.of("DENY", "ALLOW-FROM https://partner.example")
        ), "<html></html>");
        List<Finding> hdrFindings = headerAuditor.scan(httpsTarget(), dupHeaders);
        assertTrue(hdrFindings.stream().anyMatch(f -> f.ruleId().equals("HDR-XCTO-INVALID")));
        assertTrue(hdrFindings.stream().anyMatch(f -> f.ruleId().equals("HDR-XFO-OBSOLETE")));

        ServerInfoDisclosureAuditor infoAuditor = new ServerInfoDisclosureAuditor();
        HttpResponse dupServer = response("https://app.example.com/", Map.of(
                "Server", List.of("nginx/1.24.0", "cloudflare")
        ), "");
        assertEquals(2, infoAuditor.scan(httpsTarget(), dupServer).size());
    }

    @Test
    void ignoresUnknownCspWildcardDirectivesAndValidatesModuleRegistry() {
        SecurityHeadersAuditor headerAuditor = new SecurityHeadersAuditor();
        HttpResponse customDir = response("https://app.example.com/", Map.of(
                "Content-Type", List.of("text/html; charset=UTF-8"),
                "Strict-Transport-Security", List.of("max-age=31536000; includeSubDomains"),
                "Content-Security-Policy", List.of("evil-dir *; default-src 'self'; frame-ancestors 'none'")
        ), "<html></html>");
        assertTrue(headerAuditor.scan(httpsTarget(), customDir).stream()
                .noneMatch(f -> f.ruleId().startsWith("HDR-CSP-WILDCARD-EVIL")));

        assertThrows(NullPointerException.class, () -> new ModuleRegistry(null));
        assertThrows(NullPointerException.class, () -> new ModuleRegistry(java.util.Arrays.asList((VulnerabilityModule) null)));
        VulnerabilityModule nullId = new VulnerabilityModule() {
            @Override public String id() { return null; }
            @Override public String name() { return "x"; }
            @Override public String description() { return "x"; }
            @Override public List<Finding> scan(TargetEndpoint target, HttpResponse response) { return List.of(); }
        };
        assertThrows(NullPointerException.class, () -> new ModuleRegistry(List.of(nullId)));
        assertThrows(IllegalArgumentException.class, () -> new ModuleRegistry(List.of(
                new SecurityHeadersAuditor(),
                new VulnerabilityModule() {
                    @Override public String id() { return "HEADERS"; }
                    @Override public String name() { return "dup"; }
                    @Override public String description() { return "dup"; }
                    @Override public List<Finding> scan(TargetEndpoint target, HttpResponse response) { return List.of(); }
                })));
    }

    @Test
    void coversReleaseRegressionChecksForSecretsCspHstsAndHttpSecureCookies() {
        // WP-001: SqlInjectionScanner redacts adjacent labelled secrets (including padded prefix before -60).
        SqlInjectionScanner sqli = new SqlInjectionScanner();
        String apiBody = "{\"error\":\"You have an error in your SQL syntax\",\"secret\":\"API_BODY_SECRET_999\"}";
        List<Finding> apiFindings = sqli.scan(httpsTarget(), response("https://app.example.com/",
                Map.of("Content-Type", List.of("application/json")), apiBody));
        assertEquals(1, apiFindings.size());
        assertFalse(apiFindings.getFirst().evidence().contains("API_BODY_SECRET_999"));
        assertTrue(apiFindings.getFirst().evidence().contains("[REDACTED]"));

        String pwBody = "password=DUMMY_BODY_PW_108 " + "x".repeat(45) + " ORA-01756 error";
        List<Finding> pwFindings = sqli.scan(httpsTarget(), response("https://app.example.com/",
                Map.of("Content-Type", List.of("text/html; charset=UTF-8")), pwBody));
        assertEquals(1, pwFindings.size());
        assertFalse(pwFindings.getFirst().evidence().contains("DUMMY_BODY_PW_108"));

        // WP-002: frame-ancestors-only CSP emits HDR-CSP-MISSING-SCRIPT-POLICY.
        SecurityHeadersAuditor hdrAuditor = new SecurityHeadersAuditor();
        HttpResponse faOnly = response("https://app.example.com/", Map.of(
                "Content-Type", List.of("text/html; charset=UTF-8"),
                "Strict-Transport-Security", List.of("max-age=31536000; includeSubDomains"),
                "Content-Security-Policy", List.of("frame-ancestors 'none'"),
                "X-Content-Type-Options", List.of("nosniff"),
                "Referrer-Policy", List.of("no-referrer"),
                "Permissions-Policy", List.of("geolocation=()")
        ), "<html></html>");
        assertTrue(hdrAuditor.scan(httpsTarget(), faOnly).stream()
                .anyMatch(f -> f.ruleId().equals("HDR-CSP-MISSING-SCRIPT-POLICY") && f.severity() == Severity.MEDIUM));

        // WP-002: script-src 'unsafe-eval' is still flagged when script-src-elem 'self' is present.
        XssScanner xss = new XssScanner();
        HttpResponse evalMasked = response("https://app.example.com/", Map.of(
                "Content-Type", List.of("text/html; charset=UTF-8"),
                "Content-Security-Policy", List.of("script-src 'unsafe-eval' 'self'; script-src-elem 'self'; frame-ancestors 'none'")
        ), "<html></html>");
        assertTrue(xss.scan(httpsTarget(), evalMasked).stream()
                .anyMatch(f -> f.ruleId().equals("XSS-DEF-CSP-UNSAFE-EVAL") && f.evidence().contains("script-src")));

        // WP-003: duplicate/conflicting HSTS max-age=0 and multiple HSTS headers are flagged.
        HttpResponse hstsDupDirective = response("https://app.example.com/", Map.of(
                "Content-Type", List.of("application/json"),
                "Strict-Transport-Security", List.of("max-age=31536000; max-age=0; includeSubDomains"),
                "X-Content-Type-Options", List.of("nosniff"),
                "Referrer-Policy", List.of("no-referrer"),
                "Permissions-Policy", List.of("geolocation=()")
        ), "{}");
        List<Finding> dupDirFindings = hdrAuditor.scan(httpsTarget(), hstsDupDirective);
        assertTrue(dupDirFindings.stream().anyMatch(f -> f.ruleId().equals("HDR-HSTS-WEAK")
                && f.title().toLowerCase().contains("duplicate")));
        assertTrue(dupDirFindings.stream().anyMatch(f -> f.ruleId().equals("HDR-HSTS-WEAK")
                && f.description().contains("0s")));

        HttpResponse hstsTwoHeaders = response("https://app.example.com/", Map.of(
                "Content-Type", List.of("application/json"),
                "Strict-Transport-Security", List.of("max-age=31536000; includeSubDomains", "max-age=0"),
                "X-Content-Type-Options", List.of("nosniff"),
                "Referrer-Policy", List.of("no-referrer"),
                "Permissions-Policy", List.of("geolocation=()")
        ), "{}");
        assertTrue(hdrAuditor.scan(httpsTarget(), hstsTwoHeaders).stream()
                .anyMatch(f -> f.ruleId().equals("HDR-HSTS-WEAK") && f.title().contains("Multiple")));

        // WP-003: __Host- / Secure cookie over plaintext HTTP emits calibrated finding without value leak.
        CookieSecurityAuditor ckAuditor = new CookieSecurityAuditor();
        TargetEndpoint httpTarget = new TargetEndpoint(URI.create("http://app.example.com/"), "http://app.example.com/");
        HttpResponse httpCookie = response("http://app.example.com/", Map.of(
                "Set-Cookie", List.of("__Host-sid=HTTP_COOKIE_SECRET_XYZ; Path=/; Secure; HttpOnly; SameSite=Lax")
        ), "");
        List<Finding> httpCkFindings = ckAuditor.scan(httpTarget, httpCookie);
        assertTrue(httpCkFindings.stream().anyMatch(f -> f.ruleId().equals("CK-INSECURE-ORIGIN-SECURE-COOKIE")
                && f.severity() == Severity.INFO
                && f.evidence().contains("__Host-sid")));
        assertTrue(httpCkFindings.stream().noneMatch(f -> f.evidence().contains("HTTP_COOKIE_SECRET_XYZ")
                || f.description().contains("HTTP_COOKIE_SECRET_XYZ")));
    }

    @Test
    void handlesCsrfCookieHttpOnlyAwarenessAndKeepsOtherCookieChecksStrict() {
        CookieSecurityAuditor auditor = new CookieSecurityAuditor();
        String secret = "CSRF_SECRET_VALUE_42";

        HttpResponse resp = response("https://app.example.com/", Map.of(
                "Set-Cookie", List.of(
                        "XSRF-TOKEN=" + secret + "; Path=/",
                        "__Host-csrftoken=" + secret + "; Path=/; Secure; SameSite=Lax",
                        "laravel_session=" + secret + "; Path=/; Secure; SameSite=Lax",
                        "PHPSESSID=" + secret + "; Path=/; Secure; SameSite=Lax",
                        "custom_pref=" + secret + "; Path=/; Secure; SameSite=Lax"
                )
        ), "");
        List<Finding> findings = auditor.scan(httpsTarget(), resp);

        // XSRF-TOKEN: INFO for missing HttpOnly, still MEDIUM for missing Secure and LOW for missing SameSite.
        Finding xsrfInfo = findings.stream()
                .filter(f -> f.ruleId().equals("CK-NO-HTTPONLY-CSRF") && f.evidence().contains("XSRF-TOKEN"))
                .findFirst().orElseThrow();
        assertEquals(Severity.INFO, xsrfInfo.severity());
        assertEquals(0.0, xsrfInfo.cvss().baseScore());
        assertTrue(xsrfInfo.description().toLowerCase().contains("double-submit csrf"));
        assertTrue(xsrfInfo.description().contains("MUST still set HttpOnly"));
        assertFalse(findings.stream().anyMatch(f -> f.ruleId().equals("CK-NO-HTTPONLY")
                && f.evidence().contains("XSRF-TOKEN")));
        assertTrue(findings.stream().anyMatch(f -> f.ruleId().equals("CK-NO-SECURE")
                && f.severity() == Severity.MEDIUM && f.evidence().contains("XSRF-TOKEN")));
        assertTrue(findings.stream().anyMatch(f -> f.ruleId().equals("CK-NO-SAMESITE")
                && f.severity() == Severity.LOW && f.evidence().contains("XSRF-TOKEN")));

        // __Host- prefixed CSRF cookie matches after stripping single RFC 6265bis prefix.
        assertTrue(findings.stream().anyMatch(f -> f.ruleId().equals("CK-NO-HTTPONLY-CSRF")
                && f.severity() == Severity.INFO && f.evidence().contains("__Host-csrftoken")));

        // Session and unmatched cookies MUST stay LOW CK-NO-HTTPONLY.
        for (String name : List.of("laravel_session", "PHPSESSID", "custom_pref")) {
            assertTrue(findings.stream().anyMatch(f -> f.ruleId().equals("CK-NO-HTTPONLY")
                    && f.severity() == Severity.LOW && f.evidence().contains(name)),
                    "Expected LOW CK-NO-HTTPONLY for " + name);
            assertFalse(findings.stream().anyMatch(f -> f.ruleId().equals("CK-NO-HTTPONLY-CSRF")
                    && f.evidence().contains(name)));
        }

        // Cookie values never leak.
        assertTrue(findings.stream().noneMatch(f -> f.evidence().contains(secret) || f.description().contains(secret)));
    }

    @Test
    void detectsBroadCspSchemesWithStrictDynamicPrecision() {
        XssScanner scanner = new XssScanner();

        // 'self' 'unsafe-inline' https: -> emits both MEDIUM unsafe-inline and LOW broad-scheme.
        HttpResponse broadAndInline = response("https://app.example.com/", Map.of(
                "Content-Type", List.of("text/html; charset=UTF-8"),
                "Content-Security-Policy", List.of("script-src 'self' 'unsafe-inline' https:")
        ), "<html></html>");
        List<Finding> f1 = scanner.scan(httpsTarget(), broadAndInline);
        assertTrue(f1.stream().anyMatch(f -> f.ruleId().equals("XSS-DEF-CSP-UNSAFE-INLINE")
                && f.severity() == Severity.MEDIUM));
        Finding broad = f1.stream().filter(f -> f.ruleId().equals("XSS-DEF-CSP-BROAD-SCHEME"))
                .findFirst().orElseThrow();
        assertEquals(Severity.LOW, broad.severity());
        assertTrue(broad.description().contains("https:"));
        assertTrue(broad.description().contains("'unsafe-inline'"));
        assertTrue(broad.cwes().contains("CWE-693"));

        // default-src * fallback fires XSS-DEF-CSP-BROAD-SCHEME.
        HttpResponse defaultWildcard = response("https://app.example.com/", Map.of(
                "Content-Type", List.of("text/html; charset=UTF-8"),
                "Content-Security-Policy", List.of("default-src *")
        ), "<html></html>");
        List<Finding> f2 = scanner.scan(httpsTarget(), defaultWildcard);
        assertTrue(f2.stream().anyMatch(f -> f.ruleId().equals("XSS-DEF-CSP-BROAD-SCHEME")
                && f.severity() == Severity.LOW && f.description().contains("*")));

        // CSP Level 3 'strict-dynamic' paired with valid nonce suppresses broad scheme/wildcard/http: fallbacks.
        HttpResponse strictDynamic = response("https://app.example.com/", Map.of(
                "Content-Type", List.of("text/html; charset=UTF-8"),
                "Content-Security-Policy", List.of("script-src 'nonce-xyz123' 'strict-dynamic' https:")
        ), "<html></html>");
        List<Finding> f3 = scanner.scan(httpsTarget(), strictDynamic);
        assertFalse(f3.stream().anyMatch(f -> f.ruleId().equals("XSS-DEF-CSP-UNSAFE-INLINE")));
        assertFalse(f3.stream().anyMatch(f -> f.ruleId().equals("XSS-DEF-CSP-BROAD-SCHEME")));

        HttpResponse strictDynamicAllFallbacks = response("https://app.example.com/", Map.of(
                "Content-Type", List.of("text/html; charset=UTF-8"),
                "Content-Security-Policy", List.of("script-src 'nonce-xyz123' 'strict-dynamic' http: https: *")
        ), "<html></html>");
        List<Finding> f3b = scanner.scan(httpsTarget(), strictDynamicAllFallbacks);
        assertTrue(f3b.stream().noneMatch(f -> f.ruleId().equals("XSS-DEF-CSP-BROAD-SCHEME")
                || f.ruleId().equals("XSS-DEF-CSP-WILDCARD-SCRIPT")
                || f.ruleId().equals("XSS-DEF-CSP-HTTP-SCRIPT")));

        // 'strict-dynamic' WITHOUT a valid nonce or hash still fires XSS-DEF-CSP-BROAD-SCHEME.
        HttpResponse strictNoNonce = response("https://app.example.com/", Map.of(
                "Content-Type", List.of("text/html; charset=UTF-8"),
                "Content-Security-Policy", List.of("script-src 'strict-dynamic' https:")
        ), "<html></html>");
        assertTrue(scanner.scan(httpsTarget(), strictNoNonce).stream()
                .anyMatch(f -> f.ruleId().equals("XSS-DEF-CSP-BROAD-SCHEME") && f.severity() == Severity.LOW));
    }

    @Test
    void flagsBothObsoleteAllowFromAndUnrecognizedDuplicateXFrameOptions() {
        SecurityHeadersAuditor auditor = new SecurityHeadersAuditor();
        HttpResponse resp = response("https://app.example.com/", Map.of(
                "Content-Type", List.of("text/html; charset=UTF-8"),
                "X-Frame-Options", List.of("ALLOW-FROM https://partner.example", "INVALID-DIRECTIVE")
        ), "<html></html>");
        List<Finding> findings = auditor.scan(httpsTarget(), resp);
        assertTrue(findings.stream().anyMatch(f -> f.ruleId().equals("HDR-XFO-OBSOLETE")),
                "Expected HDR-XFO-OBSOLETE for ALLOW-FROM");
        assertTrue(findings.stream().anyMatch(f -> f.ruleId().equals("HDR-CLICKJACKING-MISSING")
                && f.evidence().contains("INVALID-DIRECTIVE")),
                "WP-010: ALLOW-FROM paired with unrecognized X-Frame-Options must also emit HDR-CLICKJACKING-MISSING");
    }
}
