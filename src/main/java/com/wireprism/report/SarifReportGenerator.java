package com.wireprism.report;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.wireprism.config.Sanitizer;
import com.wireprism.model.BaselineDiff;
import com.wireprism.model.CvssAssessment;
import com.wireprism.model.Finding;
import com.wireprism.model.FindingFingerprint;
import com.wireprism.model.ReportFormat;
import com.wireprism.model.ScanReport;
import com.wireprism.model.Severity;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Serializes findings in SARIF 2.1.0 format compatible with GitHub Code Scanning,
 * strictly via Jackson.
 */
public final class SarifReportGenerator implements ReportGenerator {
    public static final String SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json";
    public static final String SARIF_VERSION = "2.1.0";

    private final ObjectMapper objectMapper;

    public SarifReportGenerator() {
        this.objectMapper = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);
    }

    @Override
    public ReportFormat format() {
        return ReportFormat.SARIF;
    }

    @Override
    public Path generate(ScanReport report, Path canonicalOutputDir) throws IOException {
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("$schema", SARIF_SCHEMA);
        root.put("version", SARIF_VERSION);

        Map<String, Map<String, Object>> ruleDescriptors = new LinkedHashMap<>();
        List<Map<String, Object>> results = new ArrayList<>(report.findings().size());
        BaselineDiff baselineDiff = report.baselineDiff();

        for (Finding finding : report.findings()) {
            ruleDescriptors.computeIfAbsent(finding.ruleId(), ignored -> buildRuleDescriptor(finding));
            results.add(buildResult(finding, baselineDiff));
        }

        Map<String, Object> driver = new LinkedHashMap<>();
        driver.put("name", report.toolName());
        driver.put("version", report.toolVersion());
        driver.put("semanticVersion", report.toolVersion());
        driver.put("fullName", report.toolName() + " " + report.toolVersion() + " (Passive Security Policy Auditor)");
        driver.put("rules", new ArrayList<>(ruleDescriptors.values()));

        Map<String, Object> tool = new LinkedHashMap<>();
        tool.put("driver", driver);

        Map<String, Object> runProperties = new LinkedHashMap<>();
        runProperties.put("scanMode", report.scanMode());
        runProperties.put("disclaimer", report.disclaimer());
        runProperties.put("generatedAt", report.generatedAt().toString());
        runProperties.put("enabledModules", report.enabledModules());
        if (baselineDiff != null && baselineDiff.enabled()) {
            Map<String, Object> baselineProp = new LinkedHashMap<>();
            baselineProp.put("enabled", true);
            baselineProp.put("baselinePath", baselineDiff.baselinePath());
            baselineProp.put("newCount", baselineDiff.newCount());
            baselineProp.put("existingCount", baselineDiff.existingCount());
            baselineProp.put("resolvedCount", baselineDiff.resolvedCount());
            baselineProp.put("targetSetChanged", baselineDiff.targetSetChanged());
            runProperties.put("baselineDiff", baselineProp);
        }

        boolean executionSuccessful = report.summary().targetsRequested() == 0
                || report.summary().targetsSucceeded() > 0;
        List<Map<String, Object>> notifications = new ArrayList<>();
        for (var err : report.errors()) {
            Map<String, Object> notification = new LinkedHashMap<>();
            notification.put("level", "error");
            notification.put("message", Map.of("text",
                    "Target error for " + Sanitizer.sanitizeUrl(err.targetUrl())
                            + ": " + Sanitizer.sanitizeForLog(err.reason())));
            notifications.add(notification);
        }
        for (var warn : report.warnings()) {
            Map<String, Object> notification = new LinkedHashMap<>();
            notification.put("level", "warning");
            notification.put("message", Map.of("text",
                    "Module warning [" + Sanitizer.stripControlAndAnsi(warn.moduleId()) + "] for "
                            + Sanitizer.sanitizeUrl(warn.targetUrl())
                            + ": " + Sanitizer.sanitizeForLog(warn.message())));
            notifications.add(notification);
        }
        Map<String, Object> invocation = new LinkedHashMap<>();
        invocation.put("executionSuccessful", executionSuccessful);
        invocation.put("toolExecutionNotifications", notifications);

        Map<String, Object> run = new LinkedHashMap<>();
        run.put("tool", tool);
        run.put("results", results);
        run.put("invocations", List.of(invocation));
        run.put("properties", runProperties);

        root.put("runs", List.of(run));

        Path targetFile = Sanitizer.safeReportFile(canonicalOutputDir, ReportFormat.SARIF);
        ReportContextSupport.writeAtomically(targetFile,
                tempFile -> objectMapper.writeValue(tempFile.toFile(), root));
        return targetFile;
    }

    private static final Map<String, RuleText> CORE_RULE_DESCRIPTORS = Map.ofEntries(
            // SecurityHeadersAuditor
            Map.entry("HDR-HSTS-MISSING", new RuleText(
                    "Missing Strict-Transport-Security (HSTS) header",
                    "An HTTPS response omits Strict-Transport-Security, allowing browsers to attempt initial plaintext HTTP connections susceptible to downgrade attacks.",
                    "Return Strict-Transport-Security: max-age=31536000; includeSubDomains over HTTPS after confirming all covered hosts support TLS.")),
            Map.entry("HDR-HSTS-WEAK", new RuleText(
                    "Weak, invalid, duplicate, or conflicting HSTS policy",
                    "The Strict-Transport-Security header is missing a valid numeric max-age, sets max-age below 15768000 seconds, or contains duplicate/conflicting headers or max-age directives.",
                    "Return a single Strict-Transport-Security header with one numeric max-age of at least 15768000 seconds (ideally 31536000) and includeSubDomains.")),
            Map.entry("HDR-HSTS-NO-SUBDOMAINS", new RuleText(
                    "HSTS header omits includeSubDomains directive",
                    "HSTS is configured without includeSubDomains. Adding it protects subdomains against downgrade attacks and is required for preload eligibility.",
                    "After verifying all subdomains serve valid HTTPS, append '; includeSubDomains'.")),
            Map.entry("HDR-CSP-MISSING", new RuleText(
                    "Missing enforcing Content-Security-Policy header on HTML response",
                    "An HTML document without an enforcing CSP lacks a key browser defense-in-depth layer against unintended script execution, data exfiltration, and UI redressing.",
                    "Define and enforce a strict Content-Security-Policy header with default-src 'self', object-src 'none', and frame-ancestors 'none' or 'self' (using nonces/hashes where scripts are needed).")),
            Map.entry("HDR-CSP-REPORT-ONLY", new RuleText(
                    "Content-Security-Policy is Report-Only (not enforcing)",
                    "Report-Only CSP logs violations without blocking disallowed resource loads or script execution and does not constitute an active enforcing control.",
                    "Deploy the validated policy using the enforcing Content-Security-Policy response header once violation reports are triaged.")),
            Map.entry("HDR-CSP-META-ONLY", new RuleText(
                    "Content-Security-Policy defined via HTML <meta> tag only",
                    "A <meta http-equiv=\"Content-Security-Policy\"> tag offers partial script and resource restrictions but cannot enforce frame-ancestors, report-uri, or sandbox directives.",
                    "Deliver the enforcing Content-Security-Policy via the HTTP response header including frame-ancestors 'none' or 'self'.")),
            Map.entry("HDR-CSP-MISSING-SCRIPT-POLICY", new RuleText(
                    "Enforcing CSP omits script-execution directive",
                    "The enforcing Content-Security-Policy header does not define default-src, script-src, or script-src-elem, leaving script execution unrestricted.",
                    "Add a strict script-src (with nonces or hashes) and default-src 'self' alongside directives such as frame-ancestors and object-src 'none'.")),
            Map.entry("HDR-XCTO-MISSING", new RuleText(
                    "Missing X-Content-Type-Options: nosniff header",
                    "Without X-Content-Type-Options: nosniff, browsers may MIME-sniff responses into executable content types.",
                    "Set X-Content-Type-Options: nosniff on all HTTP responses.")),
            Map.entry("HDR-XCTO-INVALID", new RuleText(
                    "Invalid X-Content-Type-Options header value",
                    "Only the exact token 'nosniff' disables browser MIME-type sniffing reliably.",
                    "Replace the header value with exactly: X-Content-Type-Options: nosniff.")),
            Map.entry("HDR-CLICKJACKING-MISSING", new RuleText(
                    "Missing or ineffective clickjacking protection on HTML response",
                    "Without CSP frame-ancestors or valid X-Frame-Options (DENY/SAMEORIGIN), an HTML page may be framed by untrusted origins for clickjacking/UI redressing.",
                    "Add enforcing CSP frame-ancestors 'none' (or 'self'/explicit origins) and optionally X-Frame-Options: DENY.")),
            Map.entry("HDR-XFO-OBSOLETE", new RuleText(
                    "Obsolete X-Frame-Options ALLOW-FROM directive",
                    "ALLOW-FROM is obsolete and ignored by modern browsers, leaving framing restrictions ineffective.",
                    "Use enforcing CSP frame-ancestors to declare allowed embedding origins.")),
            Map.entry("HDR-REFERRER-POLICY-MISSING", new RuleText(
                    "Missing Referrer-Policy header",
                    "No Referrer-Policy header was returned. Setting a policy reduces unintentional URL leakage to third-party origins.",
                    "Set Referrer-Policy: strict-origin-when-cross-origin or a stricter policy suited to the application.")),
            Map.entry("HDR-REFERRER-META-ONLY", new RuleText(
                    "Referrer policy set via HTML <meta> tag only",
                    "A valid <meta name=\"referrer\"> tag is present, but the HTTP Referrer-Policy header takes precedence and covers subresources and redirects more reliably.",
                    "Set Referrer-Policy: strict-origin-when-cross-origin (or stricter) as an HTTP response header.")),
            Map.entry("HDR-PERMISSIONS-POLICY-MISSING", new RuleText(
                    "Missing Permissions-Policy header",
                    "No Permissions-Policy header was returned. Explicitly restricting unused browser features strengthens defense in depth.",
                    "Configure a least-privilege Permissions-Policy header disabling unused browser APIs.")),
            Map.entry("HDR-COOP-MISSING", new RuleText(
                    "Missing Cross-Origin-Opener-Policy (COOP) header",
                    "No Cross-Origin-Opener-Policy header was returned on an HTML response. COOP isolates the browsing context group from cross-origin popups/windows.",
                    "Consider setting Cross-Origin-Opener-Policy: same-origin (or same-origin-allow-popups when popup flows are needed).")),
            Map.entry("HDR-COEP-MISSING", new RuleText(
                    "Missing Cross-Origin-Embedder-Policy (COEP) header",
                    "No Cross-Origin-Embedder-Policy header was returned on an HTML response. COEP supports cross-origin isolation when third-party embeds are compatible.",
                    "Consider setting Cross-Origin-Embedder-Policy: require-corp (or credentialless) after verifying embedded resources.")),
            Map.entry("HDR-CORP-MISSING", new RuleText(
                    "Missing Cross-Origin-Resource-Policy (CORP) header",
                    "No Cross-Origin-Resource-Policy header was returned on an HTML response. CORP restricts cross-origin no-cors reads.",
                    "Consider setting Cross-Origin-Resource-Policy: same-origin (or same-site) for non-public HTML responses.")),
            Map.entry("HDR-CACHE-SENSITIVE-NOSTORE", new RuleText(
                    "Auth or session response omits Cache-Control: no-store",
                    "An authentication route or response setting a non-CSRF cookie lacks 'Cache-Control: no-store', risking retention in browser or intermediary caches.",
                    "Return 'Cache-Control: no-store' on authentication pages, session-issuing responses, and sensitive user data.")),

            // CookieSecurityAuditor
            Map.entry("CK-NO-HTTPONLY", new RuleText(
                    "Cookie missing HttpOnly attribute",
                    "A Set-Cookie header omits HttpOnly, allowing client-side JavaScript to read the cookie via document.cookie.",
                    "Add the HttpOnly attribute unless client-side scripts legitimately require access.")),
            Map.entry("CK-NO-HTTPONLY-CSRF", new RuleText(
                    "Double-submit CSRF cookie intentionally omits HttpOnly",
                    "A cookie matching a well-known double-submit CSRF token name omits HttpOnly so client-side scripts can echo the token in a request header. Informational only; session and auth cookies must still set HttpOnly.",
                    "No HttpOnly change is typically required for pure double-submit CSRF cookies. Ensure session/auth cookies still set HttpOnly, Secure (on HTTPS), and SameSite.")),
            Map.entry("CK-NO-SECURE", new RuleText(
                    "Cookie on HTTPS response missing Secure attribute",
                    "A cookie set over HTTPS omits the Secure attribute and may be transmitted in plaintext on an accidental HTTP request.",
                    "Add the Secure attribute to all cookies issued by HTTPS applications.")),
            Map.entry("CK-NO-SAMESITE", new RuleText(
                    "Cookie missing SameSite attribute",
                    "A Set-Cookie header does not explicitly declare SameSite (Lax, Strict, or None).",
                    "Explicitly set SameSite=Lax or SameSite=Strict (or SameSite=None; Secure if cross-site use is required).")),
            Map.entry("CK-SAMESITE-NONE-INSECURE", new RuleText(
                    "Cookie sets SameSite=None without Secure attribute",
                    "SameSite=None cookies require the Secure attribute; browsers reject or mishandle insecure cross-site cookies.",
                    "Add the Secure attribute alongside SameSite=None, or switch to SameSite=Lax/Strict.")),
            Map.entry("CK-INVALID-SAMESITE", new RuleText(
                    "Cookie sets unrecognized SameSite attribute value",
                    "A Set-Cookie header declares a SameSite value outside Strict, Lax, or None; browsers ignore invalid values and apply browser-specific defaults.",
                    "Set SameSite explicitly to Lax, Strict, or None (with Secure).")),
            Map.entry("CK-PREFIX-SECURE-VIOLATION", new RuleText(
                    "Cookie uses __Secure- prefix without Secure attribute",
                    "Per RFC 6265bis, cookies prefixed with '__Secure-' must carry the Secure attribute.",
                    "Add the Secure attribute and ensure the cookie is served over HTTPS.")),
            Map.entry("CK-PREFIX-HOST-VIOLATION", new RuleText(
                    "Cookie violates RFC 6265bis __Host- prefix contract",
                    "Per RFC 6265bis, '__Host-' cookies must include Secure, omit Domain, and set Path=/.",
                    "Update cookie attributes to include Secure, remove Domain, and set Path=/.")),
            Map.entry("CK-INSECURE-ORIGIN-SECURE-COOKIE", new RuleText(
                    "Secure or prefix-restricted cookie issued over plaintext HTTP",
                    "A plaintext http:// response issued a cookie with Secure, __Secure-, or __Host-. Per RFC 6265bis, browsers reject or mis-scope such cookies from insecure origins.",
                    "Serve endpoints issuing Secure, __Secure-, or __Host- cookies exclusively over HTTPS.")),
            Map.entry("CK-BROAD-DOMAIN", new RuleText(
                    "Cookie uses overly broad parent Domain scope",
                    "A Set-Cookie header specifies a Domain attribute that is a strict parent of the issuing host, exposing the cookie to sibling subdomains.",
                    "Omit the Domain attribute to create host-only cookies unless cross-subdomain sharing is explicitly required.")),

            // CorsPolicyAuditor
            Map.entry("CORS-WILDCARD-CREDENTIALS", new RuleText(
                    "CORS allows wildcard origin '*' with credentials",
                    "Returning Access-Control-Allow-Origin: * alongside Access-Control-Allow-Credentials: true is a severe CORS misconfiguration.",
                    "Never combine wildcard '*' with credentials. Allowlist explicit trusted origins and return Vary: Origin.")),
            Map.entry("CORS-WILDCARD-PUBLIC", new RuleText(
                    "Wildcard CORS enabled without credentials (informational)",
                    "Access-Control-Allow-Origin: * without credentials allows any origin to read public responses and is valid for non-sensitive assets.",
                    "Confirm this endpoint intentionally serves public non-sensitive content; otherwise restrict ACAO.")),
            Map.entry("CORS-NULL-CREDENTIALS", new RuleText(
                    "CORS allows 'null' origin with credentials",
                    "Allowing the opaque 'null' origin with credentials permits sandboxed iframes or local files to issue credentialed cross-origin reads.",
                    "Remove 'null' from trusted CORS origins and allowlist explicit HTTPS origins only.")),
            Map.entry("CORS-MISSING-VARY-ORIGIN", new RuleText(
                    "Specific Access-Control-Allow-Origin returned without Vary: Origin",
                    "Omitting Vary: Origin with a specific non-wildcard ACAO value can cause shared caches to serve one origin's CORS header to another origin.",
                    "Add 'Vary: Origin' whenever Access-Control-Allow-Origin depends on the request Origin header.")),

            // ServerInfoDisclosureAuditor + PassiveLeakScanner
            Map.entry("INFO-SERVER-VERSION", new RuleText(
                    "Software version disclosed in HTTP response header",
                    "An HTTP response header exposes specific server or framework version details, aiding passive reconnaissance.",
                    "Suppress or generalize version-bearing response headers at the web server, framework, or reverse proxy.")),
            Map.entry("INFO-TECH-BANNER", new RuleText(
                    "Technology banner disclosed in HTTP response header",
                    "An HTTP response header includes a technology identifier without a numeric version.",
                    "Consider omitting unnecessary technology banner headers for defense-in-depth hygiene.")),
            Map.entry("INFO-STACK-TRACE", new RuleText(
                    "Application stack trace or runtime error disclosed",
                    "A baseline response contains recognizable runtime stack trace or unhandled error details (CWE-209), aiding reconnaissance of internal code and paths.",
                    "Disable verbose debug output in production, log diagnostics internally only, and return generic error pages.")),
            Map.entry("INFO-HTML-COMMENT-SECRET", new RuleText(
                    "Potential secret or key marker in HTML comment",
                    "An HTML comment appears to contain a credential assignment or cloud access key marker (CWE-615/CWE-200). Values are strictly redacted.",
                    "Remove sensitive values from client-visible HTML comments and rotate any exposed credentials immediately.")),
            Map.entry("INFO-INTERNAL-IP", new RuleText(
                    "Internal RFC 1918 IPv4 address candidate disclosed",
                    "A baseline response contains a string matching RFC 1918 private IPv4 address space (CWE-200). Potential false positives include docs or version-like strings.",
                    "Verify manually whether internal host/upstream addresses are unintentionally disclosed and redact them from responses.")),

            // XssScanner (passive)
            Map.entry("XSS-DEF-MISSING-CHARSET", new RuleText(
                    "HTML response omits explicit charset in Content-Type",
                    "HTML/XHTML responses without an explicit charset parameter increase character-encoding ambiguity for legacy clients and parsers.",
                    "Include an explicit UTF-8 charset parameter, e.g., Content-Type: text/html; charset=UTF-8.")),
            Map.entry("XSS-DEF-CSP-LEGACY-UNSAFE-INLINE", new RuleText(
                    "CSP uses 'unsafe-inline' alongside nonce/hash (legacy compatibility)",
                    "An effective CSP script directive includes 'unsafe-inline' alongside a valid nonce or hash source; modern CSP Level 2/3 browsers ignore 'unsafe-inline' in this configuration.",
                    "Consider removing 'unsafe-inline' once legacy browser support is no longer required.")),
            Map.entry("XSS-DEF-CSP-UNSAFE-INLINE", new RuleText(
                    "CSP permits 'unsafe-inline' scripts without nonce or hash",
                    "An effective CSP script directive enables 'unsafe-inline' without a nonce or hash, weakening CSP mitigation against injected inline scripts.",
                    "Remove 'unsafe-inline' and authorize legitimate inline scripts with per-response nonces or SHA-256/384/512 hashes.")),
            Map.entry("XSS-DEF-CSP-UNSAFE-EVAL", new RuleText(
                    "CSP permits 'unsafe-eval' in script policy",
                    "A CSP directive governing script execution allows dynamic code evaluation (eval / new Function), expanding client-side script injection impact.",
                    "Refactor code to eliminate eval/new Function and remove 'unsafe-eval' from CSP.")),
            Map.entry("XSS-DEF-CSP-WILDCARD-SCRIPT", new RuleText(
                    "CSP allows wildcard '*' script source",
                    "A bare wildcard '*' in an effective CSP script directive permits loading scripts from arbitrary origins.",
                    "Replace '*' with explicit trusted HTTPS origins or nonce/hash-based policies.")),
            Map.entry("XSS-DEF-CSP-BROAD-SCHEME", new RuleText(
                    "CSP allows broad scheme or wildcard script source",
                    "An effective CSP script directive allows overly broad scheme or wildcard sources (such as https:, http:, or *) without 'strict-dynamic' paired with a valid nonce or hash, weakening XSS containment (especially alongside 'unsafe-inline').",
                    "Replace broad scheme or wildcard script sources with explicit trusted origins, SHA-256/384/512 hashes, or per-response nonces paired with 'strict-dynamic'.")),
            Map.entry("XSS-DEF-CSP-DATA-SCRIPT", new RuleText(
                    "CSP permits data: URI scripts",
                    "Allowing 'data:' in an effective CSP script directive enables inline script execution via data URIs.",
                    "Remove 'data:' from script directives and serve scripts from explicit origins.")),
            Map.entry("XSS-DEF-CSP-HTTP-SCRIPT", new RuleText(
                    "HTTPS page CSP allows plaintext http: script source",
                    "On an HTTPS page, allowing 'http:' or http:// script sources exposes script delivery to mixed-content or downgrade risks.",
                    "Restrict script sources to HTTPS origins only.")),

            // TlsPostureAuditor
            Map.entry("TLS-LEGACY-PROTOCOL", new RuleText(
                    "Legacy TLS/SSL protocol negotiated",
                    "An HTTPS endpoint negotiated a deprecated TLS/SSL protocol (SSLv2, SSLv3, TLS 1.0, or TLS 1.1; RFC 8996).",
                    "Disable SSLv2, SSLv3, TLS 1.0, and TLS 1.1; allow TLS 1.2 and TLS 1.3 only.")),
            Map.entry("TLS-WEAK-CIPHER", new RuleText(
                    "Weak TLS cipher suite negotiated",
                    "The negotiated TLS cipher suite uses weak, legacy, anonymous, or broken cryptographic primitives.",
                    "Configure modern AEAD cipher suites (AES-GCM, ChaCha20-Poly1305) with forward secrecy.")),
            Map.entry("TLS-CERT-EXPIRED", new RuleText(
                    "TLS leaf certificate is expired",
                    "The leaf X.509 certificate presented by the server has passed its notAfter timestamp.",
                    "Renew and deploy a valid TLS certificate immediately and verify automated renewal monitoring.")),
            Map.entry("TLS-CERT-EXPIRING-SOON", new RuleText(
                    "TLS leaf certificate expiring soon",
                    "The leaf X.509 certificate is approaching expiration within 30 days (MEDIUM if <= 7 days, LOW if 8..30 days).",
                    "Renew and deploy the TLS certificate before expiration and verify automated renewal alerts.")),
            Map.entry("TLS-WEAK-CERT-SIG", new RuleText(
                    "TLS leaf certificate uses weak signature algorithm",
                    "The leaf certificate uses a deprecated signature algorithm (SHA-1 or MD5) vulnerable to collision attacks.",
                    "Re-issue the certificate with SHA-256 (or stronger) and modern RSA/ECDSA key parameters.")),
            Map.entry("TLS-HSTS-PRELOAD-HINT", new RuleText(
                    "HSTS header omits preload readiness directive(s)",
                    "An HTTPS HSTS policy sets max-age >= 31536000s but omits includeSubDomains and/or preload. WirePrism does not verify live browser preload-list enrollment.",
                    "If full subdomain HTTPS commitment is intended, add 'includeSubDomains; preload' after confirming all subdomains serve valid HTTPS.")),

            // HtmlHygieneAuditor
            Map.entry("HTML-MIXED-CONTENT-ACTIVE", new RuleText(
                    "Active mixed content loaded over plaintext HTTP",
                    "An HTTPS HTML page references active resources (script, iframe, object, embed, stylesheet, or form action) over plaintext http://.",
                    "Update all active resource URLs and form actions to HTTPS.")),
            Map.entry("HTML-MIXED-CONTENT-PASSIVE", new RuleText(
                    "Passive mixed content loaded over plaintext HTTP",
                    "An HTTPS HTML page references media resources (img, audio, video, or source) over plaintext http://.",
                    "Update media resource URLs to HTTPS.")),
            Map.entry("HTML-SRI-MISSING-SCRIPT", new RuleText(
                    "Cross-origin <script> missing Subresource Integrity (SRI)",
                    "An external cross-origin script is loaded without an integrity attribute.",
                    "Pin a SHA-256/384/512 integrity hash and crossorigin attribute on immutable third-party scripts.")),
            Map.entry("HTML-SRI-MISSING-STYLE", new RuleText(
                    "Cross-origin stylesheet missing Subresource Integrity (SRI)",
                    "An external cross-origin stylesheet is loaded without an integrity attribute.",
                    "Consider pinning a SHA-384 integrity hash and crossorigin attribute on immutable third-party stylesheets.")),
            Map.entry("HTML-TABNABBING-NOOPENER", new RuleText(
                    "Link with target=\"_blank\" omits rel=\"noopener\"",
                    "An anchor opens a new browsing context without 'noopener' in rel (informational legacy-browser defense in depth; modern browsers imply noopener by default).",
                    "Add rel=\"noopener\" (or rel=\"noopener noreferrer\") to target=\"_blank\" links."))
    );

    private static Map<String, Object> buildRuleDescriptor(Finding finding) {
        Map<String, Object> rule = new LinkedHashMap<>();
        String ruleId = finding.ruleId();
        RuleText descriptor = CORE_RULE_DESCRIPTORS.get(ruleId);
        if (descriptor == null) {
            if (ruleId.startsWith("HDR-CSP-WILDCARD-")) {
                descriptor = new RuleText(
                        "Enforcing CSP directive contains wildcard '*'",
                        "A bare wildcard '*' in an enforcing Content-Security-Policy directive overly broadens allowed origins and weakens CSP containment.",
                        "Replace '*' with explicit trusted origins, 'self', 'none', or nonce/hash sources.");
            } else if (ruleId.startsWith("SQLI-PASSIVE-")) {
                descriptor = new RuleText(
                        "Passive database error message disclosure (CWE-209)",
                        "A baseline response body contains a recognizable database error indicator. This passive check exposes internal error context (CWE-209) and does NOT prove active SQL injection exploitability.",
                        "Handle database exceptions server-side, log detailed diagnostics internally only, return generic error pages, and verify parameterized queries are used consistently.");
            } else {
                String safeRule = Sanitizer.stripControlAndAnsi(ruleId);
                String safeMod = Sanitizer.stripControlAndAnsi(finding.moduleId());
                descriptor = new RuleText(
                        "Passive security audit finding (" + safeRule + ")",
                        "WirePrism passive audit module '" + safeMod + "' reported rule '" + safeRule
                                + "'. Review each result message and properties for target-specific context.",
                        "Review the affected endpoint details and apply defense-in-depth hardening appropriate for your hosting platform and application stack.");
            }
        }
        rule.put("id", ruleId);
        rule.put("name", ruleId);
        rule.put("shortDescription", Map.of("text", descriptor.shortText()));
        rule.put("fullDescription", Map.of("text", descriptor.fullText()));
        rule.put("help", Map.of("text", descriptor.helpText()));
        rule.put("defaultConfiguration", Map.of("level", mapLevel(finding.severity())));

        Map<String, Object> properties = new LinkedHashMap<>();
        List<String> tags = new ArrayList<>();
        tags.add("security");
        tags.add("passive");
        tags.add("module:" + finding.moduleId());
        for (String cwe : finding.cwes()) {
            tags.add(cwe);
        }
        properties.put("tags", tags);
        properties.put("security-severity", ReportContextSupport.formatScore(finding.cvss().baseScore()));
        properties.put("cvssVector", finding.cvss().vector());
        properties.put("cvssDisclaimer", CvssAssessment.BASELINE_DISCLAIMER);
        rule.put("properties", properties);
        return rule;
    }

    private static Map<String, Object> buildResult(Finding finding, BaselineDiff baselineDiff) {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("ruleId", finding.ruleId());
        result.put("level", mapLevel(finding.severity()));
        result.put("message", Map.of("text",
                Sanitizer.stripControlAndAnsi(finding.title()) + " — "
                        + Sanitizer.sanitizeEvidence(finding.evidence())));

        if (baselineDiff != null && baselineDiff.enabled()) {
            result.put("baselineState", baselineDiff.isNew(finding) ? "new" : "unchanged");
        }

        String sanitizedTarget = Sanitizer.sanitizeUrl(finding.targetUrl());
        Map<String, Object> location = Map.of(
                "physicalLocation", Map.of(
                        "artifactLocation", Map.of("uri", sanitizedTarget),
                        "region", Map.of("startLine", 1)
                )
        );
        result.put("locations", List.of(location));
        result.put("partialFingerprints", Map.of(
                "wireprismFingerprint/v1", FindingFingerprint.fromDeduplicationKey(finding.deduplicationKey())));

        Map<String, Object> properties = new LinkedHashMap<>();
        properties.put("moduleId", finding.moduleId());
        properties.put("severity", finding.severity().name());
        properties.put("confidence", finding.confidence().name());
        properties.put("cvssScore", finding.cvss().baseScore());
        properties.put("cvssRating", finding.cvss().rating());
        properties.put("cvssVector", finding.cvss().vector());
        properties.put("cvssDisclaimer", finding.cvss().disclaimer());
        properties.put("evidence", Sanitizer.sanitizeEvidence(finding.evidence()));
        properties.put("remediation", Sanitizer.stripControlAndAnsi(finding.remediation()));
        properties.put("cwes", finding.cwes());
        result.put("properties", properties);
        return result;
    }

    private static String mapLevel(Severity severity) {
        return switch (severity) {
            case CRITICAL, HIGH -> "error";
            case MEDIUM -> "warning";
            case LOW, INFO -> "note";
        };
    }

    private record RuleText(String shortText, String fullText, String helpText) {
    }
}
