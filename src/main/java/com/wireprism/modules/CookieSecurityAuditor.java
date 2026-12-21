package com.wireprism.modules;

import com.wireprism.config.Sanitizer;
import com.wireprism.config.ScopeValidator;
import com.wireprism.model.Confidence;
import com.wireprism.model.CvssV31Calculator;
import com.wireprism.model.Finding;
import com.wireprism.model.HttpResponse;
import com.wireprism.model.Severity;
import com.wireprism.model.TargetEndpoint;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Passive {@code Set-Cookie} attribute and RFC 6265bis prefix hygiene auditor.
 * Cookie values are strictly discarded and never recorded in findings or logs.
 */
public final class CookieSecurityAuditor implements VulnerabilityModule {
    public static final String ID = "cookies";

    // Conservative allowlist of well-known double-submit CSRF cookie names that frameworks
    // intentionally omit HttpOnly on so client-side JavaScript can echo them in a request header.
    private static final Set<String> CSRF_COOKIE_NAMES = Set.of(
            "xsrf-token",
            "csrf-token",
            "csrftoken",
            "_csrf",
            "x-xsrf-token",
            "x-csrf-token"
    );

    @Override
    public String id() {
        return ID;
    }

    @Override
    public String name() {
        return "Cookie Security Auditor";
    }

    @Override
    public String description() {
        return "Passive audit of Set-Cookie flags (HttpOnly, Secure, SameSite) and RFC 6265bis "
                + "__Secure- / __Host- prefix rules. Reports cookie names only; values are redacted.";
    }

    @Override
    public List<Finding> scan(TargetEndpoint target, HttpResponse response) {
        List<String> setCookies = response.headers("set-cookie");
        if (setCookies.isEmpty()) {
            return List.of();
        }
        String url = target.sanitizedUrl();
        boolean isHttps = "https".equalsIgnoreCase(response.finalUri().getScheme());
        List<Finding> findings = new ArrayList<>();

        for (String rawCookie : setCookies) {
            if (rawCookie == null || rawCookie.isBlank()) {
                continue;
            }
            ParsedCookie cookie = parseSetCookie(rawCookie);
            if (cookie == null || cookie.name().isBlank()) {
                continue;
            }
            String safeName = Sanitizer.sanitizeEvidence(cookie.name());
            String evidence = Sanitizer.sanitizeEvidence("Cookie: " + safeName);

            boolean hasHttpOnly = cookie.hasFlag("httponly");
            boolean hasSecure = cookie.hasFlag("secure");
            boolean hasDomain = cookie.attributes().containsKey("domain");
            String domainAttr = cookie.attributes().get("domain");
            String path = cookie.attributes().get("path");
            String sameSite = cookie.attributes().get("samesite");
            boolean isCsrfCookie = isDoubleSubmitCsrfCookie(cookie.name());

            if (!hasHttpOnly) {
                if (isDoubleSubmitCsrfCookie(cookie.name())) {
                    findings.add(new Finding(
                            "CK-NO-HTTPONLY-CSRF",
                            ID,
                            "Double-submit CSRF cookie intentionally omits HttpOnly",
                            Severity.INFO,
                            Confidence.HIGH,
                            CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:N/A:N"),
                            url,
                            Sanitizer.sanitizeEvidence("Cookie: " + safeName + " (known double-submit CSRF cookie)"),
                            "Cookie '" + safeName + "' matches a well-known double-submit CSRF token cookie name. "
                                    + "Frameworks (such as Laravel and Angular) intentionally leave double-submit CSRF "
                                    + "cookies readable by JavaScript so client code can echo the token in a request "
                                    + "header. Informational only: session, authentication, and all other cookies MUST "
                                    + "still set HttpOnly.",
                            "No HttpOnly change is typically required for a pure double-submit CSRF cookie carrying "
                                    + "no session or auth privilege. Verify that session/auth cookies still set HttpOnly, "
                                    + "and ensure this CSRF cookie still sets Secure (on HTTPS) and SameSite.",
                            List.of(),
                            List.of()
                    ));
                } else {
                    findings.add(new Finding(
                            "CK-NO-HTTPONLY",
                            ID,
                            "Cookie missing HttpOnly attribute",
                            Severity.LOW,
                            Confidence.HIGH,
                            CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"),
                            url,
                            evidence,
                            "Cookie '" + safeName + "' is readable by client-side JavaScript via document.cookie.",
                            "Add the HttpOnly attribute unless client-side scripts legitimately require access.",
                            List.of("CWE-1004"),
                            List.of("https://cwe.mitre.org/data/definitions/1004.html")
                    ));
                }
            }

            if (isHttps && !hasSecure) {
                findings.add(new Finding(
                        "CK-NO-SECURE",
                        ID,
                        "Cookie on HTTPS response missing Secure attribute",
                        Severity.MEDIUM,
                        Confidence.HIGH,
                        CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N"),
                        url,
                        evidence,
                        "Cookie '" + safeName + "' set over HTTPS lacks the Secure attribute and may be transmitted "
                                + "in plaintext on an accidental HTTP request.",
                        "Add the Secure attribute to all cookies issued by HTTPS applications.",
                        List.of("CWE-614"),
                        List.of("https://cwe.mitre.org/data/definitions/614.html")
                ));
            }

            if (!isHttps && (hasSecure || cookie.name().startsWith("__Secure-") || cookie.name().startsWith("__Host-"))) {
                List<String> indicators = new ArrayList<>();
                if (hasSecure) {
                    indicators.add("Secure attribute");
                }
                if (cookie.name().startsWith("__Secure-")) {
                    indicators.add("__Secure- prefix");
                }
                if (cookie.name().startsWith("__Host-")) {
                    indicators.add("__Host- prefix");
                }
                findings.add(new Finding(
                        "CK-INSECURE-ORIGIN-SECURE-COOKIE",
                        ID,
                        "Secure or prefix-restricted cookie issued over plaintext HTTP",
                        Severity.INFO,
                        Confidence.HIGH,
                        CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:N"),
                        url,
                        Sanitizer.sanitizeEvidence("Cookie: " + safeName + " (" + String.join(", ", indicators) + " over HTTP)"),
                        "Cookie '" + safeName + "' declares " + String.join(", ", indicators)
                                + " on a plaintext http:// response. Per RFC 6265bis, browsers reject or mis-scope "
                                + "Secure and prefix-restricted cookies received from insecure origins (informational "
                                + "severity because modern browsers refuse to store them over non-TLS origins).",
                        "Serve endpoints that issue Secure, __Secure-, or __Host- cookies exclusively over HTTPS "
                                + "(and verify reverse-proxy TLS termination if seen in staging/local testing).",
                        List.of("CWE-614", "CWE-1275"),
                        List.of(
                                "https://cwe.mitre.org/data/definitions/614.html",
                                "https://cwe.mitre.org/data/definitions/1275.html"
                        )
                ));
            }

            if (sameSite == null || sameSite.isBlank()) {
                findings.add(new Finding(
                        "CK-NO-SAMESITE",
                        ID,
                        "Cookie missing SameSite attribute",
                        Severity.LOW,
                        Confidence.HIGH,
                        CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"),
                        url,
                        evidence,
                        "Cookie '" + safeName + "' does not explicitly declare SameSite (Lax, Strict, or None).",
                        "Explicitly set SameSite=Lax or SameSite=Strict (or SameSite=None; Secure if cross-site use is required).",
                        List.of("CWE-1275"),
                        List.of("https://cwe.mitre.org/data/definitions/1275.html")
                ));
            } else if ("none".equalsIgnoreCase(sameSite) && !hasSecure) {
                findings.add(new Finding(
                        "CK-SAMESITE-NONE-INSECURE",
                        ID,
                        "Cookie sets SameSite=None without Secure attribute",
                        Severity.MEDIUM,
                        Confidence.HIGH,
                        CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N"),
                        url,
                        Sanitizer.sanitizeEvidence("Cookie: " + safeName + " (SameSite=None without Secure)"),
                        "SameSite=None cookies require the Secure attribute; browsers reject or mishandle insecure cross-site cookies.",
                        "Add the Secure attribute alongside SameSite=None, or switch to SameSite=Lax/Strict.",
                        List.of("CWE-614", "CWE-1275"),
                        List.of(
                                "https://cwe.mitre.org/data/definitions/614.html",
                                "https://cwe.mitre.org/data/definitions/1275.html"
                        )
                ));
            } else if (!"lax".equalsIgnoreCase(sameSite)
                    && !"strict".equalsIgnoreCase(sameSite)
                    && !"none".equalsIgnoreCase(sameSite)) {
                findings.add(new Finding(
                        "CK-INVALID-SAMESITE",
                        ID,
                        "Cookie sets unrecognized SameSite attribute value",
                        Severity.LOW,
                        Confidence.HIGH,
                        CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N"),
                        url,
                        Sanitizer.sanitizeEvidence("Cookie: " + safeName + " (unrecognized SameSite value)"),
                        "Cookie '" + safeName + "' declares a SameSite value outside Strict, Lax, or None; browsers "
                                + "ignore invalid values and apply browser-specific defaults.",
                        "Set SameSite explicitly to Lax, Strict, or None (with Secure).",
                        List.of("CWE-1275"),
                        List.of("https://cwe.mitre.org/data/definitions/1275.html")
                ));
            }

            // RFC 6265bis prefixes are case-sensitive.
            if (cookie.name().startsWith("__Secure-") && !hasSecure) {
                findings.add(new Finding(
                        "CK-PREFIX-SECURE-VIOLATION",
                        ID,
                        "Cookie uses __Secure- prefix without Secure attribute",
                        Severity.MEDIUM,
                        Confidence.HIGH,
                        CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N"),
                        url,
                        Sanitizer.sanitizeEvidence("Cookie: " + safeName + " (missing Secure)"),
                        "Per RFC 6265bis, cookies prefixed with '__Secure-' must carry the Secure attribute.",
                        "Add the Secure attribute and ensure the cookie is served over HTTPS.",
                        List.of("CWE-614"),
                        List.of("https://cwe.mitre.org/data/definitions/614.html")
                ));
            }

            if (cookie.name().startsWith("__Host-")) {
                List<String> violations = new ArrayList<>();
                if (!hasSecure) {
                    violations.add("missing Secure");
                }
                if (hasDomain) {
                    violations.add("Domain attribute present");
                }
                if (!"/".equals(path)) {
                    violations.add("Path is not '/'");
                }
                if (!violations.isEmpty()) {
                    findings.add(new Finding(
                            "CK-PREFIX-HOST-VIOLATION",
                            ID,
                            "Cookie violates RFC 6265bis __Host- prefix contract",
                            Severity.MEDIUM,
                            Confidence.HIGH,
                            CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N"),
                            url,
                            Sanitizer.sanitizeEvidence("Cookie: " + safeName + " (" + String.join(", ", violations) + ")"),
                            "Per RFC 6265bis, '__Host-' cookies must include Secure, omit Domain, and set Path=/.",
                            "Update cookie attributes to include Secure, remove Domain, and set Path=/.",
                            List.of("CWE-614", "CWE-1275"),
                            List.of(
                                    "https://cwe.mitre.org/data/definitions/614.html",
                                    "https://cwe.mitre.org/data/definitions/1275.html"
                            )
                    ));
                }
            }

            if (hasDomain && isBroaderParentDomain(domainAttr, response.finalUri().getHost())) {
                String normalizedHost = normalizeDomainForCompare(response.finalUri().getHost());
                String safeDomain = Sanitizer.sanitizeEvidence(domainAttr);
                Severity domainSev = isCsrfCookie ? Severity.INFO : Severity.LOW;
                String domainVector = isCsrfCookie
                        ? "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:N/A:N"
                        : "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N";
                findings.add(new Finding(
                        "CK-BROAD-DOMAIN",
                        ID,
                        isCsrfCookie
                                ? "CSRF cookie uses broad parent Domain scope"
                                : "Cookie uses overly broad parent Domain scope",
                        domainSev,
                        Confidence.HIGH,
                        CvssV31Calculator.assess(domainVector),
                        url,
                        Sanitizer.sanitizeEvidence("Cookie: " + safeName
                                + " (Domain=" + safeDomain + " broader than " + normalizedHost + ")"),
                        "Cookie '" + safeName + "' sets Domain='" + safeDomain
                                + "', which is a strict parent domain of '" + normalizedHost
                                + "'. This exposes the cookie to all sibling subdomains under that parent domain, "
                                + "expanding cookie-tossing and subdomain-compromise blast radius.",
                        "Omit the Domain attribute so the browser scopes the cookie strictly to the issuing host "
                                + "(host-only cookie), unless cross-subdomain sharing is explicitly required.",
                        List.of(),
                        List.of()
                ));
            }
        }
        return findings;
    }

    static ParsedCookie parseSetCookie(String rawHeader) {
        String bounded = rawHeader.length() > 4096 ? rawHeader.substring(0, 4096) : rawHeader;
        List<String> parts = splitAttributes(bounded);
        if (parts.isEmpty()) {
            return null;
        }
        String nameValue = parts.getFirst().trim();
        int eq = nameValue.indexOf('=');
        if (eq <= 0) {
            return null;
        }
        // Explicitly discard the cookie value (everything after '=') so secrets are never stored.
        String name = nameValue.substring(0, eq).trim();
        Map<String, String> attrs = new LinkedHashMap<>();
        for (int i = 1; i < parts.size(); i++) {
            String segment = parts.get(i).trim();
            if (segment.isEmpty()) {
                continue;
            }
            int attrEq = segment.indexOf('=');
            if (attrEq < 0) {
                attrs.put(segment.toLowerCase(Locale.ROOT), "");
            } else {
                String attrName = segment.substring(0, attrEq).trim().toLowerCase(Locale.ROOT);
                String attrValue = unquote(segment.substring(attrEq + 1).trim());
                attrs.put(attrName, attrValue);
            }
        }
        return new ParsedCookie(name, attrs);
    }

    private static List<String> splitAttributes(String value) {
        // Per RFC 6265bis, ';' always delimits Set-Cookie attributes even if a cookie value contains '"'.
        String[] rawParts = value.split(";", -1);
        List<String> parts = new ArrayList<>(rawParts.length);
        for (String part : rawParts) {
            parts.add(part);
        }
        return parts;
    }

    public static boolean isDoubleSubmitCsrfCookie(String cookieName) {
        if (cookieName == null || cookieName.isBlank()) {
            return false;
        }
        String base = cookieName;
        // RFC 6265bis prefixes are case-sensitive; strip at most one prefix.
        if (base.startsWith("__Host-")) {
            base = base.substring("__Host-".length());
        } else if (base.startsWith("__Secure-")) {
            base = base.substring("__Secure-".length());
        }
        return CSRF_COOKIE_NAMES.contains(base.toLowerCase(Locale.ROOT));
    }

    public static boolean hasNonCsrfSetCookie(List<String> setCookieHeaders) {
        if (setCookieHeaders == null || setCookieHeaders.isEmpty()) {
            return false;
        }
        for (String raw : setCookieHeaders) {
            if (raw == null || raw.isBlank()) {
                continue;
            }
            ParsedCookie parsed = parseSetCookie(raw);
            if (parsed != null && !parsed.name().isBlank() && !isDoubleSubmitCsrfCookie(parsed.name())) {
                return true;
            }
        }
        return false;
    }

    private static boolean isBroaderParentDomain(String rawDomain, String rawResponseHost) {
        if (rawDomain == null || rawDomain.isBlank() || rawResponseHost == null || rawResponseHost.isBlank()) {
            return false;
        }
        if (Sanitizer.containsControlChars(rawDomain) || rawDomain.chars().anyMatch(Character::isWhitespace)) {
            return false;
        }
        String domain = normalizeDomainForCompare(rawDomain);
        String host = normalizeDomainForCompare(rawResponseHost);
        if (domain.isEmpty() || host.isEmpty() || domain.indexOf('.') < 0) {
            return false;
        }
        // Skip IP literals cleanly.
        if (host.indexOf(':') >= 0 || isIpv4Literal(host) || isIpv4Literal(domain)) {
            return false;
        }
        if (domain.equals(host)) {
            return false;
        }
        return host.length() > domain.length() && host.endsWith("." + domain);
    }

    private static String normalizeDomainForCompare(String raw) {
        String s = raw.trim().toLowerCase(Locale.ROOT);
        while (s.startsWith(".")) {
            s = s.substring(1);
        }
        while (s.endsWith(".")) {
            s = s.substring(0, s.length() - 1);
        }
        try {
            return ScopeValidator.normalizeHost(s);
        } catch (RuntimeException ex) {
            return "";
        }
    }

    private static boolean isIpv4Literal(String host) {
        for (int i = 0; i < host.length(); i++) {
            char c = host.charAt(i);
            if (!((c >= '0' && c <= '9') || c == '.')) {
                return false;
            }
        }
        return !host.isEmpty();
    }

    private static String unquote(String value) {
        if (value.length() >= 2 && value.startsWith("\"") && value.endsWith("\"")) {
            return value.substring(1, value.length() - 1).trim();
        }
        return value;
    }

    record ParsedCookie(String name, Map<String, String> attributes) {
        boolean hasFlag(String flag) {
            return attributes.containsKey(flag.toLowerCase(Locale.ROOT));
        }
    }
}
