package com.wireprism.modules;

import com.wireprism.config.Sanitizer;
import com.wireprism.engine.SiteCrawler;
import com.wireprism.model.Confidence;
import com.wireprism.model.CvssV31Calculator;
import com.wireprism.model.Finding;
import com.wireprism.model.HttpResponse;
import com.wireprism.model.Severity;
import com.wireprism.model.TargetEndpoint;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Passive HTTP security header policy auditor covering HSTS (HTTPS only), enforcing vs.
 * report-only CSP, X-Content-Type-Options, clickjacking protection, Referrer-Policy, and
 * Permissions-Policy.
 */
public final class SecurityHeadersAuditor implements VulnerabilityModule {
    public static final String ID = "headers";
    private static final long MIN_HSTS_MAX_AGE = 15_768_000L; // 180 days

    private static final Pattern HSTS_MAX_AGE = Pattern.compile("(?i)(?:^|;)\\s*max-age\\s*=\\s*([^;\\s]+)");
    private static final Pattern HSTS_INCLUDE_SUBDOMAINS = Pattern.compile("(?i)(?:^|;)\\s*includesubdomains\\s*(?:;|$)");

    private static final Set<String> WILDCARD_CHECKED_DIRECTIVES = Set.of(
            "default-src",
            "script-src",
            "script-src-elem",
            "object-src",
            "base-uri",
            "frame-ancestors",
            "connect-src",
            "img-src"
    );

    @Override
    public String id() {
        return ID;
    }

    @Override
    public String name() {
        return "HTTP Security Headers Auditor";
    }

    @Override
    public String description() {
        return "Passive audit of HSTS, enforcing vs report-only CSP, X-Content-Type-Options, "
                + "clickjacking defenses, Referrer-Policy, and Permissions-Policy.";
    }

    @Override
    public List<Finding> scan(TargetEndpoint target, HttpResponse response) {
        List<Finding> findings = new ArrayList<>();
        String url = target.sanitizedUrl();
        boolean isHttps = "https".equalsIgnoreCase(response.finalUri().getScheme());
        boolean isHtml = Sanitizer.isHtmlContentType(response.contentType());
        Optional<String> platform = PlatformDetector.detect(response);
        String platformHint = PlatformDetector.headerRemediationHint(platform).map(h -> " " + h).orElse("");
        HtmlMetaExtractor.MetaTags metaTags = isHtml
                ? HtmlMetaExtractor.extract(response)
                : new HtmlMetaExtractor.MetaTags(List.of(), List.of());

        auditHsts(url, isHttps, response, platformHint, findings);
        List<Map<String, List<String>>> enforcingPolicies = auditCsp(url, isHtml, response, metaTags, platformHint, findings);
        auditXContentTypeOptions(url, response, platformHint, findings);
        if (isHtml) {
            auditClickjacking(url, response, enforcingPolicies, platformHint, findings);
        }
        auditReferrerPolicy(url, response, metaTags, platformHint, findings);
        auditPresenceInfo(url, response, "permissions-policy", "HDR-PERMISSIONS-POLICY-MISSING",
                "Missing Permissions-Policy header",
                "No Permissions-Policy header was returned. Explicitly restricting unused browser features "
                        + "(camera, microphone, geolocation) strengthens defense in depth.",
                "Configure a least-privilege Permissions-Policy header disabling unused browser APIs." + platformHint,
                findings);
        if (isHtml) {
            auditPresenceInfo(url, response, "cross-origin-opener-policy", "HDR-COOP-MISSING",
                    "Missing Cross-Origin-Opener-Policy (COOP) header",
                    "No Cross-Origin-Opener-Policy header was returned on this HTML response. Setting COOP isolates "
                            + "the browsing context group from cross-origin popups/windows (defense in depth).",
                    "Consider setting Cross-Origin-Opener-Policy: same-origin (or same-origin-allow-popups if OAuth/popups are required)."
                            + platformHint,
                    findings);
            auditPresenceInfo(url, response, "cross-origin-embedder-policy", "HDR-COEP-MISSING",
                    "Missing Cross-Origin-Embedder-Policy (COEP) header",
                    "No Cross-Origin-Embedder-Policy header was returned on this HTML response. COEP helps enable "
                            + "cross-origin isolation; verify third-party embeds set compatible CORP/CORS headers before enforcing.",
                    "Consider setting Cross-Origin-Embedder-Policy: require-corp (or credentialless) where compatible."
                            + platformHint,
                    findings);
            auditPresenceInfo(url, response, "cross-origin-resource-policy", "HDR-CORP-MISSING",
                    "Missing Cross-Origin-Resource-Policy (CORP) header",
                    "No Cross-Origin-Resource-Policy header was returned on this HTML response. Setting CORP restricts "
                            + "cross-origin no-cors reads as defense in depth.",
                    "Consider setting Cross-Origin-Resource-Policy: same-origin (or same-site) for non-public HTML responses."
                            + platformHint,
                    findings);
        }
        auditSensitiveCacheControl(url, response, platformHint, findings);

        return findings;
    }

    private void auditHsts(
            String url,
            boolean isHttps,
            HttpResponse response,
            String platformHint,
            List<Finding> findings
    ) {
        if (!isHttps) {
            return;
        }
        List<String> hstsHeaders = response.headers("strict-transport-security").stream()
                .filter(v -> v != null && !v.isBlank())
                .toList();
        if (hstsHeaders.isEmpty()) {
            findings.add(new Finding(
                    "HDR-HSTS-MISSING",
                    ID,
                    "Missing Strict-Transport-Security (HSTS) header",
                    Severity.LOW,
                    Confidence.HIGH,
                    CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"),
                    url,
                    "Header Strict-Transport-Security is absent on HTTPS response",
                    "Without HSTS, browsers may attempt initial plaintext HTTP connections that can be downgraded "
                            + "on untrusted networks before redirecting to HTTPS.",
                    "Return Strict-Transport-Security: max-age=31536000; includeSubDomains over HTTPS after "
                            + "confirming all covered hosts support TLS." + platformHint,
                    List.of("CWE-319"),
                    List.of("https://cwe.mitre.org/data/definitions/319.html")
            ));
            return;
        }

        if (hstsHeaders.size() > 1) {
            findings.add(new Finding(
                    "HDR-HSTS-WEAK",
                    ID,
                    "Multiple Strict-Transport-Security headers returned",
                    Severity.LOW,
                    Confidence.HIGH,
                    CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"),
                    url,
                    Sanitizer.sanitizeEvidence("Strict-Transport-Security (count=" + hstsHeaders.size() + "): "
                            + String.join(" | ", hstsHeaders)),
                    "Multiple Strict-Transport-Security header fields were returned. Per RFC 6797, user agents "
                            + "process only the first valid field and duplicate/conflicting headers weaken or obscure HSTS policy.",
                    "Consolidate into a single Strict-Transport-Security header with max-age>=15768000 and includeSubDomains.",
                    List.of("CWE-319"),
                    List.of("https://cwe.mitre.org/data/definitions/319.html")
            ));
        }

        String primaryRaw = hstsHeaders.getFirst();
        String primaryBounded = primaryRaw.length() > 512 ? primaryRaw.substring(0, 512) : primaryRaw;
        boolean foundAnyMaxAge = false;
        boolean reportedShortMaxAge = false;
        boolean reportedInvalidMaxAge = false;

        for (String raw : hstsHeaders) {
            String bounded = raw.length() > 512 ? raw.substring(0, 512) : raw;
            Matcher maxAgeMatcher = HSTS_MAX_AGE.matcher(bounded);
            List<String> rawTokens = new ArrayList<>();
            while (maxAgeMatcher.find()) {
                rawTokens.add(maxAgeMatcher.group(1).trim());
            }
            if (rawTokens.isEmpty()) {
                if (!foundAnyMaxAge && raw.equals(primaryRaw)) {
                    findings.add(new Finding(
                            "HDR-HSTS-WEAK",
                            ID,
                            "HSTS header missing valid max-age directive",
                            Severity.LOW,
                            Confidence.HIGH,
                            CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"),
                            url,
                            Sanitizer.sanitizeEvidence("Strict-Transport-Security: " + bounded),
                            "The Strict-Transport-Security header does not contain a parseable numeric max-age directive, "
                                    + "so browsers will ignore HSTS enforcement.",
                            "Set Strict-Transport-Security with a numeric max-age of at least 15768000 (180 days), "
                                    + "ideally 31536000 (1 year).",
                            List.of("CWE-319"),
                            List.of("https://cwe.mitre.org/data/definitions/319.html")
                    ));
                    return;
                }
                continue;
            }
            foundAnyMaxAge = true;

            if (rawTokens.size() > 1) {
                findings.add(new Finding(
                        "HDR-HSTS-WEAK",
                        ID,
                        "HSTS header contains duplicate or conflicting max-age directives",
                        Severity.LOW,
                        Confidence.HIGH,
                        CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"),
                        url,
                        Sanitizer.sanitizeEvidence("Strict-Transport-Security: " + bounded),
                        "Multiple max-age directives appeared within a single Strict-Transport-Security header, "
                                + "which is invalid per RFC 6797 and may disable or misconfigure HSTS enforcement.",
                        "Emit exactly one numeric max-age directive of at least 15768000 seconds.",
                        List.of("CWE-319"),
                        List.of("https://cwe.mitre.org/data/definitions/319.html")
                ));
            }

            for (String token : rawTokens) {
                String maxAgeToken = token;
                if (maxAgeToken.length() >= 2 && maxAgeToken.startsWith("\"") && maxAgeToken.endsWith("\"")) {
                    maxAgeToken = maxAgeToken.substring(1, maxAgeToken.length() - 1);
                }
                long maxAge;
                try {
                    if (!maxAgeToken.chars().allMatch(c -> c >= '0' && c <= '9')) {
                        throw new NumberFormatException("Non-numeric max-age");
                    }
                    maxAge = Long.parseLong(maxAgeToken);
                } catch (NumberFormatException ex) {
                    if (!reportedInvalidMaxAge) {
                        reportedInvalidMaxAge = true;
                        findings.add(new Finding(
                                "HDR-HSTS-WEAK",
                                ID,
                                "HSTS header uses non-numeric max-age value",
                                Severity.LOW,
                                Confidence.HIGH,
                                CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"),
                                url,
                                Sanitizer.sanitizeEvidence("Strict-Transport-Security: " + bounded),
                                "The HSTS max-age value could not be parsed as a non-negative integer, preventing enforcement.",
                                "Specify a numeric max-age value of at least 15768000 seconds.",
                                List.of("CWE-319"),
                                List.of("https://cwe.mitre.org/data/definitions/319.html")
                        ));
                    }
                    continue;
                }

                if (maxAge < MIN_HSTS_MAX_AGE && !reportedShortMaxAge) {
                    reportedShortMaxAge = true;
                    findings.add(new Finding(
                            "HDR-HSTS-WEAK",
                            ID,
                            "HSTS max-age is shorter than recommended 180-day baseline",
                            Severity.LOW,
                            Confidence.HIGH,
                            CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"),
                            url,
                            Sanitizer.sanitizeEvidence("Strict-Transport-Security: " + bounded),
                            "The HSTS max-age (" + maxAge + "s) is below the 15768000s (180-day) minimum baseline.",
                            "Increase max-age to at least 15768000 seconds (commonly 31536000 seconds).",
                            List.of("CWE-319"),
                            List.of("https://cwe.mitre.org/data/definitions/319.html")
                    ));
                }
            }
        }

        if (!HSTS_INCLUDE_SUBDOMAINS.matcher(primaryBounded).find()) {
            findings.add(new Finding(
                    "HDR-HSTS-NO-SUBDOMAINS",
                    ID,
                    "HSTS header omits includeSubDomains directive",
                    Severity.INFO,
                    Confidence.HIGH,
                    CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:N/A:N"),
                    url,
                    Sanitizer.sanitizeEvidence("Strict-Transport-Security: " + primaryBounded),
                    "HSTS is configured without includeSubDomains. Adding it prevents downgrade attacks against "
                            + "subdomains and is required if preload submission is desired.",
                    "After verifying all subdomains serve valid HTTPS, append '; includeSubDomains'.",
                    List.of(),
                    List.of()
            ));
        }
    }

    private List<Map<String, List<String>>> auditCsp(
            String url,
            boolean isHtml,
            HttpResponse response,
            HtmlMetaExtractor.MetaTags metaTags,
            String platformHint,
            List<Finding> findings
    ) {
        List<String> enforcingHeaders = response.headers("content-security-policy");
        List<String> reportOnlyHeaders = response.headers("content-security-policy-report-only");
        List<Map<String, List<String>>> enforcingPolicies = CspParser.parsePolicies(enforcingHeaders);
        boolean hasReportOnly = reportOnlyHeaders.stream().anyMatch(h -> !h.isBlank());

        if (enforcingPolicies.isEmpty()) {
            if (hasReportOnly) {
                findings.add(new Finding(
                        "HDR-CSP-REPORT-ONLY",
                        ID,
                        "Content-Security-Policy is Report-Only (not enforcing)",
                        Severity.INFO,
                        Confidence.HIGH,
                        CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:N/A:N"),
                        url,
                        "Content-Security-Policy-Report-Only present without enforcing Content-Security-Policy",
                        "Report-Only CSP logs violations without blocking disallowed resource loads or script execution. "
                                + "It must not be counted as an active enforcing control.",
                        "Once violation reports are triaged, deploy the validated policy using the enforcing "
                                + "Content-Security-Policy header." + platformHint,
                        List.of("CWE-693"),
                        List.of("https://cwe.mitre.org/data/definitions/693.html")
                ));
            }
            if (isHtml) {
                List<Map<String, List<String>>> metaPolicies = CspParser.parsePolicies(metaTags.cspPolicies());
                if (!metaPolicies.isEmpty()) {
                    findings.add(new Finding(
                            "HDR-CSP-META-ONLY",
                            ID,
                            "Content-Security-Policy defined via HTML <meta> tag only (no HTTP header)",
                            Severity.LOW,
                            Confidence.HIGH,
                            CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N"),
                            url,
                            Sanitizer.sanitizeEvidence("<meta http-equiv=\"Content-Security-Policy\" content=\""
                                    + String.join(" , ", metaTags.cspPolicies()) + "\">"),
                            "A <meta http-equiv=\"Content-Security-Policy\"> tag provides partial resource and script "
                                    + "control, but browsers ignore frame-ancestors, report-uri, and sandbox directives "
                                    + "in <meta> CSP policies, and it does not protect against clickjacking or apply "
                                    + "to resources parsed before the tag.",
                            "Deliver the enforcing policy via the HTTP Content-Security-Policy response header "
                                    + "(using 'self' or SHA-256/384/512 hashes for static sites, or per-response nonces "
                                    + "for dynamically rendered server apps) including frame-ancestors 'none' or 'self'."
                                    + platformHint,
                            List.of("CWE-693"),
                            List.of("https://cwe.mitre.org/data/definitions/693.html")
                    ));
                } else {
                    findings.add(new Finding(
                            "HDR-CSP-MISSING",
                            ID,
                            "Missing enforcing Content-Security-Policy header on HTML response",
                            Severity.MEDIUM,
                            Confidence.HIGH,
                            CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N"),
                            url,
                            "Header Content-Security-Policy is absent on " + Sanitizer.extractMediaType(response.contentType()),
                            "HTML documents without an enforcing CSP lack a key browser defense-in-depth layer against "
                                    + "unintended script execution, data exfiltration, and UI redressing.",
                            "Define and enforce a strict Content-Security-Policy header with default-src 'self', "
                                    + "object-src 'none', and frame-ancestors 'none' or 'self'. For static sites, "
                                    + "use 'self' or SHA-256/384/512 hashes for scripts; for dynamically rendered server "
                                    + "apps, use per-response nonces." + platformHint,
                            List.of("CWE-693"),
                            List.of("https://cwe.mitre.org/data/definitions/693.html")
                    ));
                }
            }
            return enforcingPolicies;
        }

        // Check whether an enforcing HTML CSP omits all script-execution directives (e.g., frame-ancestors only).
        if (isHtml) {
            boolean hasScriptPolicy = enforcingPolicies.stream()
                    .anyMatch(p -> CspParser.resolveScriptDirective(p).isPresent());
            if (!hasScriptPolicy) {
                List<String> presentDirectives = enforcingPolicies.stream()
                        .flatMap(p -> p.keySet().stream())
                        .distinct()
                        .toList();
                findings.add(new Finding(
                        "HDR-CSP-MISSING-SCRIPT-POLICY",
                        ID,
                        "Enforcing CSP omits script-execution directive (default-src/script-src)",
                        Severity.MEDIUM,
                        Confidence.HIGH,
                        CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N"),
                        url,
                        Sanitizer.sanitizeEvidence("Enforcing CSP directives present: " + String.join(", ", presentDirectives)),
                        "The enforcing Content-Security-Policy header does not define default-src, script-src, or "
                                + "script-src-elem (for example, a clickjacking-only frame-ancestors policy), leaving "
                                + "script execution unrestricted.",
                        "Add a strict script-src (with nonces or hashes) and default-src 'self' alongside directives "
                                + "such as frame-ancestors and object-src 'none'.",
                        List.of("CWE-693"),
                        List.of("https://cwe.mitre.org/data/definitions/693.html")
                ));
            }
        }

        // Flag bare wildcard '*' sources in enforcing directives.
        for (Map<String, List<String>> policy : enforcingPolicies) {
            for (Map.Entry<String, List<String>> directive : policy.entrySet()) {
                String name = directive.getKey();
                if (!WILDCARD_CHECKED_DIRECTIVES.contains(name)) {
                    continue;
                }
                if (directive.getValue().contains("*")) {
                    Severity sev = ("default-src".equals(name) || "script-src".equals(name)
                            || "script-src-elem".equals(name) || "object-src".equals(name)
                            || "frame-ancestors".equals(name)) ? Severity.MEDIUM : Severity.LOW;
                    String vector = sev == Severity.MEDIUM
                            ? "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N"
                            : "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N";
                    findings.add(new Finding(
                            "HDR-CSP-WILDCARD-" + name.toUpperCase(Locale.ROOT),
                            ID,
                            "Enforcing CSP directive contains wildcard '*': " + name,
                            sev,
                            Confidence.HIGH,
                            CvssV31Calculator.assess(vector),
                            url,
                            Sanitizer.sanitizeEvidence("CSP directive: " + name + " " + String.join(" ", directive.getValue())),
                            "A bare wildcard '*' in enforcing directive '" + name + "' overly broadens allowed origins "
                                    + "and weakens CSP containment.",
                            "Replace '*' in '" + name + "' with explicit trusted origins, 'self', 'none', or nonce/hash sources.",
                            List.of("CWE-693"),
                            List.of("https://cwe.mitre.org/data/definitions/693.html")
                    ));
                }
            }
        }
        return enforcingPolicies;
    }

    private void auditXContentTypeOptions(
            String url,
            HttpResponse response,
            String platformHint,
            List<Finding> findings
    ) {
        List<String> values = response.headers("x-content-type-options");
        if (values.isEmpty()) {
            findings.add(new Finding(
                    "HDR-XCTO-MISSING",
                    ID,
                    "Missing X-Content-Type-Options: nosniff header",
                    Severity.LOW,
                    Confidence.HIGH,
                    CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N"),
                    url,
                    "Header X-Content-Type-Options is absent",
                    "Without X-Content-Type-Options: nosniff, browsers may MIME-sniff responses into executable types.",
                    "Set X-Content-Type-Options: nosniff on all HTTP responses." + platformHint,
                    List.of("CWE-693"),
                    List.of("https://cwe.mitre.org/data/definitions/693.html")
            ));
            return;
        }

        boolean validNosniff = true;
        for (String header : values) {
            for (String token : header.split(",", -1)) {
                if (!"nosniff".equals(token.trim().toLowerCase(Locale.ROOT))) {
                    validNosniff = false;
                    break;
                }
            }
        }
        if (!validNosniff) {
            findings.add(new Finding(
                    "HDR-XCTO-INVALID",
                    ID,
                    "Invalid X-Content-Type-Options header value",
                    Severity.LOW,
                    Confidence.HIGH,
                    CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N"),
                    url,
                    Sanitizer.sanitizeEvidence("X-Content-Type-Options: " + String.join(", ", values)),
                    "Only the exact token 'nosniff' disables browser MIME-type sniffing reliably.",
                    "Replace header value with exactly: X-Content-Type-Options: nosniff.",
                    List.of("CWE-693"),
                    List.of("https://cwe.mitre.org/data/definitions/693.html")
            ));
        }
    }

    private void auditClickjacking(
            String url,
            HttpResponse response,
            List<Map<String, List<String>>> enforcingPolicies,
            String platformHint,
            List<Finding> findings
    ) {
        boolean protectedByFrameAncestors = false;
        for (Map<String, List<String>> policy : enforcingPolicies) {
            List<String> fa = policy.get("frame-ancestors");
            if (fa != null && !fa.isEmpty() && !fa.contains("*")) {
                protectedByFrameAncestors = true;
                break;
            }
        }
        if (protectedByFrameAncestors) {
            return;
        }

        List<String> xfoValues = response.headers("x-frame-options").stream()
                .filter(v -> v != null && !v.isBlank())
                .map(String::trim)
                .toList();
        if (!xfoValues.isEmpty()) {
            boolean allValid = true;
            String obsoleteHeader = null;
            List<String> invalidHeaders = new ArrayList<>();
            for (String rawXfo : xfoValues) {
                String upper = rawXfo.toUpperCase(Locale.ROOT);
                if ("DENY".equals(upper) || "SAMEORIGIN".equals(upper)) {
                    continue;
                }
                allValid = false;
                if (upper.startsWith("ALLOW-FROM")) {
                    if (obsoleteHeader == null) {
                        obsoleteHeader = rawXfo;
                    }
                } else {
                    invalidHeaders.add(rawXfo);
                }
            }
            if (allValid) {
                return;
            }
            if (obsoleteHeader != null) {
                findings.add(new Finding(
                        "HDR-XFO-OBSOLETE",
                        ID,
                        "Obsolete X-Frame-Options ALLOW-FROM directive",
                        Severity.LOW,
                        Confidence.HIGH,
                        CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N"),
                        url,
                        Sanitizer.sanitizeEvidence("X-Frame-Options: " + String.join(", ", xfoValues)),
                        "ALLOW-FROM is obsolete and ignored by modern browsers, leaving framing restrictions ineffective.",
                        "Use enforcing CSP frame-ancestors to declare allowed embedding origins.",
                        List.of("CWE-1021"),
                        List.of("https://cwe.mitre.org/data/definitions/1021.html")
                ));
                if (invalidHeaders.isEmpty()) {
                    return;
                }
            }
        }

        String evidence = xfoValues.isEmpty()
                ? "Neither X-Frame-Options (DENY/SAMEORIGIN) nor enforcing CSP frame-ancestors is configured"
                : Sanitizer.sanitizeEvidence("X-Frame-Options: " + String.join(", ", xfoValues));
        findings.add(new Finding(
                "HDR-CLICKJACKING-MISSING",
                ID,
                "Missing clickjacking protection on HTML response",
                Severity.MEDIUM,
                Confidence.HIGH,
                CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N"),
                url,
                evidence,
                "Without CSP frame-ancestors or X-Frame-Options (DENY/SAMEORIGIN), the page may be framed by "
                        + "untrusted origins for clickjacking/UI redressing.",
                "Add enforcing CSP frame-ancestors 'none' (or 'self'/explicit origins) and optionally X-Frame-Options: DENY."
                        + platformHint,
                List.of("CWE-1021"),
                List.of("https://cwe.mitre.org/data/definitions/1021.html")
        ));
    }

    private void auditReferrerPolicy(
            String url,
            HttpResponse response,
            HtmlMetaExtractor.MetaTags metaTags,
            String platformHint,
            List<Finding> findings
    ) {
        if (response.firstHeader("referrer-policy").filter(v -> !v.isBlank()).isPresent()) {
            return;
        }
        Optional<String> metaReferrer = metaTags.firstValidReferrerPolicy();
        if (metaReferrer.isPresent()) {
            findings.add(new Finding(
                    "HDR-REFERRER-META-ONLY",
                    ID,
                    "Referrer policy set via HTML <meta> tag only (no HTTP header)",
                    Severity.INFO,
                    Confidence.HIGH,
                    CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:N/A:N"),
                    url,
                    Sanitizer.sanitizeEvidence("<meta name=\"referrer\" content=\"" + metaReferrer.get() + "\">"),
                    "A valid <meta name=\"referrer\"> tag was found, which applies to document navigation requests. "
                            + "However, the HTTP Referrer-Policy header takes precedence and covers subresources and "
                            + "redirects more reliably.",
                    "Prefer setting Referrer-Policy: strict-origin-when-cross-origin (or stricter) as an HTTP "
                            + "response header in addition to or instead of the <meta> tag." + platformHint,
                    List.of(),
                    List.of()
            ));
            return;
        }
        auditPresenceInfo(url, response, "referrer-policy", "HDR-REFERRER-POLICY-MISSING",
                "Missing Referrer-Policy header",
                "No Referrer-Policy header was returned. Adding a policy (such as strict-origin-when-cross-origin) "
                        + "reduces unintentional URL leakage to third-party origins.",
                "Set Referrer-Policy: strict-origin-when-cross-origin or a stricter policy suited to the application."
                        + platformHint,
                findings);
    }

    private void auditSensitiveCacheControl(
            String url,
            HttpResponse response,
            String platformHint,
            List<Finding> findings
    ) {
        if (!isSensitiveCacheResponse(response)) {
            return;
        }
        List<String> cacheHeaders = response.headers("cache-control");
        Set<String> directives = new LinkedHashSet<>();
        for (String header : cacheHeaders) {
            if (header == null) {
                continue;
            }
            for (String rawToken : header.split(",", -1)) {
                String token = rawToken.trim().toLowerCase(Locale.ROOT);
                int eq = token.indexOf('=');
                if (eq >= 0) {
                    token = token.substring(0, eq).trim();
                }
                if (!token.isEmpty()) {
                    directives.add(token);
                }
            }
        }
        if (directives.contains("no-store")) {
            return;
        }

        boolean partialProtection = directives.contains("private") && directives.contains("no-cache");
        Severity sev = partialProtection ? Severity.INFO : Severity.LOW;
        String vector = partialProtection
                ? "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:N/A:N"
                : "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N";
        String evidence = cacheHeaders.isEmpty()
                ? "Cache-Control is absent on auth/session response"
                : Sanitizer.sanitizeEvidence("Cache-Control: " + String.join(", ", cacheHeaders));
        String title = partialProtection
                ? "Auth/session response uses private/no-cache without no-store"
                : "Auth/session response omits Cache-Control: no-store";
        String description = partialProtection
                ? "This authentication route or Set-Cookie response sets 'private' and 'no-cache', preventing shared-proxy "
                        + "reuse without revalidation, but omits 'no-store' (allowing clients to store copies on disk or bfcache)."
                : "This authentication route or response setting a non-CSRF cookie does not include 'Cache-Control: no-store', "
                        + "risking retention of sensitive responses in browser or intermediary caches.";

        findings.add(new Finding(
                "HDR-CACHE-SENSITIVE-NOSTORE",
                ID,
                title,
                sev,
                Confidence.HIGH,
                CvssV31Calculator.assess(vector),
                url,
                evidence,
                description,
                "Set 'Cache-Control: no-store' on authentication pages, session-issuing responses, and sensitive user data."
                        + platformHint,
                List.of("CWE-524"),
                List.of("https://cwe.mitre.org/data/definitions/524.html")
        ));
    }

    public static boolean isSensitiveCacheResponse(HttpResponse response) {
        if (response == null) {
            return false;
        }
        if (CookieSecurityAuditor.hasNonCsrfSetCookie(response.headers("set-cookie"))) {
            return true;
        }
        return SiteCrawler.isAuthGatePath(response.finalUri().getRawPath());
    }

    private void auditPresenceInfo(
            String url,
            HttpResponse response,
            String headerName,
            String ruleId,
            String title,
            String description,
            String remediation,
            List<Finding> findings
    ) {
        if (response.firstHeader(headerName).filter(v -> !v.isBlank()).isEmpty()) {
            findings.add(new Finding(
                    ruleId,
                    ID,
                    title,
                    Severity.INFO,
                    Confidence.HIGH,
                    CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:N/A:N"),
                    url,
                    "Header " + headerName + " is absent",
                    description,
                    remediation,
                    List.of(),
                    List.of()
            ));
        }
    }
}
