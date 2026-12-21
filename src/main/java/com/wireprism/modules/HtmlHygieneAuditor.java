package com.wireprism.modules;

import com.wireprism.config.Sanitizer;
import com.wireprism.config.ScopeValidator;
import com.wireprism.model.Confidence;
import com.wireprism.model.CvssV31Calculator;
import com.wireprism.model.Finding;
import com.wireprism.model.HttpResponse;
import com.wireprism.model.Severity;
import com.wireprism.model.TargetEndpoint;

import java.net.URI;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Strictly passive HTML hygiene auditor reusing the single-pass linear {@link HtmlTagScanner}.
 * Checks active/passive mixed content on HTTPS responses, missing SRI on cross-origin scripts
 * and stylesheets, and {@code target="_blank"} links lacking {@code rel="noopener"}.
 */
public final class HtmlHygieneAuditor implements VulnerabilityModule {
    public static final String ID = "html-hygiene";
    private static final int MAX_SCAN_CHARS = 524_288; // 512 KiB CPU safety cap
    private static final int MAX_FINDINGS_PER_RULE = 5;

    private static final String SCRIPT_SRI_REMEDIATION =
            "Pin a SHA-256/SHA-384/SHA-512 integrity hash and crossorigin attribute on immutable third-party scripts.";
    private static final String MUTABLE_SCRIPT_NOTE =
            " Practical note: This endpoint serves mutable, auto-updating code without version pinning, so static"
                    + " integrity hashes break when the vendor updates it. Prefer strict CSP (nonce or origin allowlist),"
                    + " self-hosting/server-side tagging, or a pinned versioned alternative.";
    private static final String STYLE_SRI_REMEDIATION =
            "Consider pinning a SHA-384 integrity hash and crossorigin attribute on immutable third-party stylesheets.";
    private static final String VARIANT_STYLE_NOTE =
            " Practical note: This endpoint returns CSS that varies by User-Agent, so static SRI hashes break across"
                    + " browsers. Prefer self-hosted fonts or strict CSP (style-src/font-src).";

    private record EndpointPrefix(String domain, String pathPrefix) {
    }

    private static final List<EndpointPrefix> MUTABLE_SCRIPT_ENDPOINTS = List.of(
            new EndpointPrefix("googletagmanager.com", "/gtag/js"),
            new EndpointPrefix("googletagmanager.com", "/gtm.js"),
            new EndpointPrefix("google-analytics.com", "/analytics.js"),
            new EndpointPrefix("connect.facebook.net", "/")
    );
    private static final List<EndpointPrefix> VARIANT_STYLE_ENDPOINTS = List.of(
            new EndpointPrefix("fonts.googleapis.com", "/")
    );

    @Override
    public String id() {
        return ID;
    }

    @Override
    public String name() {
        return "Passive HTML Hygiene Auditor";
    }

    @Override
    public String description() {
        return "PASSIVE ONLY — inspects bounded HTML responses for mixed content (HTTPS), missing SRI on "
                + "cross-origin scripts/stylesheets, and target=_blank links missing rel=noopener.";
    }

    @Override
    public List<Finding> scan(TargetEndpoint target, HttpResponse response) {
        if (response == null || !Sanitizer.isHtmlContentType(response.contentType())) {
            return List.of();
        }
        String body = response.body();
        if (body == null || body.isEmpty() || response.bodyTruncated()) {
            return List.of();
        }
        if (hasNonIdentityContentEncoding(response.headers("content-encoding"))) {
            return List.of();
        }

        URI pageUri = response.finalUri();
        boolean isHttps = "https".equalsIgnoreCase(pageUri.getScheme());
        String url = target.sanitizedUrl();

        List<Finding> findings = new ArrayList<>();
        Map<String, Integer> ruleCounts = new HashMap<>();
        Set<String> seenKeys = new LinkedHashSet<>();
        URI[] baseUriHolder = new URI[]{pageUri};
        boolean[] baseLocked = new boolean[]{false};

        HtmlTagScanner.scan(body, MAX_SCAN_CHARS, true, (tag, attrs) -> {
            if ("base".equals(tag)) {
                if (!baseLocked[0]) {
                    String baseHref = attrs.get("href");
                    if (baseHref != null && !baseHref.isBlank()) {
                        baseLocked[0] = true;
                        URI resolvedBase = resolveSafely(pageUri, baseHref);
                        if (resolvedBase != null && sameOrigin(pageUri, resolvedBase)) {
                            baseUriHolder[0] = resolvedBase;
                        }
                    }
                }
                return true;
            }

            URI baseUri = baseUriHolder[0];
            switch (tag) {
                case "script" -> {
                    String src = attrs.get("src");
                    if (src != null && !src.isBlank()) {
                        URI resolved = resolveSafely(baseUri, src);
                        if (isHttps && isHttpMixedContent(src, resolved)) {
                            addBounded(findings, ruleCounts, seenKeys, new Finding(
                                    "HTML-MIXED-CONTENT-ACTIVE",
                                    ID,
                                    "Active mixed content in <script src>",
                                    Severity.MEDIUM,
                                    Confidence.HIGH,
                                    CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N"),
                                    url,
                                    Sanitizer.sanitizeEvidence("<script src=\"" + safeRef(src, resolved) + "\">"),
                                    "HTTPS page references a JavaScript resource over plaintext http://, risking script tampering or browser blocking.",
                                    "Load scripts strictly over HTTPS and consider adding Subresource Integrity (integrity=...) for third-party scripts.",
                                    List.of("CWE-319"),
                                    List.of("https://cwe.mitre.org/data/definitions/319.html")
                            ));
                        }
                        if (isCrossOriginHttpOrHttps(pageUri, resolved) && isMissingIntegrity(attrs.get("integrity"))) {
                            String scriptRemediation = matchesAnyEndpointPrefix(resolved, MUTABLE_SCRIPT_ENDPOINTS)
                                    ? SCRIPT_SRI_REMEDIATION + MUTABLE_SCRIPT_NOTE
                                    : SCRIPT_SRI_REMEDIATION;
                            addBounded(findings, ruleCounts, seenKeys, new Finding(
                                    "HTML-SRI-MISSING-SCRIPT",
                                    ID,
                                    "Cross-origin <script> missing Subresource Integrity (SRI)",
                                    Severity.LOW,
                                    Confidence.HIGH,
                                    CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N"),
                                    url,
                                    Sanitizer.sanitizeEvidence("<script src=\"" + safeRef(src, resolved) + "\"> (no integrity)"),
                                    "An external cross-origin script is loaded without an integrity attribute, so unexpected CDN or third-party modifications cannot be detected by the browser.",
                                    scriptRemediation,
                                    List.of("CWE-353", "CWE-829"),
                                    List.of(
                                            "https://cwe.mitre.org/data/definitions/353.html",
                                            "https://cwe.mitre.org/data/definitions/829.html"
                                    )
                            ));
                        }
                    }
                }
                case "link" -> {
                    String href = attrs.get("href");
                    if (href != null && !href.isBlank() && hasRelToken(attrs.get("rel"), "stylesheet")) {
                        URI resolved = resolveSafely(baseUri, href);
                        if (isHttps && isHttpMixedContent(href, resolved)) {
                            addBounded(findings, ruleCounts, seenKeys, new Finding(
                                    "HTML-MIXED-CONTENT-ACTIVE",
                                    ID,
                                    "Active mixed content in <link rel=\"stylesheet\">",
                                    Severity.MEDIUM,
                                    Confidence.HIGH,
                                    CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N"),
                                    url,
                                    Sanitizer.sanitizeEvidence("<link rel=\"stylesheet\" href=\"" + safeRef(href, resolved) + "\">"),
                                    "HTTPS page loads a stylesheet over plaintext http://, which browsers block as active mixed content.",
                                    "Serve the stylesheet over HTTPS.",
                                    List.of("CWE-319"),
                                    List.of("https://cwe.mitre.org/data/definitions/319.html")
                            ));
                        }
                        if (isCrossOriginHttpOrHttps(pageUri, resolved) && isMissingIntegrity(attrs.get("integrity"))) {
                            String styleRemediation = matchesAnyEndpointPrefix(resolved, VARIANT_STYLE_ENDPOINTS)
                                    ? STYLE_SRI_REMEDIATION + VARIANT_STYLE_NOTE
                                    : STYLE_SRI_REMEDIATION;
                            addBounded(findings, ruleCounts, seenKeys, new Finding(
                                    "HTML-SRI-MISSING-STYLE",
                                    ID,
                                    "Cross-origin stylesheet missing Subresource Integrity (SRI)",
                                    Severity.INFO,
                                    Confidence.HIGH,
                                    CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:N/A:N"),
                                    url,
                                    Sanitizer.sanitizeEvidence("<link rel=\"stylesheet\" href=\"" + safeRef(href, resolved) + "\"> (no integrity)"),
                                    "An external cross-origin stylesheet is loaded without an integrity attribute (informational defense-in-depth note).",
                                    styleRemediation,
                                    List.of("CWE-353"),
                                    List.of("https://cwe.mitre.org/data/definitions/353.html")
                            ));
                        }
                    }
                }
                case "iframe", "embed" -> checkActiveMixed(url, isHttps, baseUri, tag, "src", attrs.get("src"), findings, ruleCounts, seenKeys);
                case "object" -> checkActiveMixed(url, isHttps, baseUri, tag, "data", attrs.get("data"), findings, ruleCounts, seenKeys);
                case "form" -> checkActiveMixed(url, isHttps, baseUri, tag, "action", attrs.get("action"), findings, ruleCounts, seenKeys);
                case "img", "audio", "video", "source" -> checkPassiveMixed(url, isHttps, baseUri, tag, attrs.get("src"), findings, ruleCounts, seenKeys);
                case "a" -> {
                    String targetAttr = attrs.get("target");
                    String href = attrs.get("href");
                    if (targetAttr != null
                            && "_blank".equalsIgnoreCase(targetAttr.trim())
                            && href != null
                            && !href.isBlank()
                            && !href.trim().startsWith("#")
                            && !hasRelToken(attrs.get("rel"), "noopener")) {
                        URI resolved = resolveSafely(baseUri, href);
                        addBounded(findings, ruleCounts, seenKeys, new Finding(
                                "HTML-TABNABBING-NOOPENER",
                                ID,
                                "Link with target=\"_blank\" omits rel=\"noopener\"",
                                Severity.INFO,
                                Confidence.HIGH,
                                CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:N/A:N"),
                                url,
                                Sanitizer.sanitizeEvidence("<a target=\"_blank\" href=\"" + safeRef(href, resolved) + "\">"),
                                "Anchor opens a new browsing context without 'noopener' in rel. Modern browsers imply "
                                        + "'noopener' by default for target=\"_blank\"; retained as informational legacy-browser defense in depth.",
                                "Add rel=\"noopener\" (or rel=\"noopener noreferrer\") to target=\"_blank\" links.",
                                List.of("CWE-1022"),
                                List.of("https://cwe.mitre.org/data/definitions/1022.html")
                        ));
                    }
                }
                default -> {
                    // Other tags are ignored.
                }
            }
            return true;
        }, null);

        return findings;
    }

    private void checkActiveMixed(
            String url,
            boolean isHttps,
            URI baseUri,
            String tag,
            String attrName,
            String rawValue,
            List<Finding> findings,
            Map<String, Integer> ruleCounts,
            Set<String> seenKeys
    ) {
        if (!isHttps || rawValue == null || rawValue.isBlank()) {
            return;
        }
        URI resolved = resolveSafely(baseUri, rawValue);
        if (!isHttpMixedContent(rawValue, resolved)) {
            return;
        }
        addBounded(findings, ruleCounts, seenKeys, new Finding(
                "HTML-MIXED-CONTENT-ACTIVE",
                ID,
                "Active mixed content in <" + tag + " " + attrName + ">",
                Severity.MEDIUM,
                Confidence.HIGH,
                CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N"),
                url,
                Sanitizer.sanitizeEvidence("<" + tag + " " + attrName + "=\"" + safeRef(rawValue, resolved) + "\">"),
                "HTTPS page references an active element or form destination over plaintext http://, risking interception or downgrade.",
                "Update the " + attrName + " URL to HTTPS.",
                List.of("CWE-319"),
                List.of("https://cwe.mitre.org/data/definitions/319.html")
        ));
    }

    private void checkPassiveMixed(
            String url,
            boolean isHttps,
            URI baseUri,
            String tag,
            String rawValue,
            List<Finding> findings,
            Map<String, Integer> ruleCounts,
            Set<String> seenKeys
    ) {
        if (!isHttps || rawValue == null || rawValue.isBlank()) {
            return;
        }
        URI resolved = resolveSafely(baseUri, rawValue);
        if (!isHttpMixedContent(rawValue, resolved)) {
            return;
        }
        addBounded(findings, ruleCounts, seenKeys, new Finding(
                "HTML-MIXED-CONTENT-PASSIVE",
                ID,
                "Passive mixed content in <" + tag + " src>",
                Severity.LOW,
                Confidence.HIGH,
                CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"),
                url,
                Sanitizer.sanitizeEvidence("<" + tag + " src=\"" + safeRef(rawValue, resolved) + "\">"),
                "HTTPS page references a media resource over plaintext http://, which modern browsers may auto-upgrade, block, or warn about.",
                "Update the media src URL to HTTPS.",
                List.of("CWE-319"),
                List.of("https://cwe.mitre.org/data/definitions/319.html")
        ));
    }

    private static void addBounded(
            List<Finding> findings,
            Map<String, Integer> ruleCounts,
            Set<String> seenKeys,
            Finding candidate
    ) {
        String key = candidate.deduplicationKey();
        if (seenKeys.contains(key)) {
            return;
        }
        int count = ruleCounts.getOrDefault(candidate.ruleId(), 0);
        if (count >= MAX_FINDINGS_PER_RULE) {
            return;
        }
        seenKeys.add(key);
        ruleCounts.put(candidate.ruleId(), count + 1);
        findings.add(candidate);
    }

    private static boolean isHttpMixedContent(String rawRef, URI resolved) {
        String trimmed = rawRef.trim();
        if (trimmed.isEmpty() || trimmed.startsWith("#")) {
            return false;
        }
        if (trimmed.length() >= 7 && trimmed.regionMatches(true, 0, "http://", 0, 7)) {
            return true;
        }
        return resolved != null && "http".equalsIgnoreCase(resolved.getScheme());
    }

    private static boolean isCrossOriginHttpOrHttps(URI pageUri, URI candidate) {
        if (candidate == null) {
            return false;
        }
        String scheme = candidate.getScheme();
        if (!"https".equalsIgnoreCase(scheme) && !"http".equalsIgnoreCase(scheme)) {
            return false;
        }
        if (candidate.getHost() == null || candidate.getHost().isBlank()) {
            return false;
        }
        return !sameOrigin(pageUri, candidate);
    }

    private static boolean sameOrigin(URI a, URI b) {
        if (a == null || b == null || a.getScheme() == null || b.getScheme() == null
                || a.getHost() == null || b.getHost() == null) {
            return false;
        }
        String sa = a.getScheme().toLowerCase(Locale.ROOT);
        String sb = b.getScheme().toLowerCase(Locale.ROOT);
        if (!sa.equals(sb)) {
            return false;
        }
        String ha;
        String hb;
        try {
            ha = ScopeValidator.normalizeHost(a.getHost());
            hb = ScopeValidator.normalizeHost(b.getHost());
        } catch (RuntimeException ex) {
            return false;
        }
        if (!ha.equals(hb)) {
            return false;
        }
        return effectivePort(sa, a.getPort()) == effectivePort(sb, b.getPort());
    }

    private static int effectivePort(String lowerScheme, int port) {
        if (port != -1) {
            return port;
        }
        return "https".equals(lowerScheme) ? 443 : 80;
    }

    private static URI resolveSafely(URI baseUri, String rawRef) {
        if (rawRef == null) {
            return null;
        }
        String trimmed = rawRef.trim();
        if (trimmed.isEmpty() || trimmed.startsWith("#") || Sanitizer.containsControlChars(trimmed)) {
            return null;
        }
        String lower = trimmed.toLowerCase(Locale.ROOT);
        if (lower.startsWith("javascript:") || lower.startsWith("data:") || lower.startsWith("mailto:")
                || lower.startsWith("tel:") || lower.startsWith("blob:")) {
            return null;
        }
        try {
            return baseUri.resolve(trimmed);
        } catch (IllegalArgumentException ex) {
            return null;
        }
    }

    private static String safeRef(String rawRef, URI resolved) {
        if (resolved != null) {
            return Sanitizer.sanitizeUrl(resolved.toString());
        }
        return Sanitizer.sanitizeUrl(rawRef);
    }

    private static boolean hasRelToken(String relAttr, String expectedLower) {
        if (relAttr == null || relAttr.isBlank()) {
            return false;
        }
        for (String token : relAttr.split("\\s+")) {
            if (expectedLower.equalsIgnoreCase(token.trim())) {
                return true;
            }
        }
        return false;
    }

    private static boolean isMissingIntegrity(String integrityAttr) {
        return integrityAttr == null || integrityAttr.isBlank();
    }

    private static boolean matchesAnyEndpointPrefix(URI candidate, List<EndpointPrefix> prefixes) {
        if (candidate == null || candidate.getHost() == null || candidate.getHost().isBlank()) {
            return false;
        }
        String host;
        try {
            host = ScopeValidator.normalizeHost(candidate.getHost());
        } catch (RuntimeException ex) {
            return false;
        }
        String rawPath = candidate.getRawPath();
        String path = (rawPath == null || rawPath.isEmpty()) ? "/" : rawPath;
        for (EndpointPrefix ep : prefixes) {
            boolean hostMatch = host.equals(ep.domain()) || host.endsWith("." + ep.domain());
            if (hostMatch && path.startsWith(ep.pathPrefix())) {
                return true;
            }
        }
        return false;
    }

    private static boolean hasNonIdentityContentEncoding(List<String> headerValues) {
        if (headerValues == null || headerValues.isEmpty()) {
            return false;
        }
        for (String header : headerValues) {
            if (header == null) {
                continue;
            }
            for (String token : header.split(",", -1)) {
                String trimmed = token.trim();
                if (!trimmed.isEmpty() && !"identity".equalsIgnoreCase(trimmed)) {
                    return true;
                }
            }
        }
        return false;
    }
}
