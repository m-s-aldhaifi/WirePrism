package com.wireprism.modules;

import com.wireprism.config.Sanitizer;
import com.wireprism.model.Confidence;
import com.wireprism.model.CvssV31Calculator;
import com.wireprism.model.Finding;
import com.wireprism.model.HttpResponse;
import com.wireprism.model.Severity;
import com.wireprism.model.TargetEndpoint;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Passive HTTP response header banner and version disclosure auditor.
 */
public final class ServerInfoDisclosureAuditor implements VulnerabilityModule {
    public static final String ID = "info-leak";
    private static final int MAX_HEADER_LENGTH = 512;
    private static final int MAX_VIA_ENTRIES = 16;

    private static final List<String> INSPECTED_HEADERS = List.of(
            "server",
            "x-powered-by",
            "x-aspnet-version",
            "x-aspnetmvc-version",
            "x-generator",
            "x-runtime",
            "via",
            "x-redirect-by"
    );

    // Linear, bounded version detection (e.g. nginx/1.24.0, Apache/2.4.58, PHP/8.3.1, 4.0.30319).
    private static final Pattern VERSION_NUMBER = Pattern.compile("\\d+\\.\\d+(?:\\.\\d+){0,3}");

    // Known RFC 9110 Via protocol names when written as <protocol-name>/<protocol-version>.
    private static final java.util.Set<String> VIA_PROTOCOL_NAMES = java.util.Set.of(
            "http", "https", "spdy", "shttp", "ws", "wss", "quic", "h2", "h3", "ftp"
    );

    @Override
    public String id() {
        return ID;
    }

    @Override
    public String name() {
        return "Server Info Disclosure Auditor";
    }

    @Override
    public String description() {
        return "Passive detection of version/banner disclosure headers (Server, X-Powered-By, X-AspNet-Version, "
                + "X-AspNetMvc-Version, X-Generator, X-Runtime, Via, X-Redirect-By) plus bounded runtime stack traces, "
                + "redacted HTML comment secret markers, and RFC 1918 IP candidates.";
    }

    @Override
    public List<Finding> scan(TargetEndpoint target, HttpResponse response) {
        List<Finding> findings = new ArrayList<>();
        String url = target.sanitizedUrl();
        Optional<String> platform = PlatformDetector.detect(response);

        for (String headerName : INSPECTED_HEADERS) {
            for (String rawValue : response.headers(headerName)) {
                if (rawValue == null || rawValue.isBlank()) {
                    continue;
                }
                String value = rawValue.trim();
                String bounded = value.length() > MAX_HEADER_LENGTH ? value.substring(0, MAX_HEADER_LENGTH) : value;

                if ("via".equals(headerName)) {
                    for (String entry : splitViaEntries(bounded)) {
                        String trimmedEntry = entry.trim();
                        if (trimmedEntry.isEmpty()) {
                            continue;
                        }
                        String inspectionTarget = stripViaProtocolPrefix(trimmedEntry);
                        String evidence = Sanitizer.sanitizeEvidence(headerName + ": " + trimmedEntry);
                        emitHeaderFinding(findings, platform, headerName, url, trimmedEntry,
                                evidence, VERSION_NUMBER.matcher(inspectionTarget).find());
                    }
                    continue;
                }

                String evidence = Sanitizer.sanitizeEvidence(headerName + ": " + bounded);
                emitHeaderFinding(findings, platform, headerName, url, bounded,
                        evidence, VERSION_NUMBER.matcher(bounded).find());
            }
        }
        findings.addAll(PassiveLeakScanner.scanBody(url, response));
        return findings;
    }

    private static void emitHeaderFinding(
            List<Finding> findings,
            Optional<String> platform,
            String headerName,
            String url,
            String valueForHint,
            String evidence,
            boolean disclosesVersion
    ) {
        if (disclosesVersion) {
            findings.add(new Finding(
                    "INFO-SERVER-VERSION",
                    ID,
                    "Software version disclosed in " + headerName + " header",
                    Severity.LOW,
                    Confidence.HIGH,
                    CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"),
                    url,
                    evidence,
                    "The response header exposes specific server or framework version details, aiding passive "
                            + "reconnaissance and version fingerprinting (not itself a direct exploit).",
                    "Suppress or generalize the '" + headerName + "' header at the web server, framework, or reverse proxy.",
                    List.of("CWE-200"),
                    List.of("https://cwe.mitre.org/data/definitions/200.html")
            ));
        } else {
            String bannerHint = PlatformDetector.bannerRemediationHint(platform, headerName, valueForHint)
                    .map(h -> " " + h)
                    .orElse("");
            findings.add(new Finding(
                    "INFO-TECH-BANNER",
                    ID,
                    "Technology banner disclosed in " + headerName + " header",
                    Severity.INFO,
                    Confidence.MEDIUM,
                    CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"),
                    url,
                    evidence,
                    "The response includes a technology identifier without a numeric version. Low risk, noted for "
                            + "defense-in-depth banner hygiene.",
                    "Consider omitting unnecessary technology banner headers such as '" + headerName + "'."
                            + bannerHint,
                    List.of("CWE-200"),
                    List.of("https://cwe.mitre.org/data/definitions/200.html")
            ));
        }
    }

    /**
     * Linear RFC 9110 Via field splitter respecting parenthesized comments and quoted/escaped chars.
     */
    private static List<String> splitViaEntries(String value) {
        List<String> entries = new ArrayList<>();
        int start = 0;
        int parenDepth = 0;
        boolean escaped = false;
        int len = value.length();
        for (int i = 0; i < len; i++) {
            char c = value.charAt(i);
            if (escaped) {
                escaped = false;
                continue;
            }
            if (parenDepth > 0) {
                if (c == '\\') {
                    escaped = true;
                } else if (c == '(') {
                    parenDepth++;
                } else if (c == ')') {
                    parenDepth--;
                }
                continue;
            }
            if (c == '(') {
                parenDepth = 1;
            } else if (c == ',') {
                String part = value.substring(start, i).trim();
                if (!part.isEmpty()) {
                    entries.add(part);
                    if (entries.size() >= MAX_VIA_ENTRIES) {
                        return entries;
                    }
                }
                start = i + 1;
            }
        }
        String tail = value.substring(start).trim();
        if (!tail.isEmpty() && entries.size() < MAX_VIA_ENTRIES) {
            entries.add(tail);
        }
        return entries;
    }

    /**
     * Per RFC 9110 Section 7.6.3, strips the leading {@code [<protocol-name>/]<protocol-version>}
     * prefix from a Via entry so HTTP protocol versions (e.g. {@code 1.1}, {@code 2.0}, {@code HTTP/1.1})
     * are not mistaken for software versions.
     */
    static String stripViaProtocolPrefix(String entry) {
        String trimmed = entry.trim();
        if (trimmed.isEmpty()) {
            return "";
        }
        int len = trimmed.length();
        int ws = 0;
        while (ws < len && !Character.isWhitespace(trimmed.charAt(ws))) {
            ws++;
        }
        String firstToken = trimmed.substring(0, ws);
        if (!isViaProtocolToken(firstToken)) {
            return trimmed;
        }
        int rest = ws;
        while (rest < len && Character.isWhitespace(trimmed.charAt(rest))) {
            rest++;
        }
        return rest >= len ? "" : trimmed.substring(rest);
    }

    private static boolean isViaProtocolToken(String token) {
        if (token.isEmpty()) {
            return false;
        }
        int slash = token.indexOf('/');
        if (slash >= 0) {
            if (token.indexOf('/', slash + 1) >= 0) {
                return false;
            }
            String protocolName = token.substring(0, slash).toLowerCase(java.util.Locale.ROOT);
            String protocolVersion = token.substring(slash + 1);
            return VIA_PROTOCOL_NAMES.contains(protocolName) && isProtocolVersionNumber(protocolVersion);
        }
        return isProtocolVersionNumber(token);
    }

    private static boolean isProtocolVersionNumber(String s) {
        int len = s.length();
        if (len == 0 || len > 10) {
            return false;
        }
        int dots = 0;
        int digitsBeforeDot = 0;
        int digitsAfterDot = 0;
        for (int i = 0; i < len; i++) {
            char c = s.charAt(i);
            if (c >= '0' && c <= '9') {
                if (dots == 0) {
                    digitsBeforeDot++;
                } else {
                    digitsAfterDot++;
                }
            } else if (c == '.' && dots == 0 && digitsBeforeDot > 0) {
                dots = 1;
            } else {
                return false;
            }
        }
        return digitsBeforeDot > 0 && (dots == 0 || digitsAfterDot > 0);
    }
}
