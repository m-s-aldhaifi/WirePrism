package com.wireprism.modules;

import com.wireprism.config.Sanitizer;
import com.wireprism.model.Confidence;
import com.wireprism.model.CvssV31Calculator;
import com.wireprism.model.Finding;
import com.wireprism.model.HttpResponse;
import com.wireprism.model.Severity;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Strictly passive, bounded, linear body leak scanner complementing {@link ServerInfoDisclosureAuditor}.
 * Detects multi-token runtime stack traces, secret assignments inside HTML comments (values always
 * {@code [REDACTED]}), and careful RFC 1918 IPv4 candidates while suppressing SVG/CSS/version noise.
 */
final class PassiveLeakScanner {
    private static final int MAX_SCAN_CHARS = 524_288; // 512 KiB CPU safety cap
    private static final int MAX_COMMENT_FINDINGS = 5;
    private static final int MAX_INTERNAL_IP_FINDINGS = 5;

    // Linear, bounded patterns (zero nested quantifiers).
    private static final Pattern PHP_ON_LINE = Pattern.compile("(?i)\\bon\\s+line\\s+\\d{1,7}\\b");
    private static final Pattern JAVA_FRAME = Pattern.compile(
            "\\bat\\s+[a-z][A-Za-z0-9_.$]{1,120}\\([A-Za-z0-9_$]{1,80}\\.java:\\d{1,7}\\)");
    private static final Pattern NODE_FRAME = Pattern.compile(
            "\\bat\\s+(?:[A-Za-z0-9_.$<>]{1,100}\\s+)?\\([^()\\r\\n]{1,200}\\.(?:js|mjs|ts):\\d{1,7}:\\d{1,7}\\)");
    private static final Pattern DOTNET_EXCEPTION = Pattern.compile(
            "\\bSystem\\.[A-Za-z0-9_.]{1,80}Exception:");

    private static final Pattern AWS_KEY_MARKER = Pattern.compile("\\bAKIA[0-9A-Z]{16}\\b");
    private static final Pattern COMMENT_SECRET_KV = Pattern.compile(
            "(?i)\\b(api_key|apikey|secret|password|passwd|access_token|private_key|aws_access_key_id)\\b"
                    + "[\"']?\\s*[:=]\\s*(?:\"([^\"\\r\\n]{1,256})\"|'([^'\\r\\n]{1,256})'|([^\\s;,<>\"']{1,256}))");

    private static final Pattern RFC1918_IPV4 = Pattern.compile(
            "(?:10\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}|172\\.(?:1[6-9]|2\\d|3[01])\\.\\d{1,3}\\.\\d{1,3}|192\\.168\\.\\d{1,3}\\.\\d{1,3})");

    private static final List<String> NON_IP_PREFIX_MARKERS = List.of(
            "version", "ver ", "ver=", "ver:", "release", "sdk", "build ", "font-size",
            "margin", "padding", "width", "height", "stroke", "rgb(", "rgba(", "matrix(",
            "viewbox", "points=", "d=\"", "d='"
    );

    private PassiveLeakScanner() {
    }

    static List<Finding> scanBody(String url, HttpResponse response) {
        if (response == null || !Sanitizer.isTextContentType(response.contentType())) {
            return List.of();
        }
        String body = response.body();
        if (body == null || body.isEmpty()) {
            return List.of();
        }
        if (hasNonIdentityContentEncoding(response.headers("content-encoding"))) {
            return List.of();
        }
        String bounded = body.length() > MAX_SCAN_CHARS ? body.substring(0, MAX_SCAN_CHARS) : body;
        boolean isHtml = Sanitizer.isHtmlContentType(response.contentType());

        List<Finding> findings = new ArrayList<>();
        scanStackTraces(url, bounded, findings);
        if (isHtml) {
            scanHtmlCommentSecrets(url, bounded, findings);
        }
        scanInternalIps(url, bounded, isHtml, findings);
        return findings;
    }

    private static void scanStackTraces(String url, String body, List<Finding> findings) {
        String lower = body.toLowerCase(Locale.ROOT);

        // 1. PHP Fatal error / Parse error + " in /" + " on line <n>" on the same line.
        String phpEvidence = findPhpStackTrace(body, lower);
        if (phpEvidence != null) {
            findings.add(stackTraceFinding(url, "PHP", phpEvidence));
        }

        // 2. Java stack trace.
        int javaThreadIdx = body.indexOf("Exception in thread \"");
        if (javaThreadIdx >= 0) {
            findings.add(stackTraceFinding(url, "Java", snippetAround(body, javaThreadIdx, 120)));
        } else {
            Matcher jm = JAVA_FRAME.matcher(body);
            if (jm.find()) {
                findings.add(stackTraceFinding(url, "Java", snippetAround(body, jm.start(), 120)));
            }
        }

        // 3. Python traceback.
        int pyIdx = body.indexOf("Traceback (most recent call last):");
        if (pyIdx >= 0) {
            int windowEnd = Math.min(body.length(), pyIdx + 360);
            if (body.indexOf("File \"", pyIdx) >= 0 && body.indexOf("File \"", pyIdx) < windowEnd) {
                findings.add(stackTraceFinding(url, "Python", body.substring(pyIdx, Math.min(body.length(), pyIdx + 140))));
            }
        }

        // 4. Node.js stack trace.
        Matcher nm = NODE_FRAME.matcher(body);
        if (nm.find()) {
            findings.add(stackTraceFinding(url, "Node.js", snippetAround(body, nm.start(), 120)));
        }

        // 5. .NET stack trace.
        Matcher dm = DOTNET_EXCEPTION.matcher(body);
        while (dm.find()) {
            int windowEnd = Math.min(body.length(), dm.end() + 320);
            String window = body.substring(dm.start(), windowEnd);
            if (window.contains(" at ") || window.contains("StackTrace")) {
                findings.add(stackTraceFinding(url, ".NET", window));
                break;
            }
        }
    }

    private static String findPhpStackTrace(String body, String lower) {
        String[] markers = {"fatal error:", "parse error:"};
        for (String marker : markers) {
            int from = 0;
            while (from < lower.length()) {
                int idx = lower.indexOf(marker, from);
                if (idx < 0) {
                    break;
                }
                int lineEnd = Math.min(body.length(), idx + 320);
                int nl = body.indexOf('\n', idx);
                if (nl >= 0 && nl < lineEnd) {
                    lineEnd = nl;
                }
                String line = body.substring(idx, lineEnd);
                String lowerLine = lower.substring(idx, lineEnd);
                if (lowerLine.contains(" in /") && PHP_ON_LINE.matcher(line).find()) {
                    return line;
                }
                from = idx + marker.length();
            }
        }
        return null;
    }

    private static Finding stackTraceFinding(String url, String runtime, String rawSnippet) {
        String redacted = Sanitizer.redactSecretsInText(rawSnippet);
        return new Finding(
                "INFO-STACK-TRACE",
                ServerInfoDisclosureAuditor.ID,
                runtime + " stack trace or runtime error disclosed",
                Severity.MEDIUM,
                Confidence.MEDIUM,
                CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
                url,
                Sanitizer.sanitizeEvidence(redacted),
                "The baseline response contains a concrete multi-token " + runtime
                        + " stack trace or unhandled runtime error (CWE-209), exposing internal paths, "
                        + "modules, or framework internals.",
                "Disable verbose error/debug output in production, log stack traces internally only, "
                        + "and return generic user-facing error pages.",
                List.of("CWE-209"),
                List.of("https://cwe.mitre.org/data/definitions/209.html")
        );
    }

    private static void scanHtmlCommentSecrets(String url, String body, List<Finding> findings) {
        Set<String> emittedKeys = new LinkedHashSet<>();
        HtmlTagScanner.scan(body, MAX_SCAN_CHARS, false, null, comment -> {
            if (emittedKeys.size() >= MAX_COMMENT_FINDINGS || comment == null || comment.isEmpty()) {
                return emittedKeys.size() < MAX_COMMENT_FINDINGS;
            }
            if (AWS_KEY_MARKER.matcher(comment).find() && emittedKeys.add("aws-akia")) {
                findings.add(new Finding(
                        "INFO-HTML-COMMENT-SECRET",
                        ServerInfoDisclosureAuditor.ID,
                        "Potential AWS access key marker in HTML comment",
                        Severity.MEDIUM,
                        Confidence.MEDIUM,
                        CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
                        url,
                        "HTML comment contains AWS access key marker: AKIA[REDACTED]",
                        "An HTML comment appears to contain an AWS access key ID marker (CWE-615/CWE-200). "
                                + "WirePrism never records or prints the key value.",
                        "Remove sensitive tokens and developer notes from HTML comments and rotate any exposed credentials.",
                        List.of("CWE-615", "CWE-200"),
                        List.of(
                                "https://cwe.mitre.org/data/definitions/615.html",
                                "https://cwe.mitre.org/data/definitions/200.html"
                        )
                ));
            }
            Matcher m = COMMENT_SECRET_KV.matcher(comment);
            while (m.find() && emittedKeys.size() < MAX_COMMENT_FINDINGS) {
                String key = m.group(1).toLowerCase(Locale.ROOT);
                String val = m.group(2) != null ? m.group(2) : (m.group(3) != null ? m.group(3) : m.group(4));
                if (isTrivialPlaceholder(val)) {
                    continue;
                }
                if (emittedKeys.add("kv:" + key)) {
                    findings.add(new Finding(
                            "INFO-HTML-COMMENT-SECRET",
                            ServerInfoDisclosureAuditor.ID,
                            "Potential secret assignment in HTML comment",
                            Severity.MEDIUM,
                            Confidence.MEDIUM,
                            CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
                            url,
                            Sanitizer.sanitizeEvidence("HTML comment secret assignment: " + key + "=[REDACTED]"),
                            "An HTML comment contains a high-signal credential assignment for '" + key
                                    + "' (CWE-615/CWE-200). WirePrism redacts the value completely and never stores or prints it.",
                            "Remove hardcoded credentials/secrets from client-visible HTML comments and rotate any real values immediately.",
                            List.of("CWE-615", "CWE-200"),
                            List.of(
                                    "https://cwe.mitre.org/data/definitions/615.html",
                                    "https://cwe.mitre.org/data/definitions/200.html"
                            )
                    ));
                }
            }
            return emittedKeys.size() < MAX_COMMENT_FINDINGS;
        });
    }

    private static void scanInternalIps(String url, String body, boolean isHtml, List<Finding> findings) {
        String scanText = isHtml ? maskSvgBlocks(body) : body;
        String lower = scanText.toLowerCase(Locale.ROOT);
        Matcher m = RFC1918_IPV4.matcher(scanText);
        Set<String> seenIps = new LinkedHashSet<>();

        while (m.find() && seenIps.size() < MAX_INTERNAL_IP_FINDINGS) {
            int start = m.start();
            int end = m.end();
            String candidate = m.group();
            if (!isValidStrictIpv4(candidate)) {
                continue;
            }
            if (isSurroundedByVersionOrNumberChar(scanText, start, end)) {
                continue;
            }
            if (hasNonIpPrefixContext(lower, start)) {
                continue;
            }
            if (seenIps.add(candidate)) {
                findings.add(new Finding(
                        "INFO-INTERNAL-IP",
                        ServerInfoDisclosureAuditor.ID,
                        "Internal RFC 1918 IPv4 address candidate disclosed",
                        Severity.INFO,
                        Confidence.MEDIUM,
                        CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:N"),
                        url,
                        Sanitizer.sanitizeEvidence("Internal RFC 1918 IPv4 candidate: " + candidate),
                        "The baseline response contains a string matching RFC 1918 private address space ("
                                + candidate + "). Potential false positives include documentation examples, sample "
                                + "configurations, or dotted numeric identifiers; verify manually.",
                        "Confirm this address is not unintentionally disclosing internal network topology; "
                                + "redact internal upstream/host IPs in error pages and responses.",
                        List.of("CWE-200"),
                        List.of("https://cwe.mitre.org/data/definitions/200.html")
                ));
            }
        }
    }

    private static String maskSvgBlocks(String html) {
        String lower = html.toLowerCase(Locale.ROOT);
        int firstSvg = lower.indexOf("<svg");
        if (firstSvg < 0) {
            return html;
        }
        StringBuilder out = new StringBuilder(html.length());
        int pos = 0;
        while (pos < html.length()) {
            int start = lower.indexOf("<svg", pos);
            if (start < 0) {
                out.append(html, pos, html.length());
                break;
            }
            char after = (start + 4 < html.length()) ? lower.charAt(start + 4) : ' ';
            if (after != '>' && after != '/' && !Character.isWhitespace(after)) {
                out.append(html, pos, start + 4);
                pos = start + 4;
                continue;
            }
            out.append(html, pos, start);
            int close = lower.indexOf("</svg>", start + 4);
            if (close < 0) {
                out.append(" ".repeat(html.length() - start));
                break;
            }
            int end = close + 6;
            out.append(" ".repeat(end - start));
            pos = end;
        }
        return out.toString();
    }

    private static boolean isValidStrictIpv4(String candidate) {
        String[] parts = candidate.split("\\.", -1);
        if (parts.length != 4) {
            return false;
        }
        for (String p : parts) {
            if (p.isEmpty() || p.length() > 3) {
                return false;
            }
            if (p.length() > 1 && p.charAt(0) == '0') {
                return false;
            }
            int v;
            try {
                v = Integer.parseInt(p);
            } catch (NumberFormatException ex) {
                return false;
            }
            if (v < 0 || v > 255) {
                return false;
            }
        }
        return true;
    }

    private static boolean isSurroundedByVersionOrNumberChar(String text, int start, int end) {
        if (start > 0) {
            char before = text.charAt(start - 1);
            if ((before >= '0' && before <= '9')
                    || before == '.' || before == 'v' || before == 'V'
                    || before == '-' || before == '_') {
                return true;
            }
        }
        if (end < text.length()) {
            char after = text.charAt(end);
            if ((after >= '0' && after <= '9') || after == '.') {
                return true;
            }
        }
        return false;
    }

    private static boolean hasNonIpPrefixContext(String lower, int start) {
        int winStart = Math.max(0, start - 32);
        String prefix = lower.substring(winStart, start);
        for (String marker : NON_IP_PREFIX_MARKERS) {
            if (prefix.contains(marker)) {
                return true;
            }
        }
        return false;
    }

    private static boolean isTrivialPlaceholder(String rawValue) {
        if (rawValue == null) {
            return true;
        }
        String trimmed = rawValue.trim().toLowerCase(Locale.ROOT);
        return trimmed.isEmpty()
                || "null".equals(trimmed)
                || "none".equals(trimmed)
                || "undefined".equals(trimmed)
                || "redacted".equals(trimmed)
                || "[redacted]".equals(trimmed)
                || "true".equals(trimmed)
                || "false".equals(trimmed);
    }

    private static String snippetAround(String text, int index, int length) {
        int start = Math.max(0, index - 20);
        int end = Math.min(text.length(), index + length);
        return text.substring(start, end);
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
