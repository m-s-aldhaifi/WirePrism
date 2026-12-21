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
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/**
 * Passive XSS defense-in-depth auditor.
 *
 * <p><strong>Honest scope notice:</strong> Despite the class name {@code XssScanner}, this module
 * is strictly passive. It sends zero active XSS payloads and evaluates only HTML/XHTML responses
 * for explicit Content-Type charset declaration and enforcing CSP script-execution defenses
 * (with CSP Level 3 directive fallback and nonce/hash false-positive prevention).
 */
public final class XssScanner implements VulnerabilityModule {
    public static final String ID = "xss-defense";

    @Override
    public String id() {
        return ID;
    }

    @Override
    public String name() {
        return "Passive XSS Defense-in-Depth Auditor (XssScanner)";
    }

    @Override
    public String description() {
        return "PASSIVE ONLY — zero active XSS payloads. Inspects HTML/XHTML responses for explicit "
                + "charset parameters and enforcing CSP Level 3 script directives (with nonce/hash awareness).";
    }

    @Override
    public List<Finding> scan(TargetEndpoint target, HttpResponse response) {
        if (!Sanitizer.isHtmlContentType(response.contentType())) {
            return List.of();
        }
        String url = target.sanitizedUrl();
        boolean isHttps = "https".equalsIgnoreCase(response.finalUri().getScheme());
        List<Finding> findings = new ArrayList<>();

        // 1. Verify explicit Content-Type charset parameter.
        if (Sanitizer.extractCharset(response.contentType()).isEmpty()) {
            String ct = response.contentType().orElse("");
            findings.add(new Finding(
                    "XSS-DEF-MISSING-CHARSET",
                    ID,
                    "HTML response omits explicit charset in Content-Type",
                    Severity.LOW,
                    Confidence.HIGH,
                    CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N"),
                    url,
                    Sanitizer.sanitizeEvidence("Content-Type: " + ct),
                    "HTML/XHTML responses without an explicit charset parameter increase character-encoding ambiguity "
                            + "for legacy clients and parsers.",
                    "Include an explicit UTF-8 charset parameter, e.g., Content-Type: text/html; charset=UTF-8.",
                    List.of("CWE-693"),
                    List.of("https://cwe.mitre.org/data/definitions/693.html")
            ));
        }

        // 2. Inspect enforcing CSP policies (HTTP header, falling back to <meta> CSP if header is absent)
        // with CSP Level 3 fallback (script-src-elem -> script-src -> default-src).
        List<Map<String, List<String>>> policies = CspParser.parsePolicies(response.headers("content-security-policy"));
        if (policies.isEmpty()) {
            HtmlMetaExtractor.MetaTags metaTags = HtmlMetaExtractor.extract(response);
            policies = CspParser.parsePolicies(metaTags.cspPolicies());
        }
        for (Map<String, List<String>> policy : policies) {
            Optional<CspParser.EffectiveDirective> effectiveOpt = CspParser.resolveScriptDirective(policy);
            if (effectiveOpt.isEmpty()) {
                continue;
            }
            CspParser.EffectiveDirective effective = effectiveOpt.get();
            String dirName = effective.name();
            List<String> sources = effective.sources();
            boolean hasNonceOrHash = CspParser.containsNonceOrHash(sources);
            String evidence = Sanitizer.sanitizeEvidence(dirName + " " + String.join(" ", sources));

            boolean hasUnsafeInline = false;
            boolean hasUnsafeEval = false;
            boolean hasStrictDynamic = false;
            boolean hasWildcard = false;
            boolean hasDataScheme = false;
            boolean hasHttpScheme = false;
            boolean hasHttpOrigin = false;
            List<String> broadSchemeTokens = new ArrayList<>();

            for (String token : sources) {
                String lower = token.toLowerCase(Locale.ROOT);
                if ("'unsafe-inline'".equals(lower)) {
                    hasUnsafeInline = true;
                } else if ("'unsafe-eval'".equals(lower)) {
                    hasUnsafeEval = true;
                } else if ("'strict-dynamic'".equals(lower)) {
                    hasStrictDynamic = true;
                } else if ("*".equals(lower)) {
                    hasWildcard = true;
                    if (!broadSchemeTokens.contains("*")) {
                        broadSchemeTokens.add("*");
                    }
                } else if ("data:".equals(lower)) {
                    hasDataScheme = true;
                } else if ("https:".equals(lower)) {
                    if (!broadSchemeTokens.contains("https:")) {
                        broadSchemeTokens.add("https:");
                    }
                } else if ("http:".equals(lower)) {
                    hasHttpScheme = true;
                    if (!broadSchemeTokens.contains("http:")) {
                        broadSchemeTokens.add("http:");
                    }
                } else if (lower.startsWith("http://")) {
                    hasHttpOrigin = true;
                }
            }
            // Per CSP Level 3, 'strict-dynamic' paired with a valid nonce or hash causes modern browsers
            // to ignore host, scheme, and wildcard allowlist fallbacks (https:, http:, *).
            boolean strictDynamicActive = hasStrictDynamic && hasNonceOrHash;

            if (hasUnsafeInline) {
                if (hasNonceOrHash) {
                    // Per CSP Level 2/3, valid nonce/hash causes modern browsers to ignore 'unsafe-inline'.
                    findings.add(new Finding(
                            "XSS-DEF-CSP-LEGACY-UNSAFE-INLINE",
                            ID,
                            "CSP uses 'unsafe-inline' alongside nonce/hash (legacy compatibility)",
                            Severity.INFO,
                            Confidence.HIGH,
                            CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:N/A:N"),
                            url,
                            evidence,
                            "The effective directive '" + dirName + "' includes 'unsafe-inline' together with a valid "
                                    + "nonce or hash source. Modern CSP Level 2/3 browsers ignore 'unsafe-inline' in this "
                                    + "configuration; only legacy browsers without nonce/hash support fall back to it.",
                            "Consider removing 'unsafe-inline' once legacy browser support is no longer required.",
                            List.of(),
                            List.of()
                    ));
                } else {
                    findings.add(new Finding(
                            "XSS-DEF-CSP-UNSAFE-INLINE",
                            ID,
                            "CSP permits 'unsafe-inline' scripts without nonce or hash",
                            Severity.MEDIUM,
                            Confidence.HIGH,
                            CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N"),
                            url,
                            evidence,
                            "Effective directive '" + dirName + "' enables 'unsafe-inline' without a nonce or hash, "
                                    + "significantly weakening CSP's passive mitigation against injected inline scripts.",
                            "Remove 'unsafe-inline' and authorize legitimate inline scripts with per-response nonces or SHA-256/384/512 hashes.",
                            List.of("CWE-693"),
                            List.of("https://cwe.mitre.org/data/definitions/693.html")
                    ));
                }
            }

            if (hasUnsafeEval) {
                findings.add(new Finding(
                        "XSS-DEF-CSP-UNSAFE-EVAL",
                        ID,
                        "CSP permits 'unsafe-eval' in " + dirName,
                        Severity.MEDIUM,
                        Confidence.HIGH,
                        CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N"),
                        url,
                        evidence,
                        "Effective directive '" + dirName + "' allows dynamic code evaluation (eval / new Function), "
                                + "expanding client-side script injection impact.",
                        "Refactor code to eliminate eval/new Function and remove 'unsafe-eval' from CSP.",
                        List.of("CWE-693"),
                        List.of("https://cwe.mitre.org/data/definitions/693.html")
                ));
            } else if ("script-src-elem".equals(dirName)) {
                // Per CSP Level 3, eval()/new Function() are governed by script-src (falling back to default-src),
                // not script-src-elem. Check it even when script-src-elem is present.
                String evalDirName = policy.containsKey("script-src")
                        ? "script-src"
                        : (policy.containsKey("default-src") ? "default-src" : null);
                if (evalDirName != null) {
                    List<String> evalSources = policy.get(evalDirName);
                    boolean evalAllowed = evalSources.stream()
                            .anyMatch(tok -> "'unsafe-eval'".equalsIgnoreCase(tok));
                    if (evalAllowed) {
                        findings.add(new Finding(
                                "XSS-DEF-CSP-UNSAFE-EVAL",
                                ID,
                                "CSP permits 'unsafe-eval' in " + evalDirName,
                                Severity.MEDIUM,
                                Confidence.HIGH,
                                CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N"),
                                url,
                                Sanitizer.sanitizeEvidence(evalDirName + " " + String.join(" ", evalSources)),
                                "Per CSP Level 3, '" + evalDirName + "' still governs dynamic code evaluation "
                                        + "(eval / new Function) even when script-src-elem is specified.",
                                "Refactor code to eliminate eval/new Function and remove 'unsafe-eval' from CSP.",
                                List.of("CWE-693"),
                                List.of("https://cwe.mitre.org/data/definitions/693.html")
                        ));
                    }
                }
            }

            if (hasWildcard && !strictDynamicActive) {
                findings.add(new Finding(
                        "XSS-DEF-CSP-WILDCARD-SCRIPT",
                        ID,
                        "CSP allows wildcard '*' script source in " + dirName,
                        Severity.MEDIUM,
                        Confidence.HIGH,
                        CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N"),
                        url,
                        evidence,
                        "A bare wildcard '*' in '" + dirName + "' permits loading scripts from arbitrary origins.",
                        "Replace '*' with explicit trusted HTTPS origins or nonce/hash-based policies.",
                        List.of("CWE-693"),
                        List.of("https://cwe.mitre.org/data/definitions/693.html")
                ));
            }

            if (!broadSchemeTokens.isEmpty() && !strictDynamicActive) {
                String matchedTokens = String.join(", ", broadSchemeTokens);
                String inlineNote = hasUnsafeInline
                        ? " Impact is increased because '" + dirName + "' also permits 'unsafe-inline'."
                        : "";
                findings.add(new Finding(
                        "XSS-DEF-CSP-BROAD-SCHEME",
                        ID,
                        "CSP allows broad scheme or wildcard script source in " + dirName,
                        Severity.LOW,
                        Confidence.HIGH,
                        CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N"),
                        url,
                        evidence,
                        "Effective directive '" + dirName + "' permits overly broad source token(s): "
                                + matchedTokens + " without 'strict-dynamic' paired with a valid nonce or hash. "
                                + "This allows scripts to be loaded from arbitrary matching hosts, weakening CSP "
                                + "XSS containment." + inlineNote,
                        "Replace broad scheme/wildcard sources (" + matchedTokens + ") with explicit trusted "
                                + "origins, SHA-256/384/512 hashes, or per-response nonces paired with 'strict-dynamic'.",
                        List.of("CWE-693"),
                        List.of("https://cwe.mitre.org/data/definitions/693.html")
                ));
            }

            if (hasDataScheme) {
                findings.add(new Finding(
                        "XSS-DEF-CSP-DATA-SCRIPT",
                        ID,
                        "CSP permits data: URI scripts in " + dirName,
                        Severity.MEDIUM,
                        Confidence.HIGH,
                        CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N"),
                        url,
                        evidence,
                        "Allowing 'data:' in '" + dirName + "' enables inline script execution via data URIs.",
                        "Remove 'data:' from '" + dirName + "' and serve scripts from explicit origins.",
                        List.of("CWE-693"),
                        List.of("https://cwe.mitre.org/data/definitions/693.html")
                ));
            }

            if (isHttps && (hasHttpOrigin || (hasHttpScheme && !strictDynamicActive))) {
                findings.add(new Finding(
                        "XSS-DEF-CSP-HTTP-SCRIPT",
                        ID,
                        "HTTPS page CSP allows plaintext http: script source in " + dirName,
                        Severity.LOW,
                        Confidence.HIGH,
                        CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N"),
                        url,
                        evidence,
                        "On an HTTPS page, allowing 'http:' or http:// script sources in '" + dirName
                                + "' exposes script delivery to mixed-content or downgrade risks.",
                        "Restrict script sources to HTTPS origins only.",
                        List.of("CWE-319"),
                        List.of("https://cwe.mitre.org/data/definitions/319.html")
                ));
            }
        }
        return findings;
    }
}
