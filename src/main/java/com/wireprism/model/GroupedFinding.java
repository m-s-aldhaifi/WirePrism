package com.wireprism.model;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;

/**
 * Findings aggregated by {@code (ruleId, severity)} so multi-page scans sharing identical
 * headers or posture gaps render cleanly without visual or JSON bloat.
 */
public record GroupedFinding(
        String ruleId,
        String moduleId,
        String title,
        Severity severity,
        Confidence confidence,
        CvssAssessment cvss,
        String description,
        String remediation,
        List<String> cwes,
        List<String> references,
        int affectedCount,
        List<String> affectedUrls,
        List<String> sampleEvidence
) {
    public static final int MAX_SAMPLE_EVIDENCE = 5;

    private static final Comparator<GroupedFinding> GROUP_COMPARATOR = Comparator
            .comparingDouble((GroupedFinding g) -> g.cvss().baseScore()).reversed()
            .thenComparing(Comparator.comparingInt((GroupedFinding g) -> g.severity().rank()).reversed())
            .thenComparing(GroupedFinding::ruleId);

    public GroupedFinding {
        Objects.requireNonNull(ruleId, "ruleId must not be null");
        Objects.requireNonNull(moduleId, "moduleId must not be null");
        Objects.requireNonNull(title, "title must not be null");
        Objects.requireNonNull(severity, "severity must not be null");
        Objects.requireNonNull(confidence, "confidence must not be null");
        Objects.requireNonNull(cvss, "cvss must not be null");
        description = description == null ? "" : description;
        remediation = remediation == null ? "" : remediation;
        cwes = cwes == null ? List.of() : List.copyOf(cwes);
        references = references == null ? List.of() : List.copyOf(references);
        affectedUrls = affectedUrls == null ? List.of() : List.copyOf(affectedUrls);
        sampleEvidence = sampleEvidence == null ? List.of() : List.copyOf(sampleEvidence);
    }

    public static List<GroupedFinding> fromFindings(List<Finding> findings) {
        if (findings == null || findings.isEmpty()) {
            return List.of();
        }
        Map<GroupKey, Accumulator> groups = new LinkedHashMap<>();
        for (Finding finding : findings) {
            if (finding == null) {
                continue;
            }
            GroupKey key = new GroupKey(finding.ruleId(), finding.severity());
            Accumulator acc = groups.computeIfAbsent(key, ignored -> new Accumulator(finding));
            acc.add(finding);
        }
        List<GroupedFinding> result = new ArrayList<>(groups.size());
        for (Accumulator acc : groups.values()) {
            result.add(acc.build());
        }
        result.sort(GROUP_COMPARATOR);
        return List.copyOf(result);
    }

    private record GroupKey(String ruleId, Severity severity) {
    }

    private static final class Accumulator {
        private final Finding first;
        private final Set<String> urls = new TreeSet<>();
        private final Set<String> evidences = new LinkedHashSet<>();
        private final Set<String> titles = new LinkedHashSet<>();
        private final Set<String> remediations = new LinkedHashSet<>();

        Accumulator(Finding first) {
            this.first = first;
        }

        void add(Finding finding) {
            urls.add(finding.targetUrl());
            titles.add(finding.title());
            remediations.add(finding.remediation());
            if (!finding.evidence().isEmpty() && evidences.size() < MAX_SAMPLE_EVIDENCE) {
                evidences.add(finding.evidence());
            }
        }

        GroupedFinding build() {
            List<String> sortedUrls = List.copyOf(urls);
            String title = first.title();
            String description = first.description();
            String remediation = first.remediation();

            if (titles.size() > 1) {
                GeneralizedText gen = generalizeForRule(first.ruleId(), titles.size());
                if (gen != null) {
                    title = gen.title();
                    description = gen.description();
                    remediation = gen.remediation();
                } else {
                    title = generalizedFallbackTitle(first.ruleId(), titles.size());
                    remediation = stripPlatformNoteIfMixed(remediation, remediations.size() > 1);
                }
            } else if (remediations.size() > 1) {
                remediation = stripPlatformNoteIfMixed(remediation, true);
            }

            return new GroupedFinding(
                    first.ruleId(),
                    first.moduleId(),
                    title,
                    first.severity(),
                    first.confidence(),
                    first.cvss(),
                    description,
                    remediation,
                    first.cwes(),
                    first.references(),
                    sortedUrls.size(),
                    sortedUrls,
                    List.copyOf(evidences)
            );
        }
    }

    private static String stripPlatformNoteIfMixed(String remediation, boolean mixed) {
        if (!mixed || remediation == null) {
            return remediation == null ? "" : remediation;
        }
        int idx = remediation.indexOf(" Platform note (");
        return idx >= 0 ? remediation.substring(0, idx).trim() : remediation;
    }

    private static String generalizedFallbackTitle(String ruleId, int variantCount) {
        return ruleId + " (" + variantCount + " distinct variants across response(s))";
    }

    private static GeneralizedText generalizeForRule(String ruleId, int variantCount) {
        return switch (ruleId) {
            case "INFO-SERVER-VERSION" -> new GeneralizedText(
                    "Software version disclosed in response header(s)",
                    "Multiple response headers expose specific server or framework version details, aiding passive "
                            + "reconnaissance and version fingerprinting (not itself a direct exploit).",
                    "Suppress or generalize version-bearing response headers (such as Server, X-Powered-By, "
                            + "X-AspNet-Version, X-Runtime, Via, or X-Redirect-By) at the web server, framework, or reverse proxy.");
            case "INFO-TECH-BANNER" -> new GeneralizedText(
                    "Technology banner disclosed in response header(s)",
                    "Response headers include technology identifiers without numeric versions. Low risk, noted for "
                            + "defense-in-depth banner hygiene.",
                    "Consider omitting unnecessary technology banner headers where configurable. Managed CDN/edge "
                            + "identifiers without numeric versions typically cannot be stripped from application code alone.");
            case "HDR-HSTS-WEAK" -> new GeneralizedText(
                    "Weak, invalid, duplicate, or conflicting HSTS policy",
                    "Strict-Transport-Security headers contain weak max-age values, invalid directives, or "
                            + "duplicate/conflicting fields that weaken or disable HSTS enforcement.",
                    "Return a single Strict-Transport-Security header with one numeric max-age of at least "
                            + "15768000 seconds (ideally 31536000) and includeSubDomains.");
            case "XSS-DEF-CSP-BROAD-SCHEME" -> new GeneralizedText(
                    "CSP allows broad scheme or wildcard script source(s)",
                    "Effective CSP script directives permit overly broad source tokens (such as https:, http:, or *) "
                            + "without 'strict-dynamic' paired with a valid nonce or hash, weakening XSS containment.",
                    "Replace broad scheme or wildcard script sources with explicit trusted origins, SHA-256/384/512 "
                            + "hashes, or per-response nonces paired with 'strict-dynamic'.");
            case "XSS-DEF-CSP-UNSAFE-EVAL" -> new GeneralizedText(
                    "CSP permits 'unsafe-eval' in script policy directive(s)",
                    "Multiple CSP directives governing script execution allow dynamic code evaluation "
                            + "(eval / new Function), expanding client-side script injection impact.",
                    "Refactor code to eliminate eval/new Function and remove 'unsafe-eval' from CSP.");
            case "XSS-DEF-CSP-WILDCARD-SCRIPT" -> new GeneralizedText(
                    "CSP allows wildcard '*' script source(s)",
                    "Bare wildcard '*' tokens in effective CSP script directives permit loading scripts from arbitrary origins.",
                    "Replace '*' with explicit trusted HTTPS origins or nonce/hash-based policies.");
            case "XSS-DEF-CSP-DATA-SCRIPT" -> new GeneralizedText(
                    "CSP permits data: URI scripts across directive(s)",
                    "Allowing 'data:' in effective CSP script directives enables inline script execution via data URIs.",
                    "Remove 'data:' from script directives and serve scripts from explicit origins.");
            case "XSS-DEF-CSP-HTTP-SCRIPT" -> new GeneralizedText(
                    "HTTPS page CSP allows plaintext http: script source(s)",
                    "On HTTPS responses, allowing 'http:' or http:// script sources exposes script delivery to mixed-content or downgrade risks.",
                    "Restrict script sources to HTTPS origins only.");
            case "HTML-MIXED-CONTENT-ACTIVE" -> new GeneralizedText(
                    "Active mixed content loaded over plaintext HTTP (" + variantCount + " tag types)",
                    "HTTPS page(s) reference executable or framing resources over plaintext http:// URLs, exposing "
                            + "content integrity and confidentiality to network interception or modification.",
                    "Update all active resource URLs (script, iframe, object, embed, stylesheet, form action) to HTTPS.");
            case "HTML-MIXED-CONTENT-PASSIVE" -> new GeneralizedText(
                    "Passive mixed content loaded over plaintext HTTP (" + variantCount + " tag types)",
                    "HTTPS page(s) reference media resources over plaintext http:// URLs, which browsers may upgrade, "
                            + "block, or warn about.",
                    "Update media resource URLs (img, audio, video, source) to HTTPS.");
            case "INFO-STACK-TRACE" -> new GeneralizedText(
                    "Application stack trace or runtime error details disclosed",
                    "Baseline text response(s) expose recognizable server-side stack trace or runtime error details "
                            + "(CWE-209), aiding reconnaissance of internal paths, libraries, and framework code.",
                    "Suppress detailed stack traces in production responses, log diagnostics internally, and return generic error pages.");
            case "TLS-CERT-EXPIRING-SOON" -> new GeneralizedText(
                    "TLS leaf certificate expiring soon",
                    "One or more HTTPS endpoints present leaf TLS certificates approaching expiration.",
                    "Renew and deploy the TLS certificate before expiration and verify automated renewal jobs.");
            case "CK-BROAD-DOMAIN" -> new GeneralizedText(
                    "Cookie uses overly broad parent Domain scope",
                    "Set-Cookie headers specify a parent Domain attribute broader than the issuing host, exposing cookies to sibling subdomains.",
                    "Omit the Domain attribute to create host-only cookies unless cross-subdomain sharing is explicitly required.");
            default -> null;
        };
    }

    private record GeneralizedText(String title, String description, String remediation) {
    }
}
