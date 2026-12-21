package com.wireprism.modules;

import com.wireprism.config.Sanitizer;
import com.wireprism.model.Confidence;
import com.wireprism.model.CvssV31Calculator;
import com.wireprism.model.Finding;
import com.wireprism.model.HttpResponse;
import com.wireprism.model.Severity;
import com.wireprism.model.TargetEndpoint;
import com.wireprism.model.TlsSessionInfo;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Strictly passive TLS handshake metadata auditor inspecting the {@link TlsSessionInfo}
 * snapshot already captured during the single baseline HTTPS response (zero extra sockets,
 * zero trust relaxation, zero active cipher probing).
 */
public final class TlsPostureAuditor implements VulnerabilityModule {
    public static final String ID = "tls";
    private static final long HSTS_PRELOAD_MIN_MAX_AGE = 31_536_000L; // 1 year
    private static final Pattern HSTS_MAX_AGE = Pattern.compile("(?i)(?:^|;)\\s*max-age\\s*=\\s*([^;\\s]+)");
    private static final Pattern HSTS_INCLUDE_SUBDOMAINS = Pattern.compile("(?i)(?:^|;)\\s*includesubdomains\\s*(?:;|$)");
    private static final Pattern HSTS_PRELOAD = Pattern.compile("(?i)(?:^|;)\\s*preload\\s*(?:;|$)");

    @Override
    public String id() {
        return ID;
    }

    @Override
    public String name() {
        return "Passive TLS Posture Auditor";
    }

    @Override
    public String description() {
        return "PASSIVE ONLY — inspects TLS protocol, cipher suite, leaf certificate expiry/signature, "
                + "and HSTS preload-directive readiness from the existing HTTPS handshake (zero extra requests).";
    }

    @Override
    public List<Finding> scan(TargetEndpoint target, HttpResponse response) {
        if (response == null || !"https".equalsIgnoreCase(response.finalUri().getScheme())) {
            return List.of();
        }
        return evaluate(target.sanitizedUrl(), response.tlsSessionInfo(), Instant.now(), response);
    }

    /**
     * Pure evaluation helper allowing deterministic unit tests of legacy protocols, weak ciphers,
     * expired/expiring certificates, and weak signature algorithms without relaxing live TLS trust.
     */
    public List<Finding> evaluate(String url, TlsSessionInfo tls, Instant now, HttpResponse response) {
        List<Finding> findings = new ArrayList<>();
        Instant clock = now == null ? Instant.now() : now;

        if (tls != null) {
            String protocol = tls.protocol();
            String cipher = tls.cipherSuite();

            if (isLegacyProtocol(protocol)) {
                findings.add(new Finding(
                        "TLS-LEGACY-PROTOCOL",
                        ID,
                        "Legacy TLS/SSL protocol negotiated",
                        Severity.HIGH,
                        Confidence.HIGH,
                        CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N"),
                        url,
                        Sanitizer.sanitizeEvidence("Protocol: " + protocol),
                        "The endpoint negotiated '" + Sanitizer.stripControlAndAnsi(protocol)
                                + "', which is deprecated (RFC 8996) and vulnerable to known protocol weaknesses.",
                        "Disable SSLv2, SSLv3, TLS 1.0, and TLS 1.1; configure TLS 1.2 and TLS 1.3 only.",
                        List.of("CWE-327"),
                        List.of("https://cwe.mitre.org/data/definitions/327.html")
                ));
            }

            if (isWeakCipher(cipher)) {
                findings.add(new Finding(
                        "TLS-WEAK-CIPHER",
                        ID,
                        "Weak TLS cipher suite negotiated",
                        Severity.MEDIUM,
                        Confidence.HIGH,
                        CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N"),
                        url,
                        Sanitizer.sanitizeEvidence("Cipher suite: " + cipher),
                        "The negotiated TLS cipher suite '" + Sanitizer.stripControlAndAnsi(cipher)
                                + "' uses weak, legacy, anonymous, or broken cryptographic primitives.",
                        "Prefer modern AEAD cipher suites (AES-GCM, ChaCha20-Poly1305) with forward secrecy (ECDHE/TLS 1.3).",
                        List.of("CWE-326", "CWE-327"),
                        List.of(
                                "https://cwe.mitre.org/data/definitions/326.html",
                                "https://cwe.mitre.org/data/definitions/327.html"
                        )
                ));
            }

            Long daysRemaining = resolveDaysRemaining(tls, clock);
            if (daysRemaining != null) {
                if (daysRemaining < 0L) {
                    findings.add(new Finding(
                            "TLS-CERT-EXPIRED",
                            ID,
                            "TLS leaf certificate is expired",
                            Severity.HIGH,
                            Confidence.HIGH,
                            CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:N"),
                            url,
                            Sanitizer.sanitizeEvidence("Leaf certificate expired (daysUntilExpiry=" + daysRemaining
                                    + (tls.certNotAfter() == null ? "" : ", notAfter=" + tls.certNotAfter()) + ")"),
                            "The leaf X.509 certificate presented by the server has passed its notAfter timestamp. "
                                    + "Browsers and API clients reject expired certificates.",
                            "Renew and deploy a valid TLS certificate immediately and verify automated renewal monitoring.",
                            List.of("CWE-295"),
                            List.of("https://cwe.mitre.org/data/definitions/295.html")
                    ));
                } else if (daysRemaining <= 30L) {
                    Severity sev = daysRemaining <= 7L ? Severity.MEDIUM : Severity.LOW;
                    String vector = sev == Severity.MEDIUM
                            ? "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H"
                            : "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L";
                    findings.add(new Finding(
                            "TLS-CERT-EXPIRING-SOON",
                            ID,
                            sev == Severity.MEDIUM
                                    ? "TLS leaf certificate expiring within 7 days"
                                    : "TLS leaf certificate expiring within 30 days",
                            sev,
                            Confidence.HIGH,
                            CvssV31Calculator.assess(vector),
                            url,
                            Sanitizer.sanitizeEvidence("Leaf certificate expires in " + daysRemaining + " day(s)"
                                    + (tls.certNotAfter() == null ? "" : " (notAfter=" + tls.certNotAfter() + ")")),
                            "The leaf X.509 certificate will expire in " + daysRemaining
                                    + " day(s), risking service outages and client trust failures if not renewed.",
                            "Renew and deploy the TLS certificate before expiration and confirm automated renewal alerts.",
                            List.of("CWE-298"),
                            List.of("https://cwe.mitre.org/data/definitions/298.html")
                    ));
                }
            }

            if (isWeakSignatureAlgorithm(tls.sigAlgName())) {
                findings.add(new Finding(
                        "TLS-WEAK-CERT-SIG",
                        ID,
                        "TLS leaf certificate uses weak signature algorithm",
                        Severity.MEDIUM,
                        Confidence.HIGH,
                        CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N"),
                        url,
                        Sanitizer.sanitizeEvidence("Signature algorithm: " + tls.sigAlgName()),
                        "The leaf certificate is signed with a deprecated algorithm ('"
                                + Sanitizer.stripControlAndAnsi(tls.sigAlgName())
                                + "') vulnerable to collision attacks.",
                        "Re-issue the certificate using SHA-256 (or stronger) with RSA >= 2048-bit or ECDSA P-256/P-384.",
                        List.of("CWE-327"),
                        List.of("https://cwe.mitre.org/data/definitions/327.html")
                ));
            }
        }

        if (response != null) {
            auditHstsPreloadReadiness(url, response, findings);
        }
        return findings;
    }

    private void auditHstsPreloadReadiness(String url, HttpResponse response, List<Finding> findings) {
        if (!"https".equalsIgnoreCase(response.finalUri().getScheme())) {
            return;
        }
        List<String> hstsHeaders = response.headers("strict-transport-security").stream()
                .filter(v -> v != null && !v.isBlank())
                .toList();
        if (hstsHeaders.isEmpty()) {
            return;
        }
        String raw = hstsHeaders.getFirst();
        String bounded = raw.length() > 512 ? raw.substring(0, 512) : raw;
        Long maxAge = extractSingleNumericMaxAge(bounded);
        if (maxAge == null || maxAge < HSTS_PRELOAD_MIN_MAX_AGE) {
            return;
        }
        boolean hasIncludeSubdomains = HSTS_INCLUDE_SUBDOMAINS.matcher(bounded).find();
        boolean hasPreload = HSTS_PRELOAD.matcher(bounded).find();
        if (hasIncludeSubdomains && hasPreload) {
            return;
        }
        String note;
        if (hasPreload) {
            note = "Strict-Transport-Security sets 'preload' with max-age >= 31536000s, but omits 'includeSubDomains' "
                    + "(required for browser preload eligibility). WirePrism does not check live browser preload-list enrollment.";
        } else if (!hasIncludeSubdomains) {
            note = "Strict-Transport-Security sets max-age >= 31536000s, but omits 'includeSubDomains' and 'preload'. "
                    + "WirePrism does not check live browser preload-list enrollment.";
        } else {
            note = "Strict-Transport-Security sets max-age >= 31536000s and 'includeSubDomains', but omits 'preload'. "
                    + "This is informational only; WirePrism does not check live browser preload-list enrollment.";
        }
        findings.add(new Finding(
                "TLS-HSTS-PRELOAD-HINT",
                ID,
                "HSTS header omits preload readiness directive(s)",
                Severity.INFO,
                Confidence.HIGH,
                CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:N/A:N"),
                url,
                Sanitizer.sanitizeEvidence("Strict-Transport-Security: " + bounded),
                note,
                "If full subdomain HTTPS commitment is intended, add 'includeSubDomains; preload' after confirming all subdomains serve valid HTTPS.",
                List.of(),
                List.of()
        ));
    }

    private static Long resolveDaysRemaining(TlsSessionInfo tls, Instant now) {
        if (tls.certNotAfter() != null) {
            return TlsSessionInfo.computeDaysUntilExpiry(tls.certNotAfter(), now);
        }
        return tls.daysUntilExpiry();
    }

    private static Long extractSingleNumericMaxAge(String headerValue) {
        Matcher m = HSTS_MAX_AGE.matcher(headerValue);
        if (!m.find()) {
            return null;
        }
        String token = m.group(1).trim();
        if (token.length() >= 2 && token.startsWith("\"") && token.endsWith("\"")) {
            token = token.substring(1, token.length() - 1);
        }
        if (token.isEmpty() || !token.chars().allMatch(c -> c >= '0' && c <= '9')) {
            return null;
        }
        try {
            return Long.parseLong(token);
        } catch (NumberFormatException ex) {
            return null;
        }
    }

    static boolean isLegacyProtocol(String protocol) {
        if (protocol == null || protocol.isBlank()) {
            return false;
        }
        String norm = protocol.trim().toLowerCase(Locale.ROOT);
        return "sslv2".equals(norm)
                || "sslv3".equals(norm)
                || "tlsv1".equals(norm)
                || "tlsv1.0".equals(norm)
                || "tlsv1.1".equals(norm);
    }

    static boolean isWeakCipher(String cipherSuite) {
        if (cipherSuite == null || cipherSuite.isBlank()) {
            return false;
        }
        String upper = cipherSuite.trim().toUpperCase(Locale.ROOT);
        return upper.contains("_NULL_")
                || upper.contains("_EXPORT_")
                || upper.contains("_DES_")
                || upper.contains("_3DES_")
                || upper.contains("_RC4_")
                || upper.contains("_ANON_")
                || upper.contains("MD5");
    }

    static boolean isWeakSignatureAlgorithm(String sigAlgName) {
        if (sigAlgName == null || sigAlgName.isBlank()) {
            return false;
        }
        String upper = sigAlgName.trim().toUpperCase(Locale.ROOT);
        return upper.contains("SHA1") || upper.contains("MD5");
    }
}
