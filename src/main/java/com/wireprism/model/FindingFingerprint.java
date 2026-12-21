package com.wireprism.model;

import com.wireprism.config.Sanitizer;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

/**
 * Shared deterministic SHA-256 finding fingerprint aligned with {@code wireprismFingerprint/v1}
 * in SARIF 2.1.0 and used by {@code --baseline} CI/CD diffing.
 */
public final class FindingFingerprint {
    private FindingFingerprint() {
    }

    public static String of(Finding finding) {
        if (finding == null) {
            throw new IllegalArgumentException("finding must not be null");
        }
        return of(finding.ruleId(), finding.targetUrl(), finding.evidence());
    }

    public static String of(String ruleId, String targetUrl, String evidence) {
        String safeRule = ruleId == null ? "" : ruleId;
        String normalizedUrl = Sanitizer.sanitizeUrl(targetUrl == null ? "" : targetUrl);
        String normalizedEvidence = Sanitizer.sanitizeEvidence(evidence == null ? "" : evidence);
        String key = safeRule.length() + ":" + safeRule
                + "|" + normalizedUrl.length() + ":" + normalizedUrl
                + "|" + normalizedEvidence.length() + ":" + normalizedEvidence;
        return sha256Hex(key);
    }

    public static String fromDeduplicationKey(String deduplicationKey) {
        return sha256Hex(deduplicationKey == null ? "" : deduplicationKey);
    }

    private static String sha256Hex(String input) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(input.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable in JVM.", ex);
        }
    }
}
