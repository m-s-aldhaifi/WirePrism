package com.wireprism.modules;

import com.wireprism.config.Sanitizer;
import com.wireprism.model.HttpResponse;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;

/**
 * Bounded, strictly linear extractor for defensive HTML {@code <meta>} tags
 * ({@code http-equiv="Content-Security-Policy"} and {@code name="referrer"}).
 */
public final class HtmlMetaExtractor {
    public static final int MAX_SCAN_CHARS = 262_144; // 256 KiB
    public static final int MAX_CSP_META_TAGS = 8;
    public static final int MAX_CSP_TOTAL_CHARS = 16_384;
    public static final int MAX_REFERRER_META_TAGS = 8;

    private static final Set<String> VALID_REFERRER_POLICIES = Set.of(
            "no-referrer",
            "no-referrer-when-downgrade",
            "same-origin",
            "origin",
            "strict-origin",
            "origin-when-cross-origin",
            "strict-origin-when-cross-origin"
    );

    private HtmlMetaExtractor() {
    }

    public record MetaTags(List<String> cspPolicies, List<String> referrerPolicies) {
        public MetaTags {
            cspPolicies = cspPolicies == null ? List.of() : List.copyOf(cspPolicies);
            referrerPolicies = referrerPolicies == null ? List.of() : List.copyOf(referrerPolicies);
        }

        public Optional<String> firstValidReferrerPolicy() {
            for (String candidate : referrerPolicies) {
                if (isValidReferrerPolicy(candidate)) {
                    return Optional.of(candidate.trim().toLowerCase(Locale.ROOT));
                }
            }
            return Optional.empty();
        }
    }

    public static MetaTags extract(HttpResponse response) {
        if (response == null || !Sanitizer.isHtmlContentType(response.contentType())) {
            return new MetaTags(List.of(), List.of());
        }
        return extract(response.body());
    }

    public static MetaTags extract(String htmlBody) {
        if (htmlBody == null || htmlBody.isEmpty()) {
            return new MetaTags(List.of(), List.of());
        }
        List<String> cspPolicies = new ArrayList<>();
        List<String> referrerPolicies = new ArrayList<>();
        int[] cspTotalChars = {0};

        HtmlTagScanner.scan(htmlBody, MAX_SCAN_CHARS, (tag, attrs) -> {
            if (!"meta".equals(tag)) {
                return true;
            }
            String content = attrs.get("content");
            if (content == null || content.isBlank()) {
                return true;
            }
            String httpEquiv = attrs.get("http-equiv");
            if (httpEquiv != null
                    && "content-security-policy".equalsIgnoreCase(httpEquiv.trim())
                    && cspPolicies.size() < MAX_CSP_META_TAGS
                    && cspTotalChars[0] < MAX_CSP_TOTAL_CHARS) {
                int remaining = MAX_CSP_TOTAL_CHARS - cspTotalChars[0];
                String trimmed = content.trim();
                String bounded = trimmed.length() > remaining ? trimmed.substring(0, remaining) : trimmed;
                if (!bounded.isEmpty()) {
                    cspPolicies.add(bounded);
                    cspTotalChars[0] += bounded.length();
                }
            }
            String name = attrs.get("name");
            if (name != null
                    && "referrer".equalsIgnoreCase(name.trim())
                    && referrerPolicies.size() < MAX_REFERRER_META_TAGS) {
                referrerPolicies.add(content.trim());
            }
            return cspPolicies.size() < MAX_CSP_META_TAGS || referrerPolicies.size() < MAX_REFERRER_META_TAGS;
        });

        return new MetaTags(cspPolicies, referrerPolicies);
    }

    public static boolean isValidReferrerPolicy(String value) {
        if (value == null || value.isBlank()) {
            return false;
        }
        String lower = value.trim().toLowerCase(Locale.ROOT);
        return VALID_REFERRER_POLICIES.contains(lower);
    }
}
