package com.wireprism.modules;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Shared, bounded, ReDoS-safe Content-Security-Policy (CSP) parser handling comma-combined
 * policies, multiple enforcing headers, and CSP Level 3 directive fallback.
 */
public final class CspParser {
    private static final int MAX_HEADER_CHARS = 16_384;

    // Nonce and hash formats per CSP Level 2/3 (ASCII case-insensitive prefixes, strictly bounded, zero backtracking risk).
    private static final Pattern NONCE_SOURCE = Pattern.compile(
            "^'nonce-[A-Za-z0-9+/=_-]{1,256}'$", Pattern.CASE_INSENSITIVE);
    private static final Pattern HASH_SOURCE = Pattern.compile(
            "^'sha(?:256|384|512)-[A-Za-z0-9+/=_-]{1,128}'$", Pattern.CASE_INSENSITIVE);

    private CspParser() {
    }

    public static List<Map<String, List<String>>> parsePolicies(List<String> headerValues) {
        if (headerValues == null || headerValues.isEmpty()) {
            return List.of();
        }
        List<Map<String, List<String>>> policies = new ArrayList<>();
        for (String headerValue : headerValues) {
            if (headerValue == null || headerValue.isBlank()) {
                continue;
            }
            String bounded = headerValue.length() > MAX_HEADER_CHARS
                    ? headerValue.substring(0, MAX_HEADER_CHARS)
                    : headerValue;
            // Per Fetch/CSP spec, comma-separated header values represent separate policies.
            for (String rawPolicy : splitPolicies(bounded)) {
                Map<String, List<String>> directives = parseSinglePolicy(rawPolicy);
                if (!directives.isEmpty()) {
                    policies.add(directives);
                }
            }
        }
        return policies;
    }

    static Optional<EffectiveDirective> resolveScriptDirective(Map<String, List<String>> policy) {
        if (policy.containsKey("script-src-elem")) {
            return Optional.of(new EffectiveDirective("script-src-elem", policy.get("script-src-elem")));
        }
        if (policy.containsKey("script-src")) {
            return Optional.of(new EffectiveDirective("script-src", policy.get("script-src")));
        }
        if (policy.containsKey("default-src")) {
            return Optional.of(new EffectiveDirective("default-src", policy.get("default-src")));
        }
        return Optional.empty();
    }

    static boolean containsNonceOrHash(List<String> sources) {
        for (String token : sources) {
            if (NONCE_SOURCE.matcher(token).matches() || HASH_SOURCE.matcher(token).matches()) {
                return true;
            }
        }
        return false;
    }

    private static List<String> splitPolicies(String value) {
        List<String> result = new ArrayList<>();
        int start = 0;
        for (int i = 0; i < value.length(); i++) {
            if (value.charAt(i) == ',') {
                String segment = value.substring(start, i).trim();
                if (!segment.isEmpty()) {
                    result.add(segment);
                }
                start = i + 1;
            }
        }
        String last = value.substring(start).trim();
        if (!last.isEmpty()) {
            result.add(last);
        }
        return result;
    }

    private static Map<String, List<String>> parseSinglePolicy(String rawPolicy) {
        Map<String, List<String>> directives = new LinkedHashMap<>();
        String[] segments = rawPolicy.split(";");
        for (String segment : segments) {
            String trimmed = segment.trim();
            if (trimmed.isEmpty()) {
                continue;
            }
            String[] tokens = trimmed.split("\\s+");
            String name = tokens[0].toLowerCase(Locale.ROOT);
            // Per CSP spec, the first occurrence of a directive within a policy wins.
            if (directives.containsKey(name)) {
                continue;
            }
            List<String> values = new ArrayList<>(Math.max(0, tokens.length - 1));
            for (int i = 1; i < tokens.length; i++) {
                String tok = tokens[i].trim();
                if (!tok.isEmpty()) {
                    values.add(tok);
                }
            }
            directives.put(name, Collections.unmodifiableList(values));
        }
        return directives;
    }

    record EffectiveDirective(String name, List<String> sources) {
    }
}
