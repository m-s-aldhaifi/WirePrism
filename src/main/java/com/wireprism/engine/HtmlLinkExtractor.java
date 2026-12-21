package com.wireprism.engine;

import com.wireprism.config.Sanitizer;
import com.wireprism.config.ScopeValidator;
import com.wireprism.config.ScopeViolationException;
import com.wireprism.modules.HtmlTagScanner;

import java.net.URI;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Strictly passive, single-pass HTML link extractor reusing {@link HtmlTagScanner}.
 * Extracts {@code <a href>}, {@code <area href>}, and {@code <link rel="canonical" href>}
 * while ignoring comments, {@code <script>}, {@code <style>}, {@code <noscript>},
 * {@code <textarea>}, and non-HTTP schemes.
 */
public final class HtmlLinkExtractor {
    public static final int MAX_SCAN_CHARS = 524_288; // 512 KiB
    private static final int MAX_LINKS_PER_PAGE = 500;

    private static final List<String> IGNORED_SCHEMES = List.of(
            "javascript:", "mailto:", "tel:", "data:", "blob:", "file:", "ftp:", "vbscript:"
    );

    private HtmlLinkExtractor() {
    }

    public static List<URI> extractLinks(String htmlBody, URI pageUri) {
        if (htmlBody == null || htmlBody.isEmpty() || pageUri == null) {
            return List.of();
        }
        String pageOrigin = SiteCrawler.originKey(pageUri);
        URI[] baseUriHolder = {pageUri};
        boolean[] baseLocked = {false};
        Set<URI> links = new LinkedHashSet<>();

        HtmlTagScanner.scan(htmlBody, MAX_SCAN_CHARS, (tag, attrs) -> {
            if (links.size() >= MAX_LINKS_PER_PAGE) {
                return false;
            }
            if ("base".equals(tag)) {
                if (!baseLocked[0]) {
                    String rawBase = attrs.get("href");
                    if (rawBase != null && !rawBase.isBlank()) {
                        // Lock on the first <base href> per HTML5 so a blocked cross-origin <base>
                        // never falls through to a later <base> element.
                        baseLocked[0] = true;
                        URI resolvedBase = resolveCandidate(pageUri, rawBase);
                        if (resolvedBase != null && pageOrigin.equals(SiteCrawler.originKey(resolvedBase))) {
                            baseUriHolder[0] = resolvedBase;
                        }
                    }
                }
                return true;
            }
            if ("a".equals(tag) || "area".equals(tag)) {
                addIfValid(baseUriHolder[0], attrs.get("href"), links);
            } else if ("link".equals(tag)) {
                String rel = attrs.get("rel");
                if (hasRelToken(rel, "canonical")) {
                    addIfValid(baseUriHolder[0], attrs.get("href"), links);
                }
            }
            return links.size() < MAX_LINKS_PER_PAGE;
        });

        return List.copyOf(links);
    }

    private static void addIfValid(URI baseUri, String rawHref, Set<URI> links) {
        URI resolved = resolveCandidate(baseUri, rawHref);
        if (resolved != null) {
            links.add(resolved);
        }
    }

    private static URI resolveCandidate(URI baseUri, String rawHref) {
        if (rawHref == null) {
            return null;
        }
        String trimmed = rawHref.trim();
        if (trimmed.isEmpty() || trimmed.startsWith("#")) {
            return null;
        }
        if (Sanitizer.containsControlChars(trimmed) || trimmed.indexOf('\\') >= 0) {
            return null;
        }
        String lower = trimmed.toLowerCase(Locale.ROOT);
        for (String scheme : IGNORED_SCHEMES) {
            if (lower.startsWith(scheme)) {
                return null;
            }
        }
        try {
            // Strip fragment before resolving so #section links never create fake variants.
            int hashIdx = trimmed.indexOf('#');
            String withoutFragment = hashIdx >= 0 ? trimmed.substring(0, hashIdx) : trimmed;
            if (withoutFragment.isEmpty()) {
                return null;
            }
            URI resolved = baseUri.resolve(withoutFragment);
            String scheme = resolved.getScheme();
            if (scheme == null) {
                return null;
            }
            String lowerScheme = scheme.toLowerCase(Locale.ROOT);
            if (!"http".equals(lowerScheme) && !"https".equals(lowerScheme)) {
                return null;
            }
            return ScopeValidator.normalizeAndValidateUri(resolved.toString());
        } catch (IllegalArgumentException | ScopeViolationException ex) {
            return null;
        }
    }

    private static boolean hasRelToken(String rel, String targetLower) {
        if (rel == null || rel.isBlank()) {
            return false;
        }
        int start = 0;
        int len = rel.length();
        while (start < len) {
            while (start < len && Character.isWhitespace(rel.charAt(start))) {
                start++;
            }
            int end = start;
            while (end < len && !Character.isWhitespace(rel.charAt(end))) {
                end++;
            }
            if (end > start && rel.substring(start, end).equalsIgnoreCase(targetLower)) {
                return true;
            }
            start = end;
        }
        return false;
    }
}
