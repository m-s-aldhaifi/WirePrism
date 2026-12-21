package com.wireprism.engine;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Strictly linear, bounded {@code robots.txt} parser supporting {@code User-agent: *} and
 * {@code User-agent: WirePrism} {@code Disallow:} prefix matching plus {@code Sitemap:} URLs.
 * Zero backtracking regexes.
 */
public final class RobotsTxtParser {
    public static final int MAX_BYTES = 65_536; // 64 KiB
    private static final int MAX_DISALLOW_RULES = 500;
    private static final int MAX_SITEMAP_URLS = 20;

    private final List<String> disallowPrefixes;
    private final List<String> sitemapUrls;

    private RobotsTxtParser(List<String> disallowPrefixes, List<String> sitemapUrls) {
        this.disallowPrefixes = List.copyOf(disallowPrefixes);
        this.sitemapUrls = List.copyOf(sitemapUrls);
    }

    public static RobotsTxtParser empty() {
        return new RobotsTxtParser(List.of(), List.of());
    }

    public static RobotsTxtParser parse(String content) {
        if (content == null || content.isEmpty()) {
            return empty();
        }
        String bounded = content.length() > MAX_BYTES ? content.substring(0, MAX_BYTES) : content;
        if (bounded.startsWith("\uFEFF")) {
            bounded = bounded.substring(1);
        }

        List<String> starDisallow = new ArrayList<>();
        List<String> specificDisallow = new ArrayList<>();
        Set<String> sitemaps = new LinkedHashSet<>();

        boolean groupHasDirective = false;
        boolean groupMatchesStar = false;
        boolean groupMatchesSpecific = false;

        int start = 0;
        int len = bounded.length();
        while (start <= len) {
            int nl = bounded.indexOf('\n', start);
            int end = nl < 0 ? len : nl;
            String line = bounded.substring(start, end);
            start = nl < 0 ? len + 1 : nl + 1;

            int commentIdx = line.indexOf('#');
            if (commentIdx >= 0) {
                line = line.substring(0, commentIdx);
            }
            line = line.trim();
            if (line.isEmpty()) {
                continue;
            }
            int colon = line.indexOf(':');
            if (colon <= 0) {
                continue;
            }
            String field = line.substring(0, colon).trim().toLowerCase(Locale.ROOT);
            String value = line.substring(colon + 1).trim();

            if ("sitemap".equals(field)) {
                if (!value.isEmpty() && sitemaps.size() < MAX_SITEMAP_URLS) {
                    sitemaps.add(value);
                }
                continue;
            }

            if ("user-agent".equals(field)) {
                if (groupHasDirective) {
                    groupHasDirective = false;
                    groupMatchesStar = false;
                    groupMatchesSpecific = false;
                }
                String agent = value.toLowerCase(Locale.ROOT);
                if ("*".equals(agent)) {
                    groupMatchesStar = true;
                } else if ("wireprism".equals(agent)) {
                    groupMatchesSpecific = true;
                }
                continue;
            }

            if ("disallow".equals(field)) {
                groupHasDirective = true;
                if (value.isEmpty()) {
                    continue;
                }
                String normalizedRule = value.startsWith("/") ? value : "/" + value;
                if (groupMatchesSpecific && specificDisallow.size() < MAX_DISALLOW_RULES) {
                    specificDisallow.add(normalizedRule);
                } else if (groupMatchesStar && starDisallow.size() < MAX_DISALLOW_RULES) {
                    starDisallow.add(normalizedRule);
                }
                continue;
            }

            if ("allow".equals(field) || "crawl-delay".equals(field)) {
                groupHasDirective = true;
            }
        }

        List<String> effective = new ArrayList<>();
        effective.addAll(starDisallow);
        effective.addAll(specificDisallow);
        return new RobotsTxtParser(effective, List.copyOf(sitemaps));
    }

    public List<String> disallowPrefixes() {
        return disallowPrefixes;
    }

    public List<String> sitemapUrls() {
        return sitemapUrls;
    }

    /**
     * Checks literal prefix (and optional {@code $} end-anchor) match against path+query.
     */
    public boolean isDisallowed(String rawPathAndQuery) {
        if (disallowPrefixes.isEmpty() || rawPathAndQuery == null || rawPathAndQuery.isEmpty()) {
            return false;
        }
        String target = rawPathAndQuery.startsWith("/") ? rawPathAndQuery : "/" + rawPathAndQuery;
        for (String rule : disallowPrefixes) {
            if (rule.endsWith("$") && rule.length() > 1) {
                String exact = rule.substring(0, rule.length() - 1);
                if (target.equals(exact)) {
                    return true;
                }
            } else if (target.startsWith(rule)) {
                return true;
            }
        }
        return false;
    }
}
