package com.wireprism.config;

/**
 * Immutable validated configuration for WirePrism's opt-in bounded passive site crawler.
 */
public record CrawlConfig(
        boolean enabled,
        int maxPages,
        int maxDepth,
        int timeoutSec,
        boolean respectRobots
) {
    public static final int DEFAULT_MAX_PAGES = 25;
    public static final int MIN_MAX_PAGES = 1;
    public static final int MAX_MAX_PAGES = 200;

    public static final int DEFAULT_MAX_DEPTH = 2;
    public static final int MIN_MAX_DEPTH = 0;
    public static final int MAX_MAX_DEPTH = 5;

    public static final int DEFAULT_TIMEOUT_SEC = 60;
    public static final int MIN_TIMEOUT_SEC = 5;
    public static final int MAX_TIMEOUT_SEC = 300;

    public static final long DEFAULT_CRAWL_RATE_LIMIT_MS = 100L;
    public static final int MAX_QUERY_VARIANTS_PER_PATH = 3;

    public CrawlConfig {
        if (maxPages < MIN_MAX_PAGES || maxPages > MAX_MAX_PAGES) {
            throw new IllegalArgumentException(
                    "--max-pages must be between " + MIN_MAX_PAGES + " and " + MAX_MAX_PAGES + ".");
        }
        if (maxDepth < MIN_MAX_DEPTH || maxDepth > MAX_MAX_DEPTH) {
            throw new IllegalArgumentException(
                    "--max-depth must be between " + MIN_MAX_DEPTH + " and " + MAX_MAX_DEPTH + ".");
        }
        if (timeoutSec < MIN_TIMEOUT_SEC || timeoutSec > MAX_TIMEOUT_SEC) {
            throw new IllegalArgumentException(
                    "--crawl-timeout-sec must be between " + MIN_TIMEOUT_SEC + " and " + MAX_TIMEOUT_SEC + ".");
        }
    }

    public static CrawlConfig disabled() {
        return new CrawlConfig(false, DEFAULT_MAX_PAGES, DEFAULT_MAX_DEPTH, DEFAULT_TIMEOUT_SEC, true);
    }
}
