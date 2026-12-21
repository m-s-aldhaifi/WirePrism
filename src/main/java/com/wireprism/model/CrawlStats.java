package com.wireprism.model;

import java.util.List;
import java.util.Objects;

/**
 * Immutable statistics recorded during bounded passive site crawling.
 */
public record CrawlStats(
        boolean enabled,
        int seedCount,
        int pagesDiscovered,
        int pagesScanned,
        int pagesFailed,
        int skippedByRobots,
        int skippedBySafetyFilter,
        int skippedByAssetFilter,
        int skippedByQueryCap,
        int skippedByScope,
        int skippedByCap,
        int sitemapUrlsFound,
        int maxDepthReached,
        boolean timedOut,
        List<BodyCluster> identicalBodyClusters,
        List<String> skippedScopeSample,
        boolean authGateDetected,
        String authGateUrl,
        boolean jsShellDetected
) {
    public static final int MAX_SKIPPED_SCOPE_SAMPLE = 15;

    public CrawlStats {
        identicalBodyClusters = identicalBodyClusters == null ? List.of() : List.copyOf(identicalBodyClusters);
        skippedScopeSample = skippedScopeSample == null ? List.of() : List.copyOf(skippedScopeSample);
        authGateUrl = (!authGateDetected || authGateUrl == null || authGateUrl.isBlank()) ? null : authGateUrl;
    }

    /**
     * Backward-compatible constructor for callers/tests omitting {@code jsShellDetected}.
     */
    public CrawlStats(
            boolean enabled,
            int seedCount,
            int pagesDiscovered,
            int pagesScanned,
            int pagesFailed,
            int skippedByRobots,
            int skippedBySafetyFilter,
            int skippedByAssetFilter,
            int skippedByQueryCap,
            int skippedByScope,
            int skippedByCap,
            int sitemapUrlsFound,
            int maxDepthReached,
            boolean timedOut,
            List<BodyCluster> identicalBodyClusters,
            List<String> skippedScopeSample,
            boolean authGateDetected,
            String authGateUrl
    ) {
        this(
                enabled,
                seedCount,
                pagesDiscovered,
                pagesScanned,
                pagesFailed,
                skippedByRobots,
                skippedBySafetyFilter,
                skippedByAssetFilter,
                skippedByQueryCap,
                skippedByScope,
                skippedByCap,
                sitemapUrlsFound,
                maxDepthReached,
                timedOut,
                identicalBodyClusters,
                skippedScopeSample,
                authGateDetected,
                authGateUrl,
                false
        );
    }

    /**
     * Backward-compatible constructor for callers/tests omitting {@code authGateDetected} and {@code authGateUrl}.
     */
    public CrawlStats(
            boolean enabled,
            int seedCount,
            int pagesDiscovered,
            int pagesScanned,
            int pagesFailed,
            int skippedByRobots,
            int skippedBySafetyFilter,
            int skippedByAssetFilter,
            int skippedByQueryCap,
            int skippedByScope,
            int skippedByCap,
            int sitemapUrlsFound,
            int maxDepthReached,
            boolean timedOut,
            List<BodyCluster> identicalBodyClusters,
            List<String> skippedScopeSample
    ) {
        this(
                enabled,
                seedCount,
                pagesDiscovered,
                pagesScanned,
                pagesFailed,
                skippedByRobots,
                skippedBySafetyFilter,
                skippedByAssetFilter,
                skippedByQueryCap,
                skippedByScope,
                skippedByCap,
                sitemapUrlsFound,
                maxDepthReached,
                timedOut,
                identicalBodyClusters,
                skippedScopeSample,
                false,
                null
        );
    }

    /**
     * Backward-compatible constructor for callers/tests omitting {@code skippedScopeSample}.
     */
    public CrawlStats(
            boolean enabled,
            int seedCount,
            int pagesDiscovered,
            int pagesScanned,
            int pagesFailed,
            int skippedByRobots,
            int skippedBySafetyFilter,
            int skippedByAssetFilter,
            int skippedByQueryCap,
            int skippedByScope,
            int skippedByCap,
            int sitemapUrlsFound,
            int maxDepthReached,
            boolean timedOut,
            List<BodyCluster> identicalBodyClusters
    ) {
        this(
                enabled,
                seedCount,
                pagesDiscovered,
                pagesScanned,
                pagesFailed,
                skippedByRobots,
                skippedBySafetyFilter,
                skippedByAssetFilter,
                skippedByQueryCap,
                skippedByScope,
                skippedByCap,
                sitemapUrlsFound,
                maxDepthReached,
                timedOut,
                identicalBodyClusters,
                List.of(),
                false,
                null
        );
    }

    public static CrawlStats disabled() {
        return new CrawlStats(false, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, false, List.of(), List.of(), false, null, false);
    }

    /**
     * Cluster of distinct HTML routes sharing the exact same body SHA-256 hash prefix,
     * typically indicating a client-side SPA catch-all fallback route.
     */
    public record BodyCluster(String bodyHashPrefix, int count, List<String> urls) {
        public BodyCluster {
            Objects.requireNonNull(bodyHashPrefix, "bodyHashPrefix must not be null");
            urls = urls == null ? List.of() : List.copyOf(urls);
        }
    }
}
