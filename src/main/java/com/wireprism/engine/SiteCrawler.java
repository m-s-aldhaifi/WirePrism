package com.wireprism.engine;

import com.wireprism.config.CrawlConfig;
import com.wireprism.config.Sanitizer;
import com.wireprism.config.ScanConfig;
import com.wireprism.config.ScopeValidator;
import com.wireprism.config.ScopeViolationException;
import com.wireprism.http.HttpClientService;
import com.wireprism.model.CrawlStats;
import com.wireprism.model.HttpMethod;
import com.wireprism.model.HttpRequest;
import com.wireprism.model.HttpResponse;
import com.wireprism.model.TargetEndpoint;
import com.wireprism.model.TargetError;
import com.wireprism.model.TargetScanResult;
import com.wireprism.modules.HtmlTagScanner;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Future;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.BiFunction;

/**
 * Bounded, strictly passive BFS site crawler discovering in-scope pages via {@code robots.txt},
 * XXE-hardened {@code sitemap.xml}, and already-fetched HTML responses (zero double-fetching,
 * zero brute-forcing, zero JS execution, zero form submissions).
 */
public final class SiteCrawler {
    private static final Logger log = LoggerFactory.getLogger(SiteCrawler.class);

    private static final Set<String> DANGEROUS_PATH_SEGMENTS = Set.of(
            "log-out", "sign-out", "cancel-account", "reset-password"
    );
    private static final Set<String> DANGEROUS_PATH_TOKENS = Set.of(
            "logout", "signout", "delete", "remove", "destroy",
            "unsubscribe", "checkout", "pay", "purchase"
    );
    private static final Set<String> STATIC_ASSET_EXTENSIONS = Set.of(
            ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico",
            ".css", ".js", ".mjs", ".cjs", ".map",
            ".woff", ".woff2", ".ttf", ".otf", ".eot",
            ".pdf", ".zip", ".tar", ".gz", ".bz2", ".7z",
            ".mp4", ".mp3", ".wav", ".avi", ".mov", ".webm",
            ".exe", ".dmg", ".iso"
    );
    private static final Set<String> SAFETY_QUERY_PARAMS = Set.of(
            "token", "session", "sessionid", "phpsessid", "jsessionid",
            "sid", "csrf", "nonce", "code", "auth", "logout"
    );
    private static final Set<String> ACTION_QUERY_KEYS = Set.of(
            "action", "do", "op", "cmd"
    );
    private static final Set<String> DANGEROUS_ACTION_VALUES = Set.of(
            "logout", "log-out", "signout", "sign-out", "delete", "remove",
            "destroy", "unsubscribe", "cancel-account", "reset-password", "checkout", "pay", "purchase"
    );
    private static final Set<String> TRACKING_QUERY_PARAMS = Set.of(
            "fbclid", "gclid", "msclkid", "_ga"
    );
    private static final Set<String> AUTH_GATE_EXACT_PATHS = Set.of(
            "/login", "/signin", "/sign-in", "/auth/login",
            "/account/login", "/accounts/login", "/sso", "/wp-login.php", "/user/login"
    );
    private static final Set<String> AUTH_GATE_TAIL_SEGMENTS = Set.of(
            "login", "signin", "sign-in", "sso", "wp-login.php"
    );

    private final HttpClientService httpClient;
    private final ScopeValidator scopeValidator;
    private final ScanConfig config;
    private final CrawlConfig crawlConfig;
    private final ExecutorService executor;
    private final Semaphore concurrencyLimiter;
    private final ScanEngine.RateLimiter rateLimiter;
    private final BiFunction<TargetEndpoint, HttpResponse, TargetScanResult> analyzer;

    SiteCrawler(
            HttpClientService httpClient,
            ScopeValidator scopeValidator,
            ScanConfig config,
            ExecutorService executor,
            Semaphore concurrencyLimiter,
            ScanEngine.RateLimiter rateLimiter,
            BiFunction<TargetEndpoint, HttpResponse, TargetScanResult> analyzer
    ) {
        this.httpClient = httpClient;
        this.scopeValidator = scopeValidator;
        this.config = config;
        this.crawlConfig = config.crawlConfig();
        this.executor = executor;
        this.concurrencyLimiter = concurrencyLimiter;
        this.rateLimiter = rateLimiter;
        this.analyzer = analyzer;
    }

    record CrawlOutcome(
            List<TargetScanResult> results,
            List<TargetError> errors,
            CrawlStats stats
    ) {
    }

    CrawlOutcome crawl() {
        long deadlineNanos = System.nanoTime() + TimeUnit.SECONDS.toNanos(crawlConfig.timeoutSec());
        long perTargetTimeoutSec = ScanEngine.computePerTargetTimeoutSec(config);

        Set<String> allowedOrigins = new LinkedHashSet<>();
        Map<String, URI> seedOriginUris = new LinkedHashMap<>();
        for (TargetEndpoint seed : config.targets()) {
            String origin = originKey(seed.uri());
            allowedOrigins.add(origin);
            seedOriginUris.putIfAbsent(origin, originRootUri(seed.uri()));
            if (config.includeWww()) {
                addWwwSiblingOrigin(seed.uri(), allowedOrigins);
            }
        }

        Set<String> visitedDedupKeys = new LinkedHashSet<>();
        Set<String> seenDiscoveryKeys = new LinkedHashSet<>();
        Map<String, Integer> queryVariantCounts = new LinkedHashMap<>();
        Map<String, RobotsTxtParser> robotsByOrigin = new LinkedHashMap<>();
        Deque<CrawlCandidate> queue = new ArrayDeque<>();

        int seedCount = 0;
        int pagesDiscovered = 0;
        int pagesScanned = 0;
        int pagesFailed = 0;
        int skippedByRobots = 0;
        int skippedBySafetyFilter = 0;
        int skippedByAssetFilter = 0;
        int skippedByQueryCap = 0;
        int skippedByScope = 0;
        int skippedByCap = 0;
        int sitemapUrlsFound = 0;
        int maxDepthReached = 0;
        boolean timedOut = false;
        Set<String> skippedScopeSample = new LinkedHashSet<>();

        List<TargetScanResult> results = new ArrayList<>();
        List<TargetError> errors = new ArrayList<>();
        String singlePageHtmlBody = null;
        URI singlePageFinalUri = null;
        int singlePageInternalLinks = -1;

        // 1. Seed URLs (depth 0 — always accepted up to maxPages? Seeds are user-supplied, so enqueue them).
        for (TargetEndpoint seed : config.targets()) {
            String key = canonicalDedupKey(seed.uri());
            if (visitedDedupKeys.add(key)) {
                seenDiscoveryKeys.add(key);
                String pathKey = originAndPathKey(seed.uri());
                queryVariantCounts.merge(pathKey, 1, Integer::sum);
                queue.addLast(new CrawlCandidate(seed, 0));
                seedCount++;
                pagesDiscovered++;
            }
        }

        // 2. Passive discovery from robots.txt and sitemap.xml per unique seed origin (never vulnerability-scanned).
        int totalSitemapsFetched = 0;
        for (Map.Entry<String, URI> entry : seedOriginUris.entrySet()) {
            if (isDeadlineExceeded(deadlineNanos)) {
                timedOut = true;
                break;
            }
            String origin = entry.getKey();
            URI rootUri = entry.getValue();
            RobotsTxtParser robots = fetchRobots(rootUri, deadlineNanos);
            robotsByOrigin.put(origin, robots);

            if (crawlConfig.maxDepth() < 1) {
                continue;
            }

            Deque<SitemapCandidate> sitemapQueue = new ArrayDeque<>();
            Set<String> seenSitemaps = new LinkedHashSet<>();
            List<String> declaredSitemaps = robots.sitemapUrls();
            if (declaredSitemaps.isEmpty()) {
                URI defaultSitemap = URI.create(rootUri.toString() + "sitemap.xml");
                if (seenSitemaps.add(canonicalDedupKey(defaultSitemap))) {
                    sitemapQueue.addLast(new SitemapCandidate(defaultSitemap, 0));
                }
            } else {
                for (String rawSm : declaredSitemaps) {
                    URI smUri = normalizeCandidate(rawSm);
                    if (smUri != null && allowedOrigins.contains(originKey(smUri))
                            && seenSitemaps.add(canonicalDedupKey(smUri))) {
                        sitemapQueue.addLast(new SitemapCandidate(smUri, 0));
                    }
                }
            }

            while (!sitemapQueue.isEmpty() && totalSitemapsFetched < SitemapParser.MAX_SITEMAP_FILES) {
                if (isDeadlineExceeded(deadlineNanos)) {
                    timedOut = true;
                    break;
                }
                SitemapCandidate sm = sitemapQueue.removeFirst();
                totalSitemapsFetched++;
                SitemapParser.SitemapResult parsed = fetchAndParseSitemap(sm.uri(), deadlineNanos);
                if (parsed == null) {
                    continue;
                }
                if (sm.depth() < SitemapParser.MAX_INDEX_DEPTH) {
                    for (String childRaw : parsed.childSitemapUrls()) {
                        URI childUri = normalizeCandidate(childRaw);
                        if (childUri != null && allowedOrigins.contains(originKey(childUri))
                                && seenSitemaps.add(canonicalDedupKey(childUri))) {
                            sitemapQueue.addLast(new SitemapCandidate(childUri, sm.depth() + 1));
                        }
                    }
                }
                for (String pageRaw : parsed.pageUrls()) {
                    URI pageUri = normalizeCandidate(pageRaw);
                    if (pageUri == null) {
                        continue;
                    }
                    String dedupKey = canonicalDedupKey(pageUri);
                    if (seenDiscoveryKeys.contains(dedupKey)) {
                        continue;
                    }
                    seenDiscoveryKeys.add(dedupKey);
                    sitemapUrlsFound++;

                    FilterOutcome filter = evaluateCandidate(
                            pageUri, allowedOrigins, robotsByOrigin, queryVariantCounts,
                            visitedDedupKeys.size(), crawlConfig.maxPages());
                    switch (filter) {
                        case ACCEPT -> {
                            visitedDedupKeys.add(dedupKey);
                            queryVariantCounts.merge(originAndPathKey(pageUri), 1, Integer::sum);
                            TargetEndpoint ep = new TargetEndpoint(pageUri, Sanitizer.sanitizeUrl(pageUri.toString()));
                            queue.addLast(new CrawlCandidate(ep, 1));
                            pagesDiscovered++;
                        }
                        case SKIP_SCOPE -> {
                            skippedByScope++;
                            recordSkippedScope(pageUri, skippedScopeSample);
                        }
                        case SKIP_ROBOTS -> skippedByRobots++;
                        case SKIP_SAFETY -> skippedBySafetyFilter++;
                        case SKIP_ASSET -> skippedByAssetFilter++;
                        case SKIP_QUERY_CAP -> skippedByQueryCap++;
                        case SKIP_CAP -> skippedByCap++;
                    }
                }
            }
        }

        // 3. BFS crawl loop: each fetched HttpResponse is immediately analyzed by all enabled modules (zero double-fetch).
        int fetchedCount = 0;
        while (!queue.isEmpty() && fetchedCount < crawlConfig.maxPages()) {
            if (isDeadlineExceeded(deadlineNanos)) {
                timedOut = true;
                break;
            }

            int batchLimit = Math.min(config.threads(), crawlConfig.maxPages() - fetchedCount);
            List<CrawlCandidate> batch = new ArrayList<>(batchLimit);
            while (!queue.isEmpty() && batch.size() < batchLimit) {
                batch.add(queue.removeFirst());
            }

            List<Future<FetchOutcome>> futures = new ArrayList<>(batch.size());
            for (CrawlCandidate candidate : batch) {
                fetchedCount++;
                maxDepthReached = Math.max(maxDepthReached, candidate.depth());
                futures.add(executor.submit(() -> fetchPage(candidate)));
            }

            for (int i = 0; i < futures.size(); i++) {
                CrawlCandidate candidate = batch.get(i);
                Future<FetchOutcome> future = futures.get(i);
                long remainingNanos = deadlineNanos - System.nanoTime();
                if (remainingNanos <= 0L) {
                    future.cancel(true);
                    timedOut = true;
                    continue;
                }
                long waitNanos = Math.min(TimeUnit.SECONDS.toNanos(perTargetTimeoutSec), remainingNanos);
                FetchOutcome fetched;
                try {
                    fetched = future.get(waitNanos, TimeUnit.NANOSECONDS);
                } catch (TimeoutException ex) {
                    future.cancel(true);
                    if (isDeadlineExceeded(deadlineNanos)) {
                        timedOut = true;
                    } else {
                        String reason = "Target crawl timed out after "
                                + Math.max(1L, TimeUnit.NANOSECONDS.toSeconds(waitNanos)) + "s.";
                        errors.add(new TargetError(candidate.target().sanitizedUrl(), reason));
                        pagesFailed++;
                    }
                    continue;
                } catch (InterruptedException ex) {
                    future.cancel(true);
                    Thread.currentThread().interrupt();
                    errors.add(new TargetError(candidate.target().sanitizedUrl(), "Crawl interrupted."));
                    pagesFailed++;
                    timedOut = true;
                    break;
                } catch (ExecutionException ex) {
                    Throwable cause = ex.getCause() == null ? ex : ex.getCause();
                    String msg = Sanitizer.sanitizeForLog(cause.getMessage());
                    if (msg.isBlank()) {
                        msg = cause.getClass().getSimpleName();
                    }
                    errors.add(new TargetError(candidate.target().sanitizedUrl(), msg));
                    pagesFailed++;
                    continue;
                }

                if (fetched.error() != null) {
                    errors.add(fetched.error());
                    pagesFailed++;
                    continue;
                }

                HttpResponse response = fetched.response();
                // Track final URL so redirecting pages are never fetched twice.
                String finalKey = canonicalDedupKey(response.finalUri());
                boolean alreadyScannedFinal = visitedDedupKeys.contains(finalKey)
                        && !finalKey.equals(canonicalDedupKey(candidate.target().uri()));
                visitedDedupKeys.add(finalKey);
                seenDiscoveryKeys.add(finalKey);

                if (alreadyScannedFinal) {
                    continue;
                }

                TargetScanResult result = analyzer.apply(candidate.target(), response);
                results.add(result);
                pagesScanned++;
                if (pagesScanned == 1
                        && response.statusCode() >= 200 && response.statusCode() < 300
                        && result.bodySkippedReason() == null
                        && !response.bodyTruncated()
                        && Sanitizer.isHtmlContentType(response.contentType())) {
                    singlePageHtmlBody = response.body();
                    singlePageFinalUri = response.finalUri();
                } else {
                    singlePageHtmlBody = null;
                    singlePageFinalUri = null;
                }

                if (candidate.depth() < crawlConfig.maxDepth()
                        && response.statusCode() >= 200 && response.statusCode() < 300
                        && result.bodySkippedReason() == null
                        && !response.bodyTruncated()
                        && Sanitizer.isHtmlContentType(response.contentType())) {
                    List<URI> discoveredLinks = HtmlLinkExtractor.extractLinks(response.body(), response.finalUri());
                    if (pagesScanned == 1) {
                        singlePageInternalLinks = countSameOriginLinks(discoveredLinks, allowedOrigins);
                    }
                    for (URI link : discoveredLinks) {
                        String dedupKey = canonicalDedupKey(link);
                        if (seenDiscoveryKeys.contains(dedupKey)) {
                            continue;
                        }
                        seenDiscoveryKeys.add(dedupKey);
                        FilterOutcome filter = evaluateCandidate(
                                link, allowedOrigins, robotsByOrigin, queryVariantCounts,
                                visitedDedupKeys.size(), crawlConfig.maxPages());
                        switch (filter) {
                            case ACCEPT -> {
                                visitedDedupKeys.add(dedupKey);
                                queryVariantCounts.merge(originAndPathKey(link), 1, Integer::sum);
                                TargetEndpoint ep = new TargetEndpoint(link, Sanitizer.sanitizeUrl(link.toString()));
                                queue.addLast(new CrawlCandidate(ep, candidate.depth() + 1));
                                pagesDiscovered++;
                            }
                            case SKIP_SCOPE -> {
                                skippedByScope++;
                                recordSkippedScope(link, skippedScopeSample);
                            }
                            case SKIP_ROBOTS -> skippedByRobots++;
                            case SKIP_SAFETY -> skippedBySafetyFilter++;
                            case SKIP_ASSET -> skippedByAssetFilter++;
                            case SKIP_QUERY_CAP -> skippedByQueryCap++;
                            case SKIP_CAP -> skippedByCap++;
                        }
                    }
                }
            }
        }

        // Count any remaining queued pages left unvisited due to maxPages or timeout.
        if (!queue.isEmpty() && !timedOut && fetchedCount >= crawlConfig.maxPages()) {
            skippedByCap += queue.size();
        }

        List<CrawlStats.BodyCluster> clusters = detectIdenticalBodyClusters(results);
        List<String> sortedScopeSample = skippedScopeSample.isEmpty()
                ? List.of()
                : List.copyOf(new TreeSet<>(skippedScopeSample));
        AuthGateInfo authGate = detectAuthGate(results, seedCount, pagesScanned, sitemapUrlsFound);
        boolean jsShellDetected = false;
        if (pagesScanned == 1 && !authGate.detected() && sitemapUrlsFound == 0
                && singlePageHtmlBody != null && singlePageFinalUri != null) {
            if (hasStrongJsShellMarker(singlePageHtmlBody)) {
                int internalLinks = singlePageInternalLinks >= 0
                        ? singlePageInternalLinks
                        : countSameOriginLinks(
                                HtmlLinkExtractor.extractLinks(singlePageHtmlBody, singlePageFinalUri),
                                allowedOrigins);
                jsShellDetected = internalLinks <= 1;
            }
        }
        CrawlStats stats = new CrawlStats(
                true,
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
                clusters,
                sortedScopeSample,
                authGate.detected(),
                authGate.url(),
                jsShellDetected
        );
        return new CrawlOutcome(results, errors, stats);
    }

    private FetchOutcome fetchPage(CrawlCandidate candidate) {
        boolean acquired = false;
        try {
            concurrencyLimiter.acquire();
            acquired = true;
            rateLimiter.awaitSlot();
            URI validatedUri = scopeValidator.validateScopeAndResolve(candidate.target().uri());
            HttpRequest request = new HttpRequest(config.method(), validatedUri, config.customHeaders());
            if (config.verbose()) {
                log.info("Crawling [depth={}] {} ({})",
                        candidate.depth(), candidate.target().sanitizedUrl(), config.method());
            }
            HttpResponse response = httpClient.execute(request);
            return new FetchOutcome(response, null);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            return new FetchOutcome(null, new TargetError(candidate.target().sanitizedUrl(), "Request interrupted."));
        } catch (Exception ex) {
            String message = Sanitizer.sanitizeForLog(ex.getMessage());
            if (message.isBlank()) {
                message = ex.getClass().getSimpleName();
            }
            log.warn("Failed to crawl {}: {}", candidate.target().sanitizedUrl(), message);
            return new FetchOutcome(null, new TargetError(candidate.target().sanitizedUrl(), message));
        } finally {
            if (acquired) {
                concurrencyLimiter.release();
            }
        }
    }

    private RobotsTxtParser fetchRobots(URI rootUri, long deadlineNanos) {
        if (isDeadlineExceeded(deadlineNanos)) {
            return RobotsTxtParser.empty();
        }
        URI robotsUri = URI.create(rootUri.toString() + "robots.txt");
        try {
            HttpResponse resp = fetchAuxiliary(robotsUri);
            if (resp == null || resp.statusCode() != 200) {
                return RobotsTxtParser.empty();
            }
            if (Sanitizer.isHtmlContentType(resp.contentType())
                    || ScanEngine.findNonIdentityContentEncoding(resp.headers("content-encoding")) != null) {
                return RobotsTxtParser.empty();
            }
            return RobotsTxtParser.parse(resp.body());
        } catch (Exception ex) {
            log.debug("Skipping robots.txt for {}: {}", Sanitizer.sanitizeUrl(robotsUri.toString()),
                    Sanitizer.sanitizeForLog(ex.getMessage()));
            return RobotsTxtParser.empty();
        }
    }

    private SitemapParser.SitemapResult fetchAndParseSitemap(URI sitemapUri, long deadlineNanos) {
        if (isDeadlineExceeded(deadlineNanos)) {
            return null;
        }
        try {
            scopeValidator.validateScopeAndResolve(sitemapUri);
            HttpResponse resp = fetchAuxiliary(sitemapUri);
            if (resp == null || resp.statusCode() != 200 || resp.bodyTruncated()) {
                return null;
            }
            if (ScanEngine.findNonIdentityContentEncoding(resp.headers("content-encoding")) != null) {
                return null;
            }
            String mediaType = Sanitizer.extractMediaType(resp.contentType());
            if (!mediaType.contains("xml") && !"text/plain".equals(mediaType)) {
                return null;
            }
            SitemapParser.SitemapResult result = SitemapParser.parse(resp.body());
            return result.parseFailed() ? null : result;
        } catch (Exception ex) {
            log.debug("Skipping sitemap {}: {}", Sanitizer.sanitizeUrl(sitemapUri.toString()),
                    Sanitizer.sanitizeForLog(ex.getMessage()));
            return null;
        }
    }

    private HttpResponse fetchAuxiliary(URI uri) throws Exception {
        boolean acquired = false;
        try {
            concurrencyLimiter.acquire();
            acquired = true;
            rateLimiter.awaitSlot();
            URI validatedUri = scopeValidator.validateScopeAndResolve(uri);
            HttpRequest request = new HttpRequest(HttpMethod.GET, validatedUri, config.customHeaders());
            return httpClient.execute(request);
        } finally {
            if (acquired) {
                concurrencyLimiter.release();
            }
        }
    }

    private FilterOutcome evaluateCandidate(
            URI candidate,
            Set<String> allowedOrigins,
            Map<String, RobotsTxtParser> robotsByOrigin,
            Map<String, Integer> queryVariantCounts,
            int acceptedSoFar,
            int maxPages
    ) {
        String origin = originKey(candidate);
        if (!allowedOrigins.contains(origin)) {
            return FilterOutcome.SKIP_SCOPE;
        }
        try {
            scopeValidator.validateAllowlist(candidate);
        } catch (ScopeViolationException ex) {
            return FilterOutcome.SKIP_SCOPE;
        }

        String rawPath = candidate.getRawPath() == null || candidate.getRawPath().isEmpty()
                ? "/" : candidate.getRawPath();
        String rawQuery = candidate.getRawQuery();
        String pathAndQuery = (rawQuery == null || rawQuery.isEmpty()) ? rawPath : rawPath + "?" + rawQuery;

        if (crawlConfig.respectRobots()) {
            RobotsTxtParser robots = robotsByOrigin.getOrDefault(origin, RobotsTxtParser.empty());
            if (robots.isDisallowed(pathAndQuery)) {
                return FilterOutcome.SKIP_ROBOTS;
            }
        }

        if (isDangerousStateChangingUrl(rawPath, rawQuery)) {
            return FilterOutcome.SKIP_SAFETY;
        }

        if (isStaticAssetPath(rawPath)) {
            return FilterOutcome.SKIP_ASSET;
        }

        String pathKey = originAndPathKey(candidate);
        int existingVariants = queryVariantCounts.getOrDefault(pathKey, 0);
        if (existingVariants >= CrawlConfig.MAX_QUERY_VARIANTS_PER_PATH) {
            return FilterOutcome.SKIP_QUERY_CAP;
        }

        if (acceptedSoFar >= maxPages) {
            return FilterOutcome.SKIP_CAP;
        }
        return FilterOutcome.ACCEPT;
    }

    static boolean isDangerousStateChangingUrl(String rawPath, String rawQuery) {
        if (rawPath != null && !rawPath.isEmpty()) {
            String decodedPath = safeDecodePath(rawPath).toLowerCase(Locale.ROOT);
            for (String segment : decodedPath.split("/")) {
                if (segment.isEmpty()) {
                    continue;
                }
                int semiIdx = segment.indexOf(';');
                String cleanSegment = semiIdx >= 0 ? segment.substring(0, semiIdx) : segment;
                if (DANGEROUS_PATH_SEGMENTS.contains(cleanSegment)) {
                    return true;
                }
                for (String token : segment.split("[-_.;]")) {
                    if (DANGEROUS_PATH_TOKENS.contains(token)) {
                        return true;
                    }
                }
            }
        }
        if (rawQuery != null && !rawQuery.isEmpty()) {
            for (String pair : rawQuery.split("[&;]")) {
                if (pair.isEmpty()) {
                    continue;
                }
                int eq = pair.indexOf('=');
                String rawKey = eq >= 0 ? pair.substring(0, eq) : pair;
                String decodedKey = safeDecode(rawKey).trim().toLowerCase(Locale.ROOT);
                if (SAFETY_QUERY_PARAMS.contains(decodedKey)) {
                    return true;
                }
                if (eq >= 0 && ACTION_QUERY_KEYS.contains(decodedKey)) {
                    String decodedVal = safeDecode(pair.substring(eq + 1)).trim().toLowerCase(Locale.ROOT);
                    if (DANGEROUS_ACTION_VALUES.contains(decodedVal)) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    static boolean isStaticAssetPath(String rawPath) {
        if (rawPath == null || rawPath.isEmpty()) {
            return false;
        }
        String lower = rawPath.toLowerCase(Locale.ROOT);
        int lastSlash = lower.lastIndexOf('/');
        int lastDot = lower.lastIndexOf('.');
        if (lastDot <= lastSlash || lastDot < 0) {
            return false;
        }
        return STATIC_ASSET_EXTENSIONS.contains(lower.substring(lastDot));
    }

    static String canonicalDedupKey(URI uri) {
        String origin = originKey(uri);
        String rawPath = uri.getRawPath() == null || uri.getRawPath().isEmpty() ? "/" : uri.getRawPath();
        String rawQuery = uri.getRawQuery();
        if (rawQuery == null || rawQuery.isEmpty()) {
            return origin + rawPath;
        }
        List<String> kept = new ArrayList<>();
        for (String pair : rawQuery.split("[&;]")) {
            if (pair.isEmpty()) {
                continue;
            }
            int eq = pair.indexOf('=');
            String rawKey = eq >= 0 ? pair.substring(0, eq) : pair;
            String decodedKey = safeDecode(rawKey).trim().toLowerCase(Locale.ROOT);
            if (decodedKey.startsWith("utm_") || TRACKING_QUERY_PARAMS.contains(decodedKey)) {
                continue;
            }
            kept.add(pair);
        }
        if (kept.isEmpty()) {
            return origin + rawPath;
        }
        return origin + rawPath + "?" + String.join("&", kept);
    }

    static String originKey(URI uri) {
        String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
        String host = ScopeValidator.normalizeHost(uri.getHost());
        int port = uri.getPort();
        int effectivePort = port == -1 ? ("https".equals(scheme) ? 443 : 80) : port;
        String displayHost = host.contains(":") ? "[" + host + "]" : host;
        return scheme + "://" + displayHost + ":" + effectivePort;
    }

    private static URI originRootUri(URI uri) {
        String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
        String host = ScopeValidator.normalizeHost(uri.getHost());
        int defaultPort = "https".equals(scheme) ? 443 : 80;
        int effectivePort = uri.getPort() == -1 ? defaultPort : uri.getPort();
        String displayHost = host.contains(":") ? "[" + host + "]" : host;
        String portSuffix = effectivePort == defaultPort ? "" : ":" + effectivePort;
        return URI.create(scheme + "://" + displayHost + portSuffix + "/");
    }

    private static String originAndPathKey(URI uri) {
        String rawPath = uri.getRawPath() == null || uri.getRawPath().isEmpty() ? "/" : uri.getRawPath();
        return originKey(uri) + rawPath;
    }

    private static void addWwwSiblingOrigin(URI uri, Set<String> allowedOrigins) {
        String host = ScopeValidator.normalizeHost(uri.getHost());
        if (!isPublicDnsHostForWww(host)) {
            return;
        }
        String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
        int defaultPort = "https".equals(scheme) ? 443 : 80;
        int effectivePort = uri.getPort() == -1 ? defaultPort : uri.getPort();
        allowedOrigins.add(scheme + "://www." + host + ":" + effectivePort);
    }

    public static boolean isPublicDnsHostForWww(String normalizedHost) {
        if (normalizedHost == null || normalizedHost.isBlank()) {
            return false;
        }
        if (normalizedHost.startsWith("www.") || "localhost".equals(normalizedHost)) {
            return false;
        }
        if (normalizedHost.indexOf(':') >= 0 || normalizedHost.indexOf('.') < 0) {
            return false;
        }
        // Reject IPv4 literals (digits and dots only).
        boolean allDigitsOrDots = true;
        for (int i = 0; i < normalizedHost.length(); i++) {
            char c = normalizedHost.charAt(i);
            if (!((c >= '0' && c <= '9') || c == '.')) {
                allDigitsOrDots = false;
                break;
            }
        }
        return !allDigitsOrDots;
    }

    private static void recordSkippedScope(URI uri, Set<String> sample) {
        if (uri == null || sample.size() >= CrawlStats.MAX_SKIPPED_SCOPE_SAMPLE) {
            return;
        }
        String sanitized = sanitizeSkippedScopeUri(uri);
        if (!sanitized.isEmpty()) {
            sample.add(sanitized);
        }
    }

    /**
     * Produces a bounded origin+path diagnostic string with userinfo, query string,
     * fragment, and control characters stripped so secrets never leak into diagnostics.
     */
    static String sanitizeSkippedScopeUri(URI uri) {
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        String host = uri.getHost();
        if (scheme.isEmpty() || host == null || host.isBlank()) {
            String fallback = Sanitizer.sanitizeUrl(uri.toString());
            int q = fallback.indexOf('?');
            if (q >= 0) {
                fallback = fallback.substring(0, q);
            }
            int h = fallback.indexOf('#');
            if (h >= 0) {
                fallback = fallback.substring(0, h);
            }
            return Sanitizer.truncate(Sanitizer.stripControlAndAnsi(fallback), 160);
        }
        String normalizedHost = ScopeValidator.normalizeHost(host);
        int defaultPort = "https".equals(scheme) ? 443 : 80;
        int port = uri.getPort();
        String displayHost = normalizedHost.contains(":") ? "[" + normalizedHost + "]" : normalizedHost;
        String portSuffix = (port == -1 || port == defaultPort) ? "" : ":" + port;
        String rawPath = uri.getRawPath();
        String path = (rawPath == null || rawPath.isEmpty()) ? "/" : rawPath;
        String originAndPath = scheme + "://" + displayHost + portSuffix + path;
        return Sanitizer.truncate(Sanitizer.stripControlAndAnsi(originAndPath), 160);
    }

    private static URI normalizeCandidate(String raw) {
        try {
            return ScopeValidator.normalizeAndValidateUri(raw);
        } catch (ScopeViolationException ex) {
            return null;
        }
    }

    private static String safeDecodePath(String input) {
        // Avoid turning literal '+' into spaces inside URL paths (RFC 3986).
        return safeDecode(input.replace("+", "%2B"));
    }

    private static String safeDecode(String input) {
        String current = input;
        for (int pass = 0; pass < 2; pass++) {
            if (current.indexOf('%') < 0 && current.indexOf('+') < 0) {
                break;
            }
            try {
                String decoded = URLDecoder.decode(current, StandardCharsets.UTF_8);
                if (decoded.equals(current)) {
                    break;
                }
                current = decoded;
            } catch (IllegalArgumentException ex) {
                break;
            }
        }
        return current;
    }

    private static boolean isDeadlineExceeded(long deadlineNanos) {
        return (System.nanoTime() - deadlineNanos) >= 0L;
    }

    private static List<CrawlStats.BodyCluster> detectIdenticalBodyClusters(List<TargetScanResult> results) {
        Map<String, Set<String>> byHash = new LinkedHashMap<>();
        for (TargetScanResult result : results) {
            if (result.statusCode() < 200 || result.statusCode() >= 300) {
                continue;
            }
            if (result.bodySkippedReason() != null || result.bodyHashPrefix() == null || result.bodyHashPrefix().isEmpty()) {
                continue;
            }
            if (!Sanitizer.isHtmlContentType(java.util.Optional.of(result.contentType()))) {
                continue;
            }
            byHash.computeIfAbsent(result.bodyHashPrefix(), ignored -> new TreeSet<>()).add(result.finalUrl());
        }
        List<CrawlStats.BodyCluster> clusters = new ArrayList<>();
        for (Map.Entry<String, Set<String>> entry : byHash.entrySet()) {
            if (entry.getValue().size() >= 2) {
                clusters.add(new CrawlStats.BodyCluster(
                        entry.getKey(),
                        entry.getValue().size(),
                        List.copyOf(entry.getValue())
                ));
            }
        }
        clusters.sort(Comparator
                .comparingInt(CrawlStats.BodyCluster::count).reversed()
                .thenComparing(CrawlStats.BodyCluster::bodyHashPrefix));
        return clusters;
    }

    private static AuthGateInfo detectAuthGate(
            List<TargetScanResult> results,
            int seedCount,
            int pagesScanned,
            int sitemapUrlsFound
    ) {
        boolean narrowCrawl = pagesScanned == 1
                || (pagesScanned <= seedCount && sitemapUrlsFound == 0);
        if (!narrowCrawl || results.isEmpty()) {
            return AuthGateInfo.NONE;
        }
        TargetScanResult fallbackMatch = null;
        for (TargetScanResult result : results) {
            URI finalUri;
            try {
                finalUri = URI.create(result.finalUrl());
            } catch (IllegalArgumentException ex) {
                continue;
            }
            if (!isAuthGatePath(finalUri.getRawPath())) {
                continue;
            }
            if (!result.redirectChain().isEmpty()) {
                return new AuthGateInfo(true, sanitizeSkippedScopeUri(finalUri));
            }
            if (fallbackMatch == null) {
                fallbackMatch = result;
            }
        }
        if (fallbackMatch != null) {
            URI finalUri = URI.create(fallbackMatch.finalUrl());
            return new AuthGateInfo(true, sanitizeSkippedScopeUri(finalUri));
        }
        return AuthGateInfo.NONE;
    }

    public static boolean isAuthGatePath(String rawPath) {
        if (rawPath == null || rawPath.isBlank()) {
            return false;
        }
        String decoded = safeDecodePath(rawPath).toLowerCase(Locale.ROOT);
        int semi = decoded.indexOf(';');
        if (semi >= 0) {
            decoded = decoded.substring(0, semi);
        }
        while (decoded.length() > 1 && decoded.endsWith("/")) {
            decoded = decoded.substring(0, decoded.length() - 1);
        }
        if (AUTH_GATE_EXACT_PATHS.contains(decoded)) {
            return true;
        }
        int lastSlash = decoded.lastIndexOf('/');
        String tail = lastSlash >= 0 ? decoded.substring(lastSlash + 1) : decoded;
        return AUTH_GATE_TAIL_SEGMENTS.contains(tail);
    }

    private static final int MAX_JS_SHELL_SCAN_CHARS = 131_072; // 128 KiB bounded linear scan
    private static final Set<String> JS_SHELL_MOUNT_IDS = Set.of("root", "app", "__next");

    static boolean hasStrongJsShellMarker(String htmlBody) {
        if (htmlBody == null || htmlBody.isEmpty()) {
            return false;
        }
        boolean[] found = {false};
        HtmlTagScanner.scan(htmlBody, MAX_JS_SHELL_SCAN_CHARS, true, (tag, attrs) -> {
            if ("div".equals(tag)) {
                String id = attrs.get("id");
                if (id != null && JS_SHELL_MOUNT_IDS.contains(id.trim().toLowerCase(Locale.ROOT))) {
                    found[0] = true;
                    return false;
                }
            } else if ("script".equals(tag)) {
                String type = attrs.get("type");
                if (type != null && "module".equals(type.trim().toLowerCase(Locale.ROOT))) {
                    found[0] = true;
                    return false;
                }
            }
            return true;
        }, null);
        return found[0];
    }

    private static int countSameOriginLinks(List<URI> links, Set<String> allowedOrigins) {
        Set<String> uniqueInternal = new LinkedHashSet<>();
        for (URI link : links) {
            if (link != null && allowedOrigins.contains(originKey(link))) {
                uniqueInternal.add(canonicalDedupKey(link));
            }
        }
        return uniqueInternal.size();
    }

    private record AuthGateInfo(boolean detected, String url) {
        static final AuthGateInfo NONE = new AuthGateInfo(false, null);
    }

    private enum FilterOutcome {
        ACCEPT,
        SKIP_SCOPE,
        SKIP_ROBOTS,
        SKIP_SAFETY,
        SKIP_ASSET,
        SKIP_QUERY_CAP,
        SKIP_CAP
    }

    private record CrawlCandidate(TargetEndpoint target, int depth) {
    }

    private record SitemapCandidate(URI uri, int depth) {
    }

    private record FetchOutcome(HttpResponse response, TargetError error) {
    }
}
