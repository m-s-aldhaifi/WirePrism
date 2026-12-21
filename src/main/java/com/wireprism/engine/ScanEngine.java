package com.wireprism.engine;

import com.wireprism.config.Sanitizer;
import com.wireprism.config.ScanConfig;
import com.wireprism.config.ScopeValidator;
import com.wireprism.http.HttpClientService;
import com.wireprism.model.CrawlStats;
import com.wireprism.model.Finding;
import com.wireprism.model.GroupedFinding;
import com.wireprism.model.HttpMethod;
import com.wireprism.model.HttpRequest;
import com.wireprism.model.HttpResponse;
import com.wireprism.model.ModuleWarning;
import com.wireprism.model.ScanReport;
import com.wireprism.model.ScanSummary;
import com.wireprism.model.Severity;
import com.wireprism.model.TargetEndpoint;
import com.wireprism.model.TargetError;
import com.wireprism.model.TargetScanResult;
import com.wireprism.modules.CspParser;
import com.wireprism.modules.HtmlHygieneAuditor;
import com.wireprism.modules.PlatformDetector;
import com.wireprism.modules.SecurityHeadersAuditor;
import com.wireprism.modules.TlsPostureAuditor;
import com.wireprism.modules.VulnerabilityModule;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.locks.LockSupport;

/**
 * Concurrent scan orchestrator executing a single passive baseline HTTP request per target
 * (or bounded passive BFS crawl when {@code crawlConfig.enabled()}) and fanning out each
 * immutable response across all enabled {@link VulnerabilityModule}s.
 */
public final class ScanEngine {
    private static final Logger log = LoggerFactory.getLogger(ScanEngine.class);
    private static final int MAX_CONTENT_TYPE_DISPLAY = 128;

    private static final Comparator<Finding> FINDING_COMPARATOR = Comparator
            .comparingDouble((Finding f) -> f.cvss().baseScore()).reversed()
            .thenComparing(Comparator.comparingInt((Finding f) -> f.severity().rank()).reversed())
            .thenComparing(Finding::targetUrl)
            .thenComparing(Finding::ruleId)
            .thenComparing(Finding::evidence);

    private final HttpClientService httpClientService;
    private final List<VulnerabilityModule> modules;
    private final ScanConfig config;
    private final ScopeValidator scopeValidator;

    public ScanEngine(
            HttpClientService httpClientService,
            List<VulnerabilityModule> modules,
            ScanConfig config
    ) {
        this(httpClientService, modules, config, null);
    }

    public ScanEngine(
            HttpClientService httpClientService,
            List<VulnerabilityModule> modules,
            ScanConfig config,
            ScopeValidator scopeValidator
    ) {
        this.httpClientService = Objects.requireNonNull(httpClientService, "httpClientService must not be null");
        this.modules = List.copyOf(Objects.requireNonNull(modules, "modules must not be null"));
        this.config = Objects.requireNonNull(config, "config must not be null");
        if (this.modules.isEmpty()) {
            throw new IllegalArgumentException("At least one vulnerability module is required.");
        }
        if (this.config.crawlConfig().enabled() && scopeValidator == null) {
            throw new IllegalArgumentException("ScopeValidator is required when --crawl is enabled.");
        }
        this.scopeValidator = scopeValidator;
    }

    static long computePerTargetTimeoutSec(ScanConfig config) {
        return ((long) config.timeoutSec() * (config.maxRedirects() + 1L))
                + ((config.rateLimitMs() + 999L) / 1000L)
                + 5L;
    }

    public ScanReport execute() {
        long runStartNanos = System.nanoTime();
        Semaphore concurrencyLimiter = new Semaphore(config.threads(), true);
        RateLimiter rateLimiter = new RateLimiter(config.rateLimitMs());

        ExecutorService executor = config.virtualThreads()
                ? Executors.newVirtualThreadPerTaskExecutor()
                : Executors.newFixedThreadPool(config.threads());

        List<TargetScanResult> targetResults = new ArrayList<>();
        List<TargetError> errors = new ArrayList<>();
        List<ModuleWarning> allWarnings = new ArrayList<>();
        Map<String, Finding> dedupFindings = new LinkedHashMap<>();
        CrawlStats crawlStats = CrawlStats.disabled();
        int targetsRequested = config.targets().size();

        try {
            if (config.crawlConfig().enabled()) {
                SiteCrawler crawler = new SiteCrawler(
                        httpClientService,
                        scopeValidator,
                        config,
                        executor,
                        concurrencyLimiter,
                        rateLimiter,
                        this::analyzeResponse
                );
                SiteCrawler.CrawlOutcome outcome = crawler.crawl();
                crawlStats = outcome.stats();
                targetResults.addAll(outcome.results());
                errors.addAll(outcome.errors());
                targetsRequested = targetResults.size() + errors.size();
                for (TargetScanResult result : targetResults) {
                    allWarnings.addAll(result.moduleWarnings());
                    for (Finding finding : result.findings()) {
                        dedupFindings.putIfAbsent(finding.deduplicationKey(), finding);
                    }
                }
            } else {
                long perTargetTimeoutSec = computePerTargetTimeoutSec(config);
                List<TargetEndpoint> targets = config.targets();
                List<Future<Outcome>> futures = new ArrayList<>(targets.size());

                for (TargetEndpoint target : targets) {
                    futures.add(executor.submit(() -> scanSingleTarget(target, concurrencyLimiter, rateLimiter)));
                }

                for (int i = 0; i < futures.size(); i++) {
                    TargetEndpoint target = targets.get(i);
                    Future<Outcome> future = futures.get(i);
                    try {
                        Outcome outcome = future.get(perTargetTimeoutSec, TimeUnit.SECONDS);
                        if (outcome.error() != null) {
                            errors.add(outcome.error());
                        } else if (outcome.result() != null) {
                            TargetScanResult result = outcome.result();
                            targetResults.add(result);
                            allWarnings.addAll(result.moduleWarnings());
                            for (Finding finding : result.findings()) {
                                dedupFindings.putIfAbsent(finding.deduplicationKey(), finding);
                            }
                        }
                    } catch (TimeoutException ex) {
                        future.cancel(true);
                        String reason = "Target scan timed out after " + perTargetTimeoutSec + "s.";
                        log.warn("Scan timeout for {}: {}", target.sanitizedUrl(), reason);
                        errors.add(new TargetError(target.sanitizedUrl(), reason));
                    } catch (InterruptedException ex) {
                        future.cancel(true);
                        Thread.currentThread().interrupt();
                        errors.add(new TargetError(target.sanitizedUrl(), "Scan interrupted."));
                        break;
                    } catch (ExecutionException ex) {
                        Throwable cause = ex.getCause() == null ? ex : ex.getCause();
                        String reason = Sanitizer.sanitizeForLog(cause.getMessage());
                        if (reason.isBlank()) {
                            reason = cause.getClass().getSimpleName();
                        }
                        log.warn("Target execution error for {}: {}", target.sanitizedUrl(), reason);
                        errors.add(new TargetError(target.sanitizedUrl(), reason));
                    }
                }
            }
        } finally {
            shutdownExecutor(executor);
        }

        targetResults.sort(Comparator.comparing(TargetScanResult::requestedUrl));
        errors.sort(Comparator.comparing(TargetError::targetUrl));
        allWarnings.sort(Comparator
                .comparing(ModuleWarning::targetUrl)
                .thenComparing(ModuleWarning::moduleId));

        List<Finding> sortedFindings = new ArrayList<>(dedupFindings.values());
        sortedFindings.sort(FINDING_COMPARATOR);
        List<GroupedFinding> groupedFindings = GroupedFinding.fromFindings(sortedFindings);

        EnumMap<Severity, Integer> counts = new EnumMap<>(Severity.class);
        for (Severity sev : Severity.values()) {
            counts.put(sev, 0);
        }
        Severity highest = null;
        for (Finding f : sortedFindings) {
            counts.put(f.severity(), counts.get(f.severity()) + 1);
            if (highest == null || f.severity().rank() > highest.rank()) {
                highest = f.severity();
            }
        }

        long totalDurationMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - runStartNanos);
        ScanSummary summary = new ScanSummary(
                targetsRequested,
                targetResults.size(),
                errors.size(),
                sortedFindings.size(),
                counts,
                allWarnings.size(),
                highest == null ? "NONE" : highest.name(),
                totalDurationMs
        );

        List<String> moduleIds = modules.stream().map(VulnerabilityModule::id).toList();
        return new ScanReport(
                ScanReport.TOOL_NAME,
                ScanReport.TOOL_VERSION,
                Instant.now(),
                ScanReport.SCAN_MODE,
                ScanReport.DEFAULT_DISCLAIMER,
                moduleIds,
                summary,
                crawlStats,
                targetResults,
                groupedFindings,
                sortedFindings,
                errors,
                allWarnings
        );
    }

    private Outcome scanSingleTarget(
            TargetEndpoint target,
            Semaphore concurrencyLimiter,
            RateLimiter rateLimiter
    ) {
        HttpResponse response;
        boolean acquired = false;
        try {
            // Acquire a concurrency permit before pacing so stalled requests apply back-pressure
            // instead of letting queued rate-limiter timers expire and burst together.
            concurrencyLimiter.acquire();
            acquired = true;
            rateLimiter.awaitSlot();
            HttpRequest request = new HttpRequest(config.method(), target.uri(), config.customHeaders());
            if (config.verbose()) {
                log.info("Scanning {} ({})", target.sanitizedUrl(), config.method());
            }
            response = httpClientService.execute(request);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            return new Outcome(null, new TargetError(target.sanitizedUrl(), "Request interrupted."));
        } catch (Exception ex) {
            String message = Sanitizer.sanitizeForLog(ex.getMessage());
            if (message.isBlank()) {
                message = ex.getClass().getSimpleName();
            }
            log.warn("Failed to fetch {}: {}", target.sanitizedUrl(), message);
            return new Outcome(null, new TargetError(target.sanitizedUrl(), message));
        } finally {
            if (acquired) {
                concurrencyLimiter.release();
            }
        }

        return new Outcome(analyzeResponse(target, response), null);
    }

    TargetScanResult analyzeResponse(TargetEndpoint target, HttpResponse response) {
        String sanitizedFinalUrl = Sanitizer.sanitizeUrl(response.finalUri().toString());
        TargetEndpoint finalTarget = new TargetEndpoint(response.finalUri(), sanitizedFinalUrl);
        List<Finding> findings = new ArrayList<>();
        List<ModuleWarning> warnings = new ArrayList<>();
        Set<String> succeededModuleIds = new HashSet<>();

        String contentTypeDisplay = Sanitizer.truncate(
                Sanitizer.stripControlAndAnsi(response.contentType().orElse("")).trim(),
                MAX_CONTENT_TYPE_DISPLAY
        );
        String bodySkippedReason = computeBodySkippedReason(response, sanitizedFinalUrl, warnings);
        String bodyHashPrefix = (bodySkippedReason == null && !response.body().isEmpty())
                ? sha256Prefix16(response.body())
                : null;
        String detectedPlatform = PlatformDetector.detect(response).orElse(null);

        boolean isHtml = Sanitizer.isHtmlContentType(response.contentType());
        for (VulnerabilityModule module : modules) {
            try {
                if (HtmlHygieneAuditor.ID.equals(module.id())
                        && isHtml
                        && bodySkippedReason == null
                        && response.bodyTruncated()) {
                    warnings.add(new ModuleWarning(
                            module.id(),
                            sanitizedFinalUrl,
                            "Skipped HTML hygiene inspection because response body was truncated at --max-body-kb cap."));
                    continue;
                }
                List<Finding> moduleFindings = module.scan(finalTarget, response);
                if (moduleFindings != null) {
                    for (Finding finding : moduleFindings) {
                        if (finding != null) {
                            findings.add(finding);
                        }
                    }
                }
                succeededModuleIds.add(module.id());
            } catch (Exception ex) {
                String msg = Sanitizer.sanitizeForLog(ex.getMessage());
                if (msg.isBlank()) {
                    msg = ex.getClass().getSimpleName();
                }
                log.warn("Module '{}' failed on {}: {}", module.id(), sanitizedFinalUrl, msg);
                warnings.add(new ModuleWarning(module.id(), sanitizedFinalUrl, msg));
            }
        }

        List<String> passedChecks = collectPassedChecks(
                response, succeededModuleIds, findings, bodySkippedReason);

        return new TargetScanResult(
                target.sanitizedUrl(),
                sanitizedFinalUrl,
                response.statusCode(),
                contentTypeDisplay,
                response.bodyTruncated(),
                bodySkippedReason,
                bodyHashPrefix,
                detectedPlatform,
                response.durationMs(),
                response.redirectChain(),
                findings,
                passedChecks,
                warnings,
                response.tlsSessionInfo()
        );
    }

    private String computeBodySkippedReason(
            HttpResponse response,
            String sanitizedFinalUrl,
            List<ModuleWarning> warnings
    ) {
        if (config.method() == HttpMethod.HEAD) {
            return "HEAD request (no response body)";
        }
        Optional<String> ct = response.contentType();
        if (!Sanitizer.isTextContentType(ct)) {
            String mediaType = Sanitizer.extractMediaType(ct);
            return mediaType.isEmpty()
                    ? "missing Content-Type"
                    : "non-text Content-Type: " + Sanitizer.sanitizeForLog(mediaType);
        }
        String nonIdentityEncoding = findNonIdentityContentEncoding(response.headers("content-encoding"));
        if (nonIdentityEncoding != null) {
            String reason = "non-identity Content-Encoding: " + Sanitizer.sanitizeForLog(nonIdentityEncoding);
            warnings.add(new ModuleWarning(
                    "http-transport",
                    sanitizedFinalUrl,
                    "Skipped response body inspection because server returned " + reason));
            return reason;
        }
        return null;
    }

    private static List<String> collectPassedChecks(
            HttpResponse response,
            Set<String> succeededModuleIds,
            List<Finding> findings,
            String bodySkippedReason
    ) {
        Set<String> ruleIds = new HashSet<>();
        for (Finding f : findings) {
            ruleIds.add(f.ruleId());
        }
        boolean isHttps = "https".equalsIgnoreCase(response.finalUri().getScheme());
        boolean isHtml = Sanitizer.isHtmlContentType(response.contentType());
        List<String> passed = new ArrayList<>();

        if (succeededModuleIds.contains("headers")) {
            if (isHttps) {
                if (!ruleIds.contains("HDR-HSTS-MISSING") && !ruleIds.contains("HDR-HSTS-WEAK")) {
                    if (!ruleIds.contains("HDR-HSTS-NO-SUBDOMAINS")) {
                        passed.add("HSTS present and strong");
                    } else {
                        passed.add("HSTS present (consider includeSubDomains)");
                    }
                }
            }
            if (isHtml
                    && !CspParser.parsePolicies(response.headers("content-security-policy")).isEmpty()
                    && !ruleIds.contains("HDR-CSP-MISSING")
                    && !ruleIds.contains("HDR-CSP-META-ONLY")) {
                passed.add("Enforcing CSP header present");
            }
            if (isHtml
                    && !ruleIds.contains("HDR-CLICKJACKING-MISSING")
                    && !ruleIds.contains("HDR-XFO-OBSOLETE")) {
                passed.add("Clickjacking defense present");
            }
            if (!ruleIds.contains("HDR-XCTO-MISSING") && !ruleIds.contains("HDR-XCTO-INVALID")) {
                passed.add("X-Content-Type-Options: nosniff");
            }
            if (!ruleIds.contains("HDR-REFERRER-POLICY-MISSING") && !ruleIds.contains("HDR-REFERRER-META-ONLY")) {
                passed.add("Referrer-Policy header present");
            } else if (ruleIds.contains("HDR-REFERRER-META-ONLY")) {
                passed.add("Meta referrer policy detected");
            }
            if (!ruleIds.contains("HDR-PERMISSIONS-POLICY-MISSING")) {
                passed.add("Permissions-Policy header present");
            }
            if (isHtml && !ruleIds.contains("HDR-COOP-MISSING")) {
                passed.add("COOP present");
            }
            if (isHtml && !ruleIds.contains("HDR-COEP-MISSING")) {
                passed.add("COEP present");
            }
            if (isHtml && !ruleIds.contains("HDR-CORP-MISSING")) {
                passed.add("CORP present");
            }
            if (SecurityHeadersAuditor.isSensitiveCacheResponse(response)
                    && !ruleIds.contains("HDR-CACHE-SENSITIVE-NOSTORE")) {
                passed.add("Cache-Control: no-store on auth/session response");
            }
        }

        if (succeededModuleIds.contains("cookies")) {
            if (response.headers("set-cookie").isEmpty()) {
                passed.add("No Set-Cookie headers returned");
            } else if (ruleIds.stream().noneMatch(r -> r.startsWith("CK-"))) {
                passed.add(isHttps
                        ? "All cookies set Secure/HttpOnly/SameSite"
                        : "All cookies set HttpOnly/SameSite (HTTP origin)");
            }
        }

        if (succeededModuleIds.contains("cors")) {
            boolean corsIssue = ruleIds.contains("CORS-WILDCARD-CREDENTIALS")
                    || ruleIds.contains("CORS-NULL-CREDENTIALS")
                    || ruleIds.contains("CORS-MISSING-VARY-ORIGIN");
            if (!corsIssue) {
                passed.add("No CORS misconfiguration");
            }
        }

        if (succeededModuleIds.contains("sqli-passive")
                && bodySkippedReason == null
                && Sanitizer.isTextContentType(response.contentType())
                && !response.body().isEmpty()) {
            boolean dbError = ruleIds.stream().anyMatch(r -> r.startsWith("SQLI-PASSIVE-"));
            if (!dbError) {
                passed.add(response.bodyTruncated()
                        ? "No database error signatures detected (scanned prefix)"
                        : "No database error signatures detected");
            }
        }

        // Intentionally HTML/XHTML-only: XssScanner checks charset on HTML documents to prevent legacy
        // encoding ambiguity; JSON responses are UTF-8 by RFC 8259 Section 8.1 and do not emit missing-charset findings.
        if (succeededModuleIds.contains("xss-defense")
                && isHtml
                && !ruleIds.contains("XSS-DEF-MISSING-CHARSET")) {
            passed.add("Explicit charset in Content-Type");
        }

        if (succeededModuleIds.contains(TlsPostureAuditor.ID)
                && isHttps
                && response.tlsSessionInfo() != null) {
            var tls = response.tlsSessionInfo();
            if (!ruleIds.contains("TLS-LEGACY-PROTOCOL")
                    && ("TLSv1.3".equalsIgnoreCase(tls.protocol()) || "TLSv1.2".equalsIgnoreCase(tls.protocol()))) {
                passed.add(tls.protocol() + " negotiated");
            }
            if (tls.daysUntilExpiry() != null && tls.daysUntilExpiry() > 30L
                    && !ruleIds.contains("TLS-CERT-EXPIRED")
                    && !ruleIds.contains("TLS-CERT-EXPIRING-SOON")) {
                passed.add("Certificate valid (>30d remaining)");
            }
        }

        if (succeededModuleIds.contains(HtmlHygieneAuditor.ID)
                && isHtml
                && bodySkippedReason == null
                && !response.bodyTruncated()
                && !response.body().isEmpty()
                && ruleIds.stream().noneMatch(r -> r.startsWith("HTML-"))) {
            passed.add("No HTML hygiene issues detected");
        }

        return passed;
    }

    static String findNonIdentityContentEncoding(List<String> headerValues) {
        if (headerValues == null || headerValues.isEmpty()) {
            return null;
        }
        List<String> nonIdentity = new ArrayList<>();
        for (String header : headerValues) {
            if (header == null) {
                continue;
            }
            for (String token : header.split(",", -1)) {
                String trimmed = token.trim();
                if (!trimmed.isEmpty() && !"identity".equalsIgnoreCase(trimmed)) {
                    nonIdentity.add(trimmed);
                }
            }
        }
        return nonIdentity.isEmpty() ? null : String.join(", ", nonIdentity);
    }

    private static String sha256Prefix16(String text) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(text.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest, 0, 8);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable in JVM.", ex);
        }
    }

    private static void shutdownExecutor(ExecutorService executor) {
        executor.shutdown();
        try {
            if (!executor.awaitTermination(5, TimeUnit.SECONDS)) {
                executor.shutdownNow();
                executor.awaitTermination(5, TimeUnit.SECONDS);
            }
        } catch (InterruptedException ex) {
            executor.shutdownNow();
            Thread.currentThread().interrupt();
        }
    }

    /**
     * Thread-safe monotonic pacing guard using {@link System#nanoTime()}.
     */
    static final class RateLimiter {
        private final long intervalNanos;
        private final Object lock = new Object();
        private boolean initialized = false;
        private long nextAllowedNanos = 0L;

        RateLimiter(long rateLimitMs) {
            this.intervalNanos = TimeUnit.MILLISECONDS.toNanos(Math.max(0L, rateLimitMs));
        }

        void awaitSlot() throws InterruptedException {
            if (intervalNanos == 0L) {
                return;
            }
            long waitNanos;
            synchronized (lock) {
                long now = System.nanoTime();
                if (!initialized || (now - nextAllowedNanos) >= 0L) {
                    initialized = true;
                    nextAllowedNanos = now + intervalNanos;
                    return;
                }
                waitNanos = nextAllowedNanos - now;
                nextAllowedNanos += intervalNanos;
            }
            long deadline = System.nanoTime() + waitNanos;
            while (true) {
                if (Thread.interrupted()) {
                    throw new InterruptedException("Interrupted while waiting for rate limiter slot.");
                }
                long remaining = deadline - System.nanoTime();
                if (remaining <= 0L) {
                    return;
                }
                LockSupport.parkNanos(remaining);
            }
        }
    }

    private record Outcome(TargetScanResult result, TargetError error) {
    }
}
