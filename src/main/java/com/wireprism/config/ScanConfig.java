package com.wireprism.config;

import com.wireprism.model.HttpMethod;
import com.wireprism.model.ReportFormat;
import com.wireprism.model.Severity;
import com.wireprism.model.TargetEndpoint;

import java.nio.file.Path;
import java.util.Collections;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Immutable validated configuration for a WirePrism scan invocation.
 */
public record ScanConfig(
        List<TargetEndpoint> targets,
        List<String> allowHosts,
        boolean allowPrivateIps,
        Path caCertPath,
        HttpMethod method,
        Map<String, String> customHeaders,
        List<String> enabledModuleIds,
        int threads,
        boolean virtualThreads,
        long rateLimitMs,
        int timeoutSec,
        int maxRedirects,
        int maxBodyKb,
        Set<ReportFormat> formats,
        Path outputDir,
        Severity failOn,
        boolean verbose,
        boolean quiet,
        CrawlConfig crawlConfig,
        boolean includeWww
) {
    public static final int MIN_THREADS = 1;
    public static final int MAX_THREADS = 64;
    public static final long MIN_RATE_LIMIT_MS = 0L;
    public static final long MAX_RATE_LIMIT_MS = 60_000L;
    public static final int MIN_TIMEOUT_SEC = 1;
    public static final int MAX_TIMEOUT_SEC = 120;
    public static final int MIN_REDIRECTS = 0;
    public static final int MAX_REDIRECTS = 5;
    public static final int MIN_BODY_KB = 64;
    public static final int MAX_BODY_KB = 10_240;

    /**
     * Backward-compatible constructor defaulting {@code crawlConfig} to disabled and {@code includeWww} to false.
     */
    public ScanConfig(
            List<TargetEndpoint> targets,
            List<String> allowHosts,
            boolean allowPrivateIps,
            Path caCertPath,
            HttpMethod method,
            Map<String, String> customHeaders,
            List<String> enabledModuleIds,
            int threads,
            boolean virtualThreads,
            long rateLimitMs,
            int timeoutSec,
            int maxRedirects,
            int maxBodyKb,
            Set<ReportFormat> formats,
            Path outputDir,
            Severity failOn,
            boolean verbose,
            boolean quiet
    ) {
        this(
                targets,
                allowHosts,
                allowPrivateIps,
                caCertPath,
                method,
                customHeaders,
                enabledModuleIds,
                threads,
                virtualThreads,
                rateLimitMs,
                timeoutSec,
                maxRedirects,
                maxBodyKb,
                formats,
                outputDir,
                failOn,
                verbose,
                quiet,
                CrawlConfig.disabled(),
                false
        );
    }

    public ScanConfig {
        Objects.requireNonNull(targets, "targets must not be null");
        if (targets.isEmpty()) {
            throw new IllegalArgumentException("At least one target is required.");
        }
        targets = List.copyOf(targets);

        Objects.requireNonNull(allowHosts, "allowHosts must not be null");
        if (allowHosts.isEmpty()) {
            throw new IllegalArgumentException("At least one --allow-host entry is required.");
        }
        allowHosts = List.copyOf(allowHosts);

        Objects.requireNonNull(method, "method must not be null");

        Map<String, String> copiedHeaders = new LinkedHashMap<>();
        if (customHeaders != null) {
            copiedHeaders.putAll(customHeaders);
        }
        customHeaders = Collections.unmodifiableMap(copiedHeaders);

        Objects.requireNonNull(enabledModuleIds, "enabledModuleIds must not be null");
        if (enabledModuleIds.isEmpty()) {
            throw new IllegalArgumentException("At least one module must be enabled.");
        }
        enabledModuleIds = List.copyOf(enabledModuleIds);

        if (threads < MIN_THREADS || threads > MAX_THREADS) {
            throw new IllegalArgumentException("--threads must be between " + MIN_THREADS + " and " + MAX_THREADS + ".");
        }
        if (rateLimitMs < MIN_RATE_LIMIT_MS || rateLimitMs > MAX_RATE_LIMIT_MS) {
            throw new IllegalArgumentException(
                    "--rate-limit-ms must be between " + MIN_RATE_LIMIT_MS + " and " + MAX_RATE_LIMIT_MS + ".");
        }
        if (timeoutSec < MIN_TIMEOUT_SEC || timeoutSec > MAX_TIMEOUT_SEC) {
            throw new IllegalArgumentException(
                    "--timeout-sec must be between " + MIN_TIMEOUT_SEC + " and " + MAX_TIMEOUT_SEC + ".");
        }
        if (maxRedirects < MIN_REDIRECTS || maxRedirects > MAX_REDIRECTS) {
            throw new IllegalArgumentException(
                    "--max-redirects must be between " + MIN_REDIRECTS + " and " + MAX_REDIRECTS + ".");
        }
        if (maxBodyKb < MIN_BODY_KB || maxBodyKb > MAX_BODY_KB) {
            throw new IllegalArgumentException(
                    "--max-body-kb must be between " + MIN_BODY_KB + " and " + MAX_BODY_KB + ".");
        }

        Objects.requireNonNull(formats, "formats must not be null");
        if (formats.isEmpty()) {
            throw new IllegalArgumentException("At least one report format is required.");
        }
        formats = Collections.unmodifiableSet(EnumSet.copyOf(formats));

        Objects.requireNonNull(outputDir, "outputDir must not be null");

        if (verbose && quiet) {
            throw new IllegalArgumentException("--verbose and --quiet cannot be used together.");
        }

        crawlConfig = crawlConfig == null ? CrawlConfig.disabled() : crawlConfig;
        if (crawlConfig.enabled() && method == HttpMethod.HEAD) {
            throw new IllegalArgumentException(
                    "--crawl cannot be combined with --method HEAD (HEAD responses return no body or links).");
        }
    }
}
