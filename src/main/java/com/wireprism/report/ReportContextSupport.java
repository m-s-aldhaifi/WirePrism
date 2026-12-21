package com.wireprism.report;

import com.wireprism.config.Sanitizer;
import com.wireprism.config.ScopeValidator;
import com.wireprism.model.BaselineDiff;
import com.wireprism.model.CrawlStats;
import com.wireprism.model.CvssAssessment;
import com.wireprism.model.Finding;
import com.wireprism.model.GroupedFinding;
import com.wireprism.model.ScanReport;
import com.wireprism.model.Severity;
import com.wireprism.model.TargetScanResult;
import com.wireprism.modules.PlatformDetector;
import org.thymeleaf.context.Context;

import java.io.IOException;
import java.net.URI;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Builds sanitized Thymeleaf template models shared by HTML and PDF generators,
 * and writes artifacts atomically with owner-only {@code 0600} permissions.
 */
public final class ReportContextSupport {
    public static final String JS_SHELL_NOTICE =
            "Note: Single HTML page contains JS app shell markers; client-side routes require JS execution"
                    + " which WirePrism does not perform.";
    private static final int PDF_MAX_INLINE_URLS = 8;
    private static final int HTML_COLLAPSE_UNIFORM_THRESHOLD = 15;
    private static final int MAX_CLUSTER_SAMPLE_PATHS = 3;
    private static final int MAX_PDF_SKIPPED_HOSTS = 5;
    private static final Set<PosixFilePermission> OWNER_READ_WRITE =
            PosixFilePermissions.fromString("rw-------");

    private static final Map<String, String> PDF_PASSED_CHECK_TOKENS = Map.ofEntries(
            Map.entry("HSTS present and strong", "HSTS Strong"),
            Map.entry("HSTS present (consider includeSubDomains)", "HSTS OK"),
            Map.entry("Enforcing CSP header present", "CSP Header"),
            Map.entry("Clickjacking defense present", "Anti-Clickjack"),
            Map.entry("X-Content-Type-Options: nosniff", "XCTO nosniff"),
            Map.entry("Referrer-Policy header present", "Referrer Hdr"),
            Map.entry("Meta referrer policy detected", "Meta Referrer"),
            Map.entry("Permissions-Policy header present", "Perm-Policy"),
            Map.entry("COOP present", "COOP"),
            Map.entry("COEP present", "COEP"),
            Map.entry("CORP present", "CORP"),
            Map.entry("Cache-Control: no-store on auth/session response", "Auth no-store"),
            Map.entry("No Set-Cookie headers returned", "No Cookies"),
            Map.entry("All cookies set Secure/HttpOnly/SameSite", "Cookies OK"),
            Map.entry("All cookies set HttpOnly/SameSite (HTTP origin)", "Cookies OK (HTTP)"),
            Map.entry("No CORS misconfiguration", "CORS OK"),
            Map.entry("No database error signatures detected (scanned prefix)", "No DB Err*"),
            Map.entry("No database error signatures detected", "No DB Err"),
            Map.entry("Explicit charset in Content-Type", "Charset OK"),
            Map.entry("TLSv1.3 negotiated", "TLS 1.3"),
            Map.entry("TLSv1.2 negotiated", "TLS 1.2"),
            Map.entry("Certificate valid (>30d remaining)", "Cert >30d"),
            Map.entry("No HTML hygiene issues detected", "HTML OK")
    );

    private ReportContextSupport() {
    }

    static Context buildContext(ScanReport report) {
        Context ctx = new Context();
        ctx.setVariable("toolName", Sanitizer.stripControlAndAnsi(report.toolName()));
        ctx.setVariable("toolVersion", Sanitizer.stripControlAndAnsi(report.toolVersion()));
        ctx.setVariable("generatedAt", DateTimeFormatter.ISO_INSTANT.format(
                report.generatedAt().truncatedTo(ChronoUnit.SECONDS)));
        ctx.setVariable("scanMode", Sanitizer.stripControlAndAnsi(report.scanMode()));
        ctx.setVariable("disclaimer", Sanitizer.stripControlAndAnsi(report.disclaimer()));
        ctx.setVariable("cvssDisclaimer", CvssAssessment.BASELINE_DISCLAIMER);
        ctx.setVariable("enabledModules", Sanitizer.stripControlAndAnsi(String.join(", ", report.enabledModules())));

        ctx.setVariable("targetsRequested", report.summary().targetsRequested());
        ctx.setVariable("targetsSucceeded", report.summary().targetsSucceeded());
        ctx.setVariable("targetsFailed", report.summary().targetsFailed());
        ctx.setVariable("totalFindings", report.summary().totalFindings());
        ctx.setVariable("moduleWarningCount", report.summary().moduleWarnings());
        ctx.setVariable("maxSeverity", report.summary().maxSeverity());
        ctx.setVariable("durationMs", report.summary().durationMs());

        int critical = report.summary().countsBySeverity().getOrDefault(Severity.CRITICAL, 0);
        int high = report.summary().countsBySeverity().getOrDefault(Severity.HIGH, 0);
        int medium = report.summary().countsBySeverity().getOrDefault(Severity.MEDIUM, 0);
        int low = report.summary().countsBySeverity().getOrDefault(Severity.LOW, 0);
        int info = report.summary().countsBySeverity().getOrDefault(Severity.INFO, 0);
        int barTotal = Math.max(1, report.summary().totalFindings());

        ctx.setVariable("countCritical", critical);
        ctx.setVariable("countHigh", high);
        ctx.setVariable("countMedium", medium);
        ctx.setVariable("countLow", low);
        ctx.setVariable("countInfo", info);

        ctx.setVariable("pctCritical", percent(critical, barTotal));
        ctx.setVariable("pctHigh", percent(high, barTotal));
        ctx.setVariable("pctMedium", percent(medium, barTotal));
        ctx.setVariable("pctLow", percent(low, barTotal));
        ctx.setVariable("pctInfo", percent(info, barTotal));

        List<HostingContextView> hostingContexts = buildHostingContexts(report.targets());
        ctx.setVariable("hostingContexts", hostingContexts);

        BaselineDiff baseline = report.baselineDiff();
        boolean baselineEnabled = baseline != null && baseline.enabled();
        ctx.setVariable("baselineEnabled", baselineEnabled);
        ctx.setVariable("baselineView", baselineEnabled ? new BaselineView(
                Sanitizer.stripControlAndAnsi(baseline.baselinePath() == null ? "baseline.json" : baseline.baselinePath()),
                baseline.newCount(),
                baseline.existingCount(),
                baseline.resolvedCount(),
                baseline.targetSetChanged()
        ) : null);

        Map<GroupKey, Boolean> groupHasNew = new HashMap<>();
        if (baselineEnabled) {
            for (Finding f : report.findings()) {
                groupHasNew.merge(new GroupKey(f.ruleId(), f.severity()), baseline.isNew(f), (a, b) -> a || b);
            }
        }

        int targetsSucceeded = report.summary().targetsSucceeded();
        List<GroupedFindingView> groupedFindings = report.groupedFindings().stream()
                .map(g -> toGroupedFindingView(
                        g,
                        targetsSucceeded,
                        hostingContexts,
                        baselineEnabled
                                ? (Boolean.TRUE.equals(groupHasNew.get(new GroupKey(g.ruleId(), g.severity())))
                                ? "NEW" : "EXISTING")
                                : null))
                .toList();
        ctx.setVariable("groupedFindings", groupedFindings);
        ctx.setVariable("groupedFindingCount", groupedFindings.size());

        CrawlStats crawl = report.crawlStats();
        ctx.setVariable("crawlEnabled", crawl.enabled());
        ctx.setVariable("crawlStats", toCrawlView(crawl));

        List<TargetView> targets = report.targets().stream()
                .map(ReportContextSupport::toTargetView)
                .toList();
        ctx.setVariable("targets", targets);

        List<ErrorView> errors = report.errors().stream()
                .map(e -> new ErrorView(
                        Sanitizer.sanitizeUrl(e.targetUrl()),
                        Sanitizer.sanitizeForLog(e.reason())))
                .toList();
        ctx.setVariable("errors", errors);

        List<WarningView> warnings = report.warnings().stream()
                .map(w -> new WarningView(
                        Sanitizer.stripControlAndAnsi(w.moduleId()),
                        Sanitizer.sanitizeUrl(w.targetUrl()),
                        Sanitizer.sanitizeForLog(w.message())))
                .toList();
        ctx.setVariable("warnings", warnings);
        return ctx;
    }

    @FunctionalInterface
    interface TempFileWriter {
        void write(Path tempFile) throws IOException;
    }

    static void writeAtomically(Path targetFile, TempFileWriter writer) throws IOException {
        Path parent = targetFile.getParent();
        if (parent == null) {
            throw new IOException("Target report path has no parent directory.");
        }
        Path tempFile = Files.createTempFile(parent, targetFile.getFileName().toString() + ".", ".tmp");
        boolean moved = false;
        Throwable pending = null;
        try {
            applyOwnerOnlyPermissions(tempFile);
            writer.write(tempFile);
            applyOwnerOnlyPermissions(tempFile);
            try {
                Files.move(tempFile, targetFile, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException ex) {
                Files.move(tempFile, targetFile, StandardCopyOption.REPLACE_EXISTING);
            }
            applyOwnerOnlyPermissions(targetFile);
            moved = true;
        } catch (Throwable ex) {
            pending = ex;
            throw ex;
        } finally {
            if (!moved) {
                try {
                    Files.deleteIfExists(tempFile);
                } catch (IOException suppressed) {
                    if (pending != null) {
                        pending.addSuppressed(suppressed);
                    }
                }
            }
        }
    }

    static void applyOwnerOnlyPermissions(Path file) {
        try {
            Files.setPosixFilePermissions(file, OWNER_READ_WRITE);
        } catch (UnsupportedOperationException | IOException ignored) {
            // Best-effort on non-POSIX filesystems.
        }
    }

    static String formatScore(double score) {
        return String.format(java.util.Locale.ROOT, "%.1f", score);
    }

    private static int percent(int count, int total) {
        return Math.min(100, Math.round((count * 100.0f) / total));
    }

    public static List<HostingContextView> buildHostingContexts(List<TargetScanResult> targets) {
        if (targets == null || targets.isEmpty()) {
            return List.of();
        }
        Map<String, Integer> counts = new LinkedHashMap<>();
        for (TargetScanResult t : targets) {
            if (t.detectedPlatform() != null && !t.detectedPlatform().isBlank()) {
                String cleanPlatform = Sanitizer.stripControlAndAnsi(t.detectedPlatform().trim());
                if (!cleanPlatform.isEmpty()) {
                    counts.merge(cleanPlatform, 1, Integer::sum);
                }
            }
        }
        if (counts.isEmpty()) {
            return List.of();
        }
        int totalTargets = targets.size();
        return counts.entrySet().stream()
                .sorted(Comparator.<Map.Entry<String, Integer>>comparingInt(Map.Entry::getValue).reversed()
                        .thenComparing(Map.Entry::getKey))
                .map(entry -> {
                    String platform = entry.getKey();
                    String guidance = PlatformDetector.hostingGuidance(platform);
                    return new HostingContextView(
                            platform,
                            Sanitizer.stripControlAndAnsi(guidance),
                            entry.getValue(),
                            totalTargets
                    );
                })
                .toList();
    }

    private static GroupedFindingView toGroupedFindingView(
            GroupedFinding g,
            int targetsSucceeded,
            List<HostingContextView> hostingContexts,
            String baselineStatus
    ) {
        List<String> sanitizedUrls = g.affectedUrls().stream()
                .map(Sanitizer::sanitizeUrl)
                .toList();
        List<String> sanitizedEvidence = g.sampleEvidence().stream()
                .map(Sanitizer::sanitizeEvidence)
                .toList();

        String rawRemediation = Sanitizer.stripControlAndAnsi(g.remediation());
        String hostingNote = null;
        for (HostingContextView hc : hostingContexts) {
            Optional<String> hintOpt = PlatformDetector.headerRemediationHint(Optional.of(hc.platform()));
            if (hintOpt.isPresent()) {
                String hint = Sanitizer.stripControlAndAnsi(hintOpt.get());
                int idx = rawRemediation.indexOf(hint);
                if (idx >= 0) {
                    String stripped = (rawRemediation.substring(0, idx)
                            + rawRemediation.substring(idx + hint.length())).trim();
                    rawRemediation = stripped;
                    hostingNote = "Hosting note: Managed platform (" + hc.platform()
                            + ") — see Detected Hosting Context above.";
                    break;
                }
            }
        }

        String pdfAffectedSummary;
        int affectedCount = g.affectedCount();
        boolean htmlCollapseAllTargets = (affectedCount == targetsSucceeded && targetsSucceeded > HTML_COLLAPSE_UNIFORM_THRESHOLD);
        if (affectedCount == targetsSucceeded && targetsSucceeded > 1) {
            pdfAffectedSummary = "All " + targetsSucceeded + " scanned targets (see Scanned Targets table below)";
        } else if (affectedCount > PDF_MAX_INLINE_URLS) {
            List<String> head = sanitizedUrls.subList(0, Math.min(PDF_MAX_INLINE_URLS, sanitizedUrls.size()));
            int remaining = affectedCount - head.size();
            pdfAffectedSummary = String.join(", ", head)
                    + " (+" + remaining + " more; see HTML or JSON report for complete list)";
        } else {
            pdfAffectedSummary = String.join(", ", sanitizedUrls);
        }

        return new GroupedFindingView(
                Sanitizer.stripControlAndAnsi(g.ruleId()),
                Sanitizer.stripControlAndAnsi(g.moduleId()),
                Sanitizer.stripControlAndAnsi(g.title()),
                g.severity().name(),
                g.confidence().name(),
                formatScore(g.cvss().baseScore()),
                Sanitizer.stripControlAndAnsi(g.cvss().rating()),
                Sanitizer.stripControlAndAnsi(g.cvss().vector()),
                Sanitizer.stripControlAndAnsi(g.cvss().disclaimer()),
                affectedCount,
                sanitizedUrls,
                pdfAffectedSummary,
                htmlCollapseAllTargets,
                sanitizedEvidence,
                Sanitizer.stripControlAndAnsi(g.description()),
                rawRemediation,
                hostingNote,
                g.cwes().isEmpty() ? "N/A" : Sanitizer.stripControlAndAnsi(String.join(", ", g.cwes())),
                g.references().isEmpty() ? "None" : Sanitizer.stripControlAndAnsi(String.join(", ", g.references())),
                baselineStatus
        );
    }

    public static ClusterView describeBodyCluster(CrawlStats.BodyCluster cluster) {
        String hashPrefix = Sanitizer.stripControlAndAnsi(cluster.bodyHashPrefix());
        List<String> sanitizedUrls = cluster.urls().stream().map(Sanitizer::sanitizeUrl).toList();
        String sharedOriginPath = null;
        String sharedDisplayPath = null;
        boolean allSameOriginAndPath = sanitizedUrls.size() >= 2;
        Set<String> distinctDisplayPaths = new LinkedHashSet<>();

        for (String rawUrl : sanitizedUrls) {
            OriginPath op = extractOriginPath(rawUrl);
            if (op == null) {
                allSameOriginAndPath = false;
                continue;
            }
            distinctDisplayPaths.add(op.displayPath());
            if (sharedOriginPath == null) {
                sharedOriginPath = op.key();
                sharedDisplayPath = op.displayPath();
            } else if (!sharedOriginPath.equals(op.key())) {
                allSameOriginAndPath = false;
            }
        }

        if (allSameOriginAndPath && sharedDisplayPath != null) {
            String notice = cluster.count() + " query variants of " + sharedDisplayPath
                    + " returned identical HTML body (query parameters may be handled client-side by JS)";
            return new ClusterView(hashPrefix, cluster.count(), sanitizedUrls, notice, "");
        }

        String notice = cluster.count() + " routes returned identical HTML body - possible SPA fallback; "
                + "client-side routes require JS execution which WirePrism does not perform";
        String pdfPathsNote = "";
        if (!distinctDisplayPaths.isEmpty()) {
            List<String> samplePaths = distinctDisplayPaths.stream().limit(MAX_CLUSTER_SAMPLE_PATHS).toList();
            int remaining = distinctDisplayPaths.size() - samplePaths.size();
            pdfPathsNote = "(e.g. " + String.join(", ", samplePaths)
                    + (remaining > 0 ? ", +" + remaining + " more" : "") + ")";
        }
        return new ClusterView(hashPrefix, cluster.count(), sanitizedUrls, notice, pdfPathsNote);
    }

    public static String formatSkippedScopeSummaryLabel(int sampleSize, int skippedByScope) {
        boolean capped = sampleSize >= CrawlStats.MAX_SKIPPED_SCOPE_SAMPLE && skippedByScope > sampleSize;
        if (capped) {
            return "Skipped out-of-scope sample (" + sampleSize
                    + " unique origin+path sampled; cap reached, " + skippedByScope
                    + " skipped link occurrences)";
        }
        return "Skipped out-of-scope sample (" + sampleSize
                + " unique origin+path; " + skippedByScope + " skipped link occurrences)";
    }

    private static CrawlView toCrawlView(CrawlStats crawl) {
        List<ClusterView> clusters = crawl.identicalBodyClusters().stream()
                .map(ReportContextSupport::describeBodyCluster)
                .toList();
        List<String> skippedSample = crawl.skippedScopeSample().stream()
                .map(ReportContextSupport::sanitizeDiagnosticEntry)
                .filter(s -> !s.isEmpty())
                .toList();
        String skippedHostsSummary = buildSkippedHostsSummary(skippedSample);
        int sampleSize = skippedSample.size();
        boolean capped = sampleSize >= CrawlStats.MAX_SKIPPED_SCOPE_SAMPLE && crawl.skippedByScope() > sampleSize;
        String skippedScopeLabel = formatSkippedScopeSummaryLabel(sampleSize, crawl.skippedByScope());
        String skippedPdfLabel = "Skipped out-of-scope hosts (" + sampleSize
                + " unique origin+path" + (capped ? " sampled; cap reached, " : "; ")
                + crawl.skippedByScope() + " skipped link occurrences): ";
        boolean authGateDetected = crawl.authGateDetected();
        String authGateNotice = null;
        if (authGateDetected) {
            String sanitizedGateUrl = (crawl.authGateUrl() == null || crawl.authGateUrl().isBlank())
                    ? "" : sanitizeDiagnosticEntry(crawl.authGateUrl());
            String gateTarget = sanitizedGateUrl.isEmpty() ? "login route" : sanitizedGateUrl;
            authGateNotice = "Note: Crawl landed on login page (" + gateTarget
                    + "); authenticated pages were not discovered or audited.";
        }
        boolean jsShellDetected = crawl.jsShellDetected();
        String jsShellNotice = jsShellDetected ? JS_SHELL_NOTICE : null;
        return new CrawlView(
                crawl.seedCount(),
                crawl.pagesDiscovered(),
                crawl.pagesScanned(),
                crawl.pagesFailed(),
                crawl.skippedByRobots(),
                crawl.skippedBySafetyFilter(),
                crawl.skippedByAssetFilter(),
                crawl.skippedByQueryCap(),
                crawl.skippedByScope(),
                crawl.skippedByCap(),
                crawl.sitemapUrlsFound(),
                crawl.maxDepthReached(),
                crawl.timedOut() ? "Yes (partial results returned)" : "No",
                clusters,
                skippedSample,
                skippedScopeLabel,
                skippedPdfLabel,
                skippedHostsSummary,
                authGateDetected,
                authGateNotice,
                jsShellDetected,
                jsShellNotice
        );
    }

    private static OriginPath extractOriginPath(String rawUrl) {
        try {
            URI uri = URI.create(rawUrl);
            String scheme = uri.getScheme();
            String host = uri.getHost();
            if (scheme == null || host == null || host.isBlank()) {
                return null;
            }
            String lowerScheme = scheme.toLowerCase(Locale.ROOT);
            if (!"http".equals(lowerScheme) && !"https".equals(lowerScheme)) {
                return null;
            }
            String normalizedHost = ScopeValidator.normalizeHost(host);
            int port = uri.getPort();
            int effectivePort = port == -1 ? ("https".equals(lowerScheme) ? 443 : 80) : port;
            String displayHost = normalizedHost.contains(":") ? "[" + normalizedHost + "]" : normalizedHost;
            String rawPath = uri.getRawPath();
            String path = (rawPath == null || rawPath.isEmpty()) ? "/" : rawPath;
            String displayPath = Sanitizer.truncate(Sanitizer.stripControlAndAnsi(path), 120);
            return new OriginPath(lowerScheme + "://" + displayHost + ":" + effectivePort + path, displayPath);
        } catch (RuntimeException ex) {
            return null;
        }
    }

    private static String sanitizeDiagnosticEntry(String raw) {
        String sanitized = Sanitizer.sanitizeUrl(raw);
        int q = sanitized.indexOf('?');
        if (q >= 0) {
            sanitized = sanitized.substring(0, q);
        }
        int h = sanitized.indexOf('#');
        if (h >= 0) {
            sanitized = sanitized.substring(0, h);
        }
        return Sanitizer.truncate(Sanitizer.stripControlAndAnsi(sanitized), 160);
    }

    private static String buildSkippedHostsSummary(List<String> skippedSample) {
        if (skippedSample.isEmpty()) {
            return "";
        }
        Map<String, Integer> hostCounts = new LinkedHashMap<>();
        for (String entry : skippedSample) {
            String host = extractDisplayHost(entry);
            if (!host.isEmpty()) {
                hostCounts.merge(host, 1, Integer::sum);
            }
        }
        if (hostCounts.isEmpty()) {
            return "";
        }
        List<Map.Entry<String, Integer>> sorted = hostCounts.entrySet().stream()
                .sorted(Comparator.<Map.Entry<String, Integer>>comparingInt(Map.Entry::getValue).reversed()
                        .thenComparing(Map.Entry::getKey))
                .toList();
        String joined = sorted.stream()
                .limit(MAX_PDF_SKIPPED_HOSTS)
                .map(e -> e.getKey() + " (" + e.getValue() + ")")
                .collect(Collectors.joining(", "));
        int remainingHosts = sorted.size() - Math.min(MAX_PDF_SKIPPED_HOSTS, sorted.size());
        return remainingHosts > 0 ? joined + " (+" + remainingHosts + " more hosts)" : joined;
    }

    private static String extractDisplayHost(String sanitizedUrl) {
        try {
            URI uri = URI.create(sanitizedUrl);
            String host = uri.getHost();
            if (host != null && !host.isBlank()) {
                String lower = host.toLowerCase(Locale.ROOT);
                return uri.getPort() != -1 ? lower + ":" + uri.getPort() : lower;
            }
        } catch (IllegalArgumentException ignored) {
            // Fall through to blank.
        }
        return "";
    }

    private static TargetView toTargetView(TargetScanResult t) {
        String bodyStatus = t.bodySkippedReason() != null
                ? "Skipped (" + Sanitizer.stripControlAndAnsi(t.bodySkippedReason()) + ")"
                : (t.bodyTruncated() ? "Yes (capped)" : "No");
        String pdfPassed = t.passedChecks().isEmpty()
                ? "None"
                : t.passedChecks().stream()
                .map(c -> PDF_PASSED_CHECK_TOKENS.getOrDefault(c, Sanitizer.stripControlAndAnsi(c)))
                .collect(Collectors.joining(" \u00B7 "));
        return new TargetView(
                Sanitizer.sanitizeUrl(t.requestedUrl()),
                Sanitizer.sanitizeUrl(t.finalUrl()),
                t.statusCode(),
                t.contentType().isBlank() ? "-" : Sanitizer.stripControlAndAnsi(t.contentType()),
                (t.detectedPlatform() == null || t.detectedPlatform().isBlank())
                        ? "-" : Sanitizer.stripControlAndAnsi(t.detectedPlatform()),
                (t.bodyHashPrefix() == null || t.bodyHashPrefix().isBlank())
                        ? "-" : Sanitizer.stripControlAndAnsi(t.bodyHashPrefix()),
                bodyStatus,
                t.durationMs() + " ms",
                t.findings().size(),
                t.passedChecks().isEmpty()
                        ? "None"
                        : Sanitizer.stripControlAndAnsi(String.join("; ", t.passedChecks())),
                pdfPassed,
                t.redirectChain().isEmpty()
                        ? "None"
                        : Sanitizer.sanitizeForLog(String.join(" | ", t.redirectChain()))
        );
    }

    public record HostingContextView(String platform, String guidance, int affectedTargets, int totalTargets) {
    }

    private record GroupKey(String ruleId, Severity severity) {
    }

    private record OriginPath(String key, String displayPath) {
    }

    record BaselineView(
            String baselinePath,
            int newCount,
            int existingCount,
            int resolvedCount,
            boolean targetSetChanged
    ) {
    }

    record GroupedFindingView(
            String ruleId,
            String moduleId,
            String title,
            String severity,
            String confidence,
            String cvssScore,
            String cvssRating,
            String cvssVector,
            String cvssDisclaimer,
            int affectedCount,
            List<String> affectedUrls,
            String pdfAffectedSummary,
            boolean htmlCollapseAllTargets,
            List<String> sampleEvidence,
            String description,
            String remediation,
            String hostingNote,
            String cwes,
            String references,
            String baselineStatus
    ) {
    }

    record CrawlView(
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
            String timedOut,
            List<ClusterView> clusters,
            List<String> skippedScopeSample,
            String skippedScopeLabel,
            String skippedPdfLabel,
            String skippedHostsSummary,
            boolean authGateDetected,
            String authGateNotice,
            boolean jsShellDetected,
            String jsShellNotice
    ) {
    }

    public record ClusterView(
            String hashPrefix,
            int count,
            List<String> urls,
            String notice,
            String pdfPathsNote
    ) {
    }

    record TargetView(
            String requestedUrl,
            String finalUrl,
            int statusCode,
            String contentType,
            String detectedPlatform,
            String bodyHashPrefix,
            String bodyTruncated,
            String duration,
            int findingCount,
            String passedChecks,
            String pdfPassedChecks,
            String redirectSummary
    ) {
    }

    record ErrorView(String targetUrl, String reason) {
    }

    record WarningView(String moduleId, String targetUrl, String message) {
    }
}
