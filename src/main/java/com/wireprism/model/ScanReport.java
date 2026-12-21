package com.wireprism.model;

import java.time.Instant;
import java.util.List;
import java.util.Objects;

/**
 * Top-level immutable scan report shared across HTML, PDF, JSON, SARIF, and Web UI outputs.
 */
public record ScanReport(
        String toolName,
        String toolVersion,
        Instant generatedAt,
        String scanMode,
        String disclaimer,
        List<String> enabledModules,
        ScanSummary summary,
        CrawlStats crawlStats,
        List<TargetScanResult> targets,
        List<GroupedFinding> groupedFindings,
        List<Finding> findings,
        List<TargetError> errors,
        List<ModuleWarning> warnings,
        BaselineDiff baselineDiff
) {
    public static final String TOOL_NAME = "WirePrism";
    public static final String SCHEMA_VERSION = "1.1";
    private static final String FALLBACK_VERSION = "1.2.1";
    public static final String TOOL_VERSION = resolveToolVersion();
    public static final String SCAN_MODE = "PASSIVE_ONLY (single GET/HEAD baseline request per endpoint; zero active payloads)";
    public static final String DEFAULT_DISCLAIMER =
            "WirePrism performs strictly passive defensive auditing of HTTP responses. Findings reflect observable "
                    + "configuration and disclosure indicators, not proven active exploitability. CVSS v3.1 scores are "
                    + CvssAssessment.BASELINE_DISCLAIMER + ".";

    public ScanReport {
        Objects.requireNonNull(toolName, "toolName must not be null");
        Objects.requireNonNull(toolVersion, "toolVersion must not be null");
        Objects.requireNonNull(generatedAt, "generatedAt must not be null");
        Objects.requireNonNull(scanMode, "scanMode must not be null");
        Objects.requireNonNull(disclaimer, "disclaimer must not be null");
        Objects.requireNonNull(summary, "summary must not be null");
        crawlStats = crawlStats == null ? CrawlStats.disabled() : crawlStats;
        enabledModules = enabledModules == null ? List.of() : List.copyOf(enabledModules);
        targets = targets == null ? List.of() : List.copyOf(targets);
        findings = findings == null ? List.of() : List.copyOf(findings);
        groupedFindings = groupedFindings == null ? GroupedFinding.fromFindings(findings) : List.copyOf(groupedFindings);
        errors = errors == null ? List.of() : List.copyOf(errors);
        warnings = warnings == null ? List.of() : List.copyOf(warnings);
        baselineDiff = baselineDiff == null ? BaselineDiff.disabled() : baselineDiff;
    }

    /**
     * Backward-compatible constructor for callers/tests omitting {@code baselineDiff}.
     */
    public ScanReport(
            String toolName,
            String toolVersion,
            Instant generatedAt,
            String scanMode,
            String disclaimer,
            List<String> enabledModules,
            ScanSummary summary,
            CrawlStats crawlStats,
            List<TargetScanResult> targets,
            List<GroupedFinding> groupedFindings,
            List<Finding> findings,
            List<TargetError> errors,
            List<ModuleWarning> warnings
    ) {
        this(
                toolName,
                toolVersion,
                generatedAt,
                scanMode,
                disclaimer,
                enabledModules,
                summary,
                crawlStats,
                targets,
                groupedFindings,
                findings,
                errors,
                warnings,
                BaselineDiff.disabled()
        );
    }

    /**
     * Backward-compatible constructor for callers/tests omitting v1.1 crawl stats and grouped findings.
     */
    public ScanReport(
            String toolName,
            String toolVersion,
            Instant generatedAt,
            String scanMode,
            String disclaimer,
            List<String> enabledModules,
            ScanSummary summary,
            List<TargetScanResult> targets,
            List<Finding> findings,
            List<TargetError> errors,
            List<ModuleWarning> warnings
    ) {
        this(
                toolName,
                toolVersion,
                generatedAt,
                scanMode,
                disclaimer,
                enabledModules,
                summary,
                CrawlStats.disabled(),
                targets,
                GroupedFinding.fromFindings(findings),
                findings,
                errors,
                warnings,
                BaselineDiff.disabled()
        );
    }

    private static String resolveToolVersion() {
        Package pkg = ScanReport.class.getPackage();
        String impl = pkg != null ? pkg.getImplementationVersion() : null;
        if (impl != null && !impl.isBlank()) {
            return impl.trim();
        }
        return FALLBACK_VERSION;
    }
}
