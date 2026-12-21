package com.wireprism.report;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import com.wireprism.config.Sanitizer;
import com.wireprism.model.BaselineDiff;
import com.wireprism.model.CrawlStats;
import com.wireprism.model.CvssAssessment;
import com.wireprism.model.Finding;
import com.wireprism.model.GroupedFinding;
import com.wireprism.model.ModuleWarning;
import com.wireprism.model.ReportFormat;
import com.wireprism.model.ScanReport;
import com.wireprism.model.ScanSummary;
import com.wireprism.model.Severity;
import com.wireprism.model.TargetError;
import com.wireprism.model.TlsSessionInfo;

import java.io.IOException;
import java.nio.file.Path;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Serializes {@link ScanReport} strictly via Jackson using the compact, deduplicated v1.1 schema
 * (disclaimer emitted once at top level, grouped findings included, and compact per-target metadata
 * without repeating full finding objects inside {@code targets[]}).
 */
public final class JsonReportGenerator implements ReportGenerator {
    private final ObjectMapper objectMapper;

    public JsonReportGenerator() {
        this.objectMapper = new ObjectMapper()
                .registerModule(new JavaTimeModule())
                .disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS)
                .enable(SerializationFeature.INDENT_OUTPUT);
    }

    @Override
    public ReportFormat format() {
        return ReportFormat.JSON;
    }

    @Override
    public Path generate(ScanReport report, Path canonicalOutputDir) throws IOException {
        JsonReportDto payload = toDto(report);
        Path targetFile = Sanitizer.safeReportFile(canonicalOutputDir, ReportFormat.JSON);
        ReportContextSupport.writeAtomically(targetFile,
                tempFile -> objectMapper.writeValue(tempFile.toFile(), payload));
        return targetFile;
    }

    public static JsonReportDto toDto(ScanReport report) {
        BaselineDiff baseline = report.baselineDiff();
        boolean baselineEnabled = baseline != null && baseline.enabled();
        Map<GroupKey, Boolean> groupHasNew = new HashMap<>();
        if (baselineEnabled) {
            for (Finding f : report.findings()) {
                GroupKey key = new GroupKey(f.ruleId(), f.severity());
                boolean isNew = baseline.isNew(f);
                groupHasNew.merge(key, isNew, (a, b) -> a || b);
            }
        }

        List<CompactTargetDto> targets = report.targets().stream()
                .map(t -> new CompactTargetDto(
                        t.requestedUrl(),
                        t.finalUrl(),
                        t.statusCode(),
                        t.contentType(),
                        t.bodyTruncated(),
                        t.bodySkippedReason(),
                        t.bodyHashPrefix(),
                        t.detectedPlatform(),
                        t.durationMs(),
                        t.redirectChain(),
                        t.findings().size(),
                        t.findings().stream().map(Finding::ruleId).distinct().toList(),
                        t.passedChecks(),
                        t.moduleWarnings(),
                        t.tlsSessionInfo()
                ))
                .toList();

        List<CompactGroupedFindingDto> grouped = report.groupedFindings().stream()
                .map(g -> new CompactGroupedFindingDto(
                        g.ruleId(),
                        g.moduleId(),
                        g.title(),
                        g.severity().name(),
                        g.confidence().name(),
                        compactCvss(g.cvss()),
                        g.description(),
                        g.remediation(),
                        g.cwes(),
                        g.references(),
                        g.affectedCount(),
                        g.affectedUrls(),
                        g.sampleEvidence(),
                        baselineEnabled
                                ? (Boolean.TRUE.equals(groupHasNew.get(new GroupKey(g.ruleId(), g.severity())))
                                ? "NEW" : "EXISTING")
                                : null
                ))
                .toList();

        List<CompactFindingDto> flatFindings = report.findings().stream()
                .map(f -> new CompactFindingDto(
                        f.ruleId(),
                        f.moduleId(),
                        f.title(),
                        f.severity().name(),
                        f.confidence().name(),
                        compactCvss(f.cvss()),
                        f.targetUrl(),
                        f.evidence(),
                        f.description(),
                        f.remediation(),
                        f.cwes(),
                        f.references(),
                        baselineEnabled ? (baseline.isNew(f) ? "NEW" : "EXISTING") : null
                ))
                .toList();

        BaselineDiffDto baselineDto = baselineEnabled
                ? new BaselineDiffDto(
                        true,
                        baseline.baselinePath(),
                        baseline.newCount(),
                        baseline.existingCount(),
                        baseline.resolvedCount(),
                        baseline.targetSetChanged(),
                        baseline.newFingerprints())
                : null;

        return new JsonReportDto(
                ScanReport.SCHEMA_VERSION,
                report.toolName(),
                report.toolVersion(),
                report.generatedAt(),
                report.scanMode(),
                report.disclaimer(),
                CvssAssessment.BASELINE_DISCLAIMER,
                report.enabledModules(),
                report.summary(),
                report.crawlStats(),
                baselineDto,
                grouped,
                targets,
                flatFindings,
                report.errors(),
                report.warnings()
        );
    }

    private record GroupKey(String ruleId, Severity severity) {
    }

    private static CompactCvssDto compactCvss(CvssAssessment cvss) {
        return new CompactCvssDto(cvss.vector(), cvss.baseScore(), cvss.rating());
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record BaselineDiffDto(
            boolean enabled,
            String baselinePath,
            int newCount,
            int existingCount,
            int resolvedCount,
            boolean targetSetChanged,
            List<String> newFingerprints
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record JsonReportDto(
            String schemaVersion,
            String toolName,
            String toolVersion,
            Instant generatedAt,
            String scanMode,
            String disclaimer,
            String cvssDisclaimer,
            List<String> enabledModules,
            ScanSummary summary,
            CrawlStats crawlStats,
            BaselineDiffDto baselineDiff,
            List<CompactGroupedFindingDto> groupedFindings,
            List<CompactTargetDto> targets,
            List<CompactFindingDto> findings,
            List<TargetError> errors,
            List<ModuleWarning> warnings
    ) {
    }

    public record CompactCvssDto(String vector, double baseScore, String rating) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record CompactGroupedFindingDto(
            String ruleId,
            String moduleId,
            String title,
            String severity,
            String confidence,
            CompactCvssDto cvss,
            String description,
            String remediation,
            List<String> cwes,
            List<String> references,
            int affectedCount,
            List<String> affectedUrls,
            List<String> sampleEvidence,
            String baselineStatus
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record CompactFindingDto(
            String ruleId,
            String moduleId,
            String title,
            String severity,
            String confidence,
            CompactCvssDto cvss,
            String targetUrl,
            String evidence,
            String description,
            String remediation,
            List<String> cwes,
            List<String> references,
            String baselineStatus
    ) {
    }

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record CompactTargetDto(
            String requestedUrl,
            String finalUrl,
            int statusCode,
            String contentType,
            boolean bodyTruncated,
            String bodySkippedReason,
            String bodyHashPrefix,
            String detectedPlatform,
            long durationMs,
            List<String> redirectChain,
            int findingCount,
            List<String> ruleIds,
            List<String> passedChecks,
            List<ModuleWarning> moduleWarnings,
            TlsSessionInfo tls
    ) {
    }
}
