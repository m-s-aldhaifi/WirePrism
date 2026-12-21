package com.wireprism.model;

import java.util.List;
import java.util.Objects;

/**
 * Per-target scan result capturing the single baseline response metadata, passed checks,
 * and findings.
 */
public record TargetScanResult(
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
        List<Finding> findings,
        List<String> passedChecks,
        List<ModuleWarning> moduleWarnings,
        TlsSessionInfo tlsSessionInfo
) {
    public TargetScanResult {
        Objects.requireNonNull(requestedUrl, "requestedUrl must not be null");
        Objects.requireNonNull(finalUrl, "finalUrl must not be null");
        contentType = contentType == null ? "" : contentType;
        redirectChain = redirectChain == null ? List.of() : List.copyOf(redirectChain);
        findings = findings == null ? List.of() : List.copyOf(findings);
        passedChecks = passedChecks == null ? List.of() : List.copyOf(passedChecks);
        moduleWarnings = moduleWarnings == null ? List.of() : List.copyOf(moduleWarnings);
    }

    /**
     * Backward-compatible constructor for callers/tests omitting {@code tlsSessionInfo}.
     */
    public TargetScanResult(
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
            List<Finding> findings,
            List<String> passedChecks,
            List<ModuleWarning> moduleWarnings
    ) {
        this(
                requestedUrl,
                finalUrl,
                statusCode,
                contentType,
                bodyTruncated,
                bodySkippedReason,
                bodyHashPrefix,
                detectedPlatform,
                durationMs,
                redirectChain,
                findings,
                passedChecks,
                moduleWarnings,
                null
        );
    }

    /**
     * Backward-compatible constructor for callers/tests omitting v1.1 target metadata.
     */
    public TargetScanResult(
            String requestedUrl,
            String finalUrl,
            int statusCode,
            boolean bodyTruncated,
            long durationMs,
            List<String> redirectChain,
            List<Finding> findings,
            List<ModuleWarning> moduleWarnings
    ) {
        this(
                requestedUrl,
                finalUrl,
                statusCode,
                "",
                bodyTruncated,
                null,
                null,
                null,
                durationMs,
                redirectChain,
                findings,
                List.of(),
                moduleWarnings,
                null
        );
    }
}
