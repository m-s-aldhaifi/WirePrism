package com.wireprism.model;

import java.util.List;
import java.util.Objects;

/**
 * Immutable security posture finding emitted by a passive module.
 */
public record Finding(
        String ruleId,
        String moduleId,
        String title,
        Severity severity,
        Confidence confidence,
        CvssAssessment cvss,
        String targetUrl,
        String evidence,
        String description,
        String remediation,
        List<String> cwes,
        List<String> references
) {
    public Finding {
        Objects.requireNonNull(ruleId, "ruleId must not be null");
        Objects.requireNonNull(moduleId, "moduleId must not be null");
        Objects.requireNonNull(title, "title must not be null");
        Objects.requireNonNull(severity, "severity must not be null");
        Objects.requireNonNull(confidence, "confidence must not be null");
        Objects.requireNonNull(cvss, "cvss must not be null");
        Objects.requireNonNull(targetUrl, "targetUrl must not be null");
        evidence = evidence == null ? "" : evidence;
        description = description == null ? "" : description;
        remediation = remediation == null ? "" : remediation;
        cwes = cwes == null ? List.of() : List.copyOf(cwes);
        references = references == null ? List.of() : List.copyOf(references);
    }

    public String deduplicationKey() {
        return ruleId.length() + ":" + ruleId
                + "|" + targetUrl.length() + ":" + targetUrl
                + "|" + evidence.length() + ":" + evidence;
    }
}
