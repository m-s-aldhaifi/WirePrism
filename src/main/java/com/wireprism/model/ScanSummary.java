package com.wireprism.model;

import java.util.Collections;
import java.util.EnumMap;
import java.util.Map;
import java.util.Objects;

/**
 * Aggregate counts and timing metadata for a completed scan run.
 */
public record ScanSummary(
        int targetsRequested,
        int targetsSucceeded,
        int targetsFailed,
        int totalFindings,
        Map<Severity, Integer> countsBySeverity,
        int moduleWarnings,
        String maxSeverity,
        long durationMs
) {
    public ScanSummary {
        EnumMap<Severity, Integer> normalized = new EnumMap<>(Severity.class);
        for (Severity sev : Severity.values()) {
            normalized.put(sev, 0);
        }
        if (countsBySeverity != null) {
            for (Map.Entry<Severity, Integer> entry : countsBySeverity.entrySet()) {
                if (entry.getKey() != null && entry.getValue() != null) {
                    normalized.put(entry.getKey(), entry.getValue());
                }
            }
        }
        countsBySeverity = Collections.unmodifiableMap(normalized);
        maxSeverity = Objects.requireNonNullElse(maxSeverity, "NONE");
    }
}
