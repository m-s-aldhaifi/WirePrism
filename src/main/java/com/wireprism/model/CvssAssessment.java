package com.wireprism.model;

import java.util.Objects;

/**
 * Computed CVSS v3.1 base score assessment labeled transparently as a posture estimate.
 */
public record CvssAssessment(String vector, double baseScore, String rating, String disclaimer) {
    public static final String BASELINE_DISCLAIMER =
            "Baseline Posture Estimate (reference indicator, not an exploitability verdict)";

    public CvssAssessment {
        Objects.requireNonNull(vector, "vector must not be null");
        Objects.requireNonNull(rating, "rating must not be null");
        if (baseScore < 0.0 || baseScore > 10.0) {
            throw new IllegalArgumentException("CVSS baseScore must be between 0.0 and 10.0: " + baseScore);
        }
        disclaimer = (disclaimer == null || disclaimer.isBlank()) ? BASELINE_DISCLAIMER : disclaimer;
    }
}
