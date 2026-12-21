package com.wireprism.model;

import java.util.Objects;

/**
 * Immutable record of a target that could not be fetched or validated during scanning.
 */
public record TargetError(String targetUrl, String reason) {
    public TargetError {
        Objects.requireNonNull(targetUrl, "targetUrl must not be null");
        reason = (reason == null || reason.isBlank()) ? "Unknown error" : reason;
    }
}
