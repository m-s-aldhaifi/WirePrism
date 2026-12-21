package com.wireprism.model;

import java.util.Objects;

/**
 * Immutable warning recorded when an individual module throws during passive analysis.
 */
public record ModuleWarning(String moduleId, String targetUrl, String message) {
    public ModuleWarning {
        Objects.requireNonNull(moduleId, "moduleId must not be null");
        Objects.requireNonNull(targetUrl, "targetUrl must not be null");
        message = (message == null || message.isBlank()) ? "Module execution error" : message;
    }
}
