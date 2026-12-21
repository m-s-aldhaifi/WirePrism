package com.wireprism.model;

import java.net.URI;
import java.util.Objects;

/**
 * Immutable normalized scan target paired with its redacted display URL.
 */
public record TargetEndpoint(URI uri, String sanitizedUrl) {
    public TargetEndpoint {
        Objects.requireNonNull(uri, "uri must not be null");
        Objects.requireNonNull(sanitizedUrl, "sanitizedUrl must not be null");
        if (sanitizedUrl.isBlank()) {
            throw new IllegalArgumentException("sanitizedUrl must not be blank");
        }
    }
}
