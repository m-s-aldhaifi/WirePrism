package com.wireprism.model;

import com.wireprism.config.Sanitizer;

import java.net.URI;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Immutable representation of an outbound passive HTTP request with validated headers.
 */
public record HttpRequest(HttpMethod method, URI uri, Map<String, String> headers) {
    public HttpRequest {
        Objects.requireNonNull(method, "method must not be null");
        Objects.requireNonNull(uri, "uri must not be null");
        Map<String, String> copy = new LinkedHashMap<>();
        if (headers != null) {
            for (Map.Entry<String, String> entry : headers.entrySet()) {
                Objects.requireNonNull(entry.getKey(), "header name must not be null");
                Objects.requireNonNull(entry.getValue(), "header value must not be null");
                Map.Entry<String, String> validated = Sanitizer.validateHeaderEntry(entry.getKey(), entry.getValue());
                copy.put(validated.getKey(), validated.getValue());
            }
        }
        headers = Collections.unmodifiableMap(copy);
    }
}
