package com.wireprism.model;

import java.net.URI;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Immutable HTTP response wrapper with case-insensitive header lookup and defensive copying.
 */
public record HttpResponse(
        URI finalUri,
        int statusCode,
        Map<String, List<String>> headers,
        String body,
        boolean bodyTruncated,
        long durationMs,
        List<String> redirectChain,
        TlsSessionInfo tlsSessionInfo
) {
    /**
     * Backward-compatible constructor for plaintext HTTP or callers omitting TLS handshake metadata.
     */
    public HttpResponse(
            URI finalUri,
            int statusCode,
            Map<String, List<String>> headers,
            String body,
            boolean bodyTruncated,
            long durationMs,
            List<String> redirectChain
    ) {
        this(finalUri, statusCode, headers, body, bodyTruncated, durationMs, redirectChain, null);
    }
    public HttpResponse {
        Objects.requireNonNull(finalUri, "finalUri must not be null");
        if (statusCode < 100 || statusCode > 599) {
            throw new IllegalArgumentException("HTTP status code out of range: " + statusCode);
        }
        Map<String, List<String>> normalized = new LinkedHashMap<>();
        if (headers != null) {
            for (Map.Entry<String, List<String>> entry : headers.entrySet()) {
                if (entry.getKey() == null || entry.getValue() == null) {
                    continue;
                }
                String lowerKey = entry.getKey().toLowerCase(Locale.ROOT);
                List<String> values = normalized.computeIfAbsent(lowerKey, ignored -> new ArrayList<>());
                for (String value : entry.getValue()) {
                    if (value != null) {
                        values.add(value);
                    }
                }
            }
        }
        Map<String, List<String>> frozen = new LinkedHashMap<>();
        for (Map.Entry<String, List<String>> entry : normalized.entrySet()) {
            frozen.put(entry.getKey(), Collections.unmodifiableList(entry.getValue()));
        }
        headers = Collections.unmodifiableMap(frozen);
        body = body == null ? "" : body;
        if (durationMs < 0) {
            durationMs = 0;
        }
        redirectChain = redirectChain == null ? List.of() : List.copyOf(redirectChain);
    }

    public List<String> headers(String name) {
        if (name == null || name.isBlank()) {
            return List.of();
        }
        return headers.getOrDefault(name.toLowerCase(Locale.ROOT), List.of());
    }

    public Optional<String> firstHeader(String name) {
        List<String> values = headers(name);
        return values.isEmpty() ? Optional.empty() : Optional.of(values.getFirst());
    }

    public Optional<String> contentType() {
        return firstHeader("content-type");
    }
}
