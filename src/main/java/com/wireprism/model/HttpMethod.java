package com.wireprism.model;

import java.util.Locale;

/**
 * Strictly passive HTTP methods allowed by WirePrism.
 */
public enum HttpMethod {
    GET,
    HEAD;

    public static HttpMethod parse(String value) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException("HTTP method must not be blank");
        }
        return switch (value.trim().toUpperCase(Locale.ROOT)) {
            case "GET" -> GET;
            case "HEAD" -> HEAD;
            default -> throw new IllegalArgumentException(
                    "Unsupported HTTP method '" + value + "'. WirePrism is strictly passive and only permits GET or HEAD.");
        };
    }
}
