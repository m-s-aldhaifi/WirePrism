package com.wireprism.model;

import com.wireprism.config.Sanitizer;

import java.util.Locale;

/**
 * Severity classification ordered from highest to lowest impact rank.
 */
public enum Severity {
    CRITICAL(4),
    HIGH(3),
    MEDIUM(2),
    LOW(1),
    INFO(0);

    private final int rank;

    Severity(int rank) {
        this.rank = rank;
    }

    public int rank() {
        return rank;
    }

    public boolean meetsOrExceeds(Severity threshold) {
        return threshold != null && this.rank >= threshold.rank;
    }

    public static Severity parse(String value) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException("Severity must not be blank");
        }
        return switch (value.trim().toLowerCase(Locale.ROOT)) {
            case "critical" -> CRITICAL;
            case "high" -> HIGH;
            case "medium" -> MEDIUM;
            case "low" -> LOW;
            case "info" -> INFO;
            default -> throw new IllegalArgumentException(
                    "Invalid severity '" + Sanitizer.truncate(Sanitizer.stripControlAndAnsi(value), 64)
                            + "'. Allowed values: critical, high, medium, low, info.");
        };
    }
}
