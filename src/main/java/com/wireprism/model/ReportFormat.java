package com.wireprism.model;

import java.util.Locale;

/**
 * Supported report output formats with fixed internal filenames.
 */
public enum ReportFormat {
    HTML("html", "wireprism-report.html"),
    PDF("pdf", "wireprism-report.pdf"),
    JSON("json", "wireprism-report.json"),
    SARIF("sarif", "wireprism-report.sarif");

    private final String id;
    private final String fileName;

    ReportFormat(String id, String fileName) {
        this.id = id;
        this.fileName = fileName;
    }

    public String id() {
        return id;
    }

    public String fileName() {
        return fileName;
    }

    public static ReportFormat parse(String value) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException("Report format must not be blank");
        }
        return switch (value.trim().toLowerCase(Locale.ROOT)) {
            case "html" -> HTML;
            case "pdf" -> PDF;
            case "json" -> JSON;
            case "sarif" -> SARIF;
            default -> throw new IllegalArgumentException(
                    "Unsupported report format '" + value + "'. Allowed values: html, pdf, json, sarif.");
        };
    }
}
