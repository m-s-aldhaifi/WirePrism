package com.wireprism.modules;

import com.wireprism.config.Sanitizer;
import com.wireprism.model.Confidence;
import com.wireprism.model.CvssV31Calculator;
import com.wireprism.model.Finding;
import com.wireprism.model.HttpResponse;
import com.wireprism.model.Severity;
import com.wireprism.model.TargetEndpoint;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Passive database error-disclosure auditor.
 *
 * <p><strong>Honest scope notice:</strong> Despite the class name {@code SqlInjectionScanner},
 * this module is strictly passive. It sends zero active SQL injection payloads and scans only the
 * bounded baseline response body for unhandled database error strings. A match indicates error
 * disclosure (CWE-209), NOT proof of active SQL injection exploitability.
 */
public final class SqlInjectionScanner implements VulnerabilityModule {
    public static final String ID = "sqli-passive";
    private static final int MAX_SCAN_CHARS = 524_288; // 512 KiB CPU safety cap
    private static final int PADDING_HALF_WINDOW = 160;
    private static final int SNIPPET_HALF_WINDOW = 60;

    // Every pattern is strictly linear (fixed literals or bounded fixed-length digits; zero nested quantifiers).
    private static final List<DbErrorSignature> SIGNATURES = List.of(
            new DbErrorSignature("JDBC_SQLEXCEPTION", "JDBC SQLException",
                    Pattern.compile("java\\.sql\\.SQLException", Pattern.CASE_INSENSITIVE)),
            new DbErrorSignature("POSTGRES_PSQLEXCEPTION", "PostgreSQL PSQLException",
                    Pattern.compile("org\\.postgresql\\.util\\.PSQLException", Pattern.CASE_INSENSITIVE)),
            new DbErrorSignature("SQLITE_EXCEPTION", "SQLiteException",
                    Pattern.compile("SQLiteException", Pattern.CASE_INSENSITIVE)),
            new DbErrorSignature("PHP_PDO_EXCEPTION", "PHP PDOException",
                    Pattern.compile("PDOException", Pattern.CASE_INSENSITIVE)),
            new DbErrorSignature("SQLSTATE_CODE", "SQLSTATE error token",
                    Pattern.compile("SQLSTATE\\[", Pattern.CASE_INSENSITIVE)),
            new DbErrorSignature("ORACLE_ORA_ERROR", "Oracle ORA error code",
                    Pattern.compile("ORA-\\d{5}")),
            new DbErrorSignature("MYSQL_SYNTAX_ERROR", "MySQL/MariaDB syntax error",
                    Pattern.compile("You have an error in your SQL syntax", Pattern.CASE_INSENSITIVE)),
            new DbErrorSignature("POSTGRES_SYNTAX_ERROR", "PostgreSQL syntax error",
                    Pattern.compile("syntax error at or near", Pattern.CASE_INSENSITIVE)),
            new DbErrorSignature("MSSQL_QUOTATION_ERROR", "SQL Server quotation error",
                    Pattern.compile("Unclosed quotation mark after the character string", Pattern.CASE_INSENSITIVE)),
            new DbErrorSignature("MSSQL_OLEDB_ERROR", "Microsoft OLE DB SQL Server error",
                    Pattern.compile("Microsoft OLE DB Provider for SQL Server", Pattern.CASE_INSENSITIVE))
    );

    @Override
    public String id() {
        return ID;
    }

    @Override
    public String name() {
        return "Passive Database Error Disclosure Auditor (SqlInjectionScanner)";
    }

    @Override
    public String description() {
        return "PASSIVE ONLY — zero active SQLi payloads. Scans bounded text responses for unhandled "
                + "database error disclosures (CWE-209), which do NOT prove active exploitability.";
    }

    @Override
    public List<Finding> scan(TargetEndpoint target, HttpResponse response) {
        if (!Sanitizer.isTextContentType(response.contentType())) {
            return List.of();
        }
        String body = response.body();
        if (body == null || body.isEmpty()) {
            return List.of();
        }
        String bounded = body.length() > MAX_SCAN_CHARS ? body.substring(0, MAX_SCAN_CHARS) : body;
        String url = target.sanitizedUrl();
        List<Finding> findings = new ArrayList<>();

        for (DbErrorSignature signature : SIGNATURES) {
            Matcher matcher = signature.pattern().matcher(bounded);
            if (!matcher.find()) {
                continue;
            }
            int padStart = Math.max(0, matcher.start() - PADDING_HALF_WINDOW);
            int padEnd = Math.min(bounded.length(), matcher.end() + PADDING_HALF_WINDOW);
            String redactedWindow = Sanitizer.redactSecretsInText(bounded.substring(padStart, padEnd));
            Matcher centered = signature.pattern().matcher(redactedWindow);
            String rawSnippet;
            if (centered.find()) {
                int start = Math.max(0, centered.start() - SNIPPET_HALF_WINDOW);
                int end = Math.min(redactedWindow.length(), centered.end() + SNIPPET_HALF_WINDOW);
                rawSnippet = redactedWindow.substring(start, end);
            } else {
                rawSnippet = redactedWindow;
            }
            String snippet = Sanitizer.sanitizeEvidence(rawSnippet);

            findings.add(new Finding(
                    "SQLI-PASSIVE-" + signature.key(),
                    ID,
                    "Database error message disclosed: " + signature.label(),
                    Severity.MEDIUM,
                    Confidence.MEDIUM,
                    CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
                    url,
                    snippet,
                    "The baseline response body contains a recognizable database error pattern (" + signature.label()
                            + "). This passive indicator exposes internal error context (CWE-209) and warrants manual "
                            + "code review; it does NOT prove active SQL injection exploitability.",
                    "Handle database exceptions server-side, log detailed diagnostics only to protected internal logs, "
                            + "return generic error pages, and verify parameterized queries are used consistently.",
                    List.of("CWE-209"),
                    List.of("https://cwe.mitre.org/data/definitions/209.html")
            ));
        }
        return findings;
    }

    private record DbErrorSignature(String key, String label, Pattern pattern) {
    }
}
