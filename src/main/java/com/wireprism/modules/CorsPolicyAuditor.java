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
import java.util.Locale;
import java.util.Optional;

/**
 * Passive Cross-Origin Resource Sharing (CORS) response policy auditor.
 */
public final class CorsPolicyAuditor implements VulnerabilityModule {
    public static final String ID = "cors";

    @Override
    public String id() {
        return ID;
    }

    @Override
    public String name() {
        return "CORS Policy Auditor";
    }

    @Override
    public String description() {
        return "Passive audit of Access-Control-Allow-Origin, Access-Control-Allow-Credentials, and Vary: Origin hygiene.";
    }

    @Override
    public List<Finding> scan(TargetEndpoint target, HttpResponse response) {
        Optional<String> acaoOpt = response.firstHeader("access-control-allow-origin");
        if (acaoOpt.isEmpty() || acaoOpt.get().isBlank()) {
            return List.of();
        }
        String url = target.sanitizedUrl();
        String acao = acaoOpt.get().trim();
        boolean credentialsAllowed = response.firstHeader("access-control-allow-credentials")
                .map(v -> "true".equalsIgnoreCase(v.trim()))
                .orElse(false);

        List<Finding> findings = new ArrayList<>();

        if ("*".equals(acao)) {
            if (credentialsAllowed) {
                findings.add(new Finding(
                        "CORS-WILDCARD-CREDENTIALS",
                        ID,
                        "CORS allows wildcard origin '*' with credentials",
                        Severity.HIGH,
                        Confidence.HIGH,
                        CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N"),
                        url,
                        Sanitizer.sanitizeEvidence("Access-Control-Allow-Origin: *; Access-Control-Allow-Credentials: true"),
                        "Returning Access-Control-Allow-Origin: * alongside Access-Control-Allow-Credentials: true "
                                + "represents a severe CORS policy misconfiguration (rejected by strict browsers, often "
                                + "paired with permissive origin reflection logic).",
                        "Never combine wildcard '*' with credentials. Allowlist explicit trusted origins and return Vary: Origin.",
                        List.of("CWE-942"),
                        List.of("https://cwe.mitre.org/data/definitions/942.html")
                ));
            } else {
                findings.add(new Finding(
                        "CORS-WILDCARD-PUBLIC",
                        ID,
                        "Wildcard CORS enabled without credentials (informational)",
                        Severity.INFO,
                        Confidence.HIGH,
                        CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"),
                        url,
                        Sanitizer.sanitizeEvidence("Access-Control-Allow-Origin: * (credentials not enabled)"),
                        "Access-Control-Allow-Origin: * without credentials allows any origin to read public responses. "
                                + "This is valid for public non-sensitive assets and is NOT by itself a vulnerability.",
                        "Confirm this endpoint intentionally serves only public non-sensitive content; otherwise restrict ACAO.",
                        List.of(),
                        List.of()
                ));
            }
            return findings;
        }

        if ("null".equalsIgnoreCase(acao) && credentialsAllowed) {
            findings.add(new Finding(
                    "CORS-NULL-CREDENTIALS",
                    ID,
                    "CORS allows 'null' origin with credentials",
                    Severity.HIGH,
                    Confidence.HIGH,
                    CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N"),
                    url,
                    Sanitizer.sanitizeEvidence("Access-Control-Allow-Origin: null; Access-Control-Allow-Credentials: true"),
                    "Allowing the opaque 'null' origin with credentials permits sandboxed iframes or local files to "
                            + "issue credentialed cross-origin reads.",
                    "Remove 'null' from trusted CORS origins and allowlist explicit HTTPS origins only.",
                    List.of("CWE-942"),
                    List.of("https://cwe.mitre.org/data/definitions/942.html")
            ));
        }

        if (!hasVaryOrigin(response.headers("vary"))) {
            findings.add(new Finding(
                    "CORS-MISSING-VARY-ORIGIN",
                    ID,
                    "Specific Access-Control-Allow-Origin returned without Vary: Origin",
                    Severity.LOW,
                    Confidence.MEDIUM,
                    CvssV31Calculator.assess("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"),
                    url,
                    Sanitizer.sanitizeEvidence("Access-Control-Allow-Origin: " + acao + " (Vary: Origin missing)"),
                    "When returning a specific non-wildcard ACAO value, omitting Vary: Origin can cause shared caches "
                            + "to serve one origin's CORS header to another origin.",
                    "Add 'Vary: Origin' whenever Access-Control-Allow-Origin varies based on the request Origin header.",
                    List.of("CWE-942"),
                    List.of("https://cwe.mitre.org/data/definitions/942.html")
            ));
        }
        return findings;
    }

    private static boolean hasVaryOrigin(List<String> varyHeaders) {
        for (String header : varyHeaders) {
            if (header == null) {
                continue;
            }
            for (String token : header.split(",")) {
                String lower = token.trim().toLowerCase(Locale.ROOT);
                if ("origin".equals(lower) || "*".equals(lower)) {
                    return true;
                }
            }
        }
        return false;
    }
}
