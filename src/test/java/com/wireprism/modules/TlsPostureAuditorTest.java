package com.wireprism.modules;

import com.wireprism.model.Finding;
import com.wireprism.model.HttpResponse;
import com.wireprism.model.Severity;
import com.wireprism.model.TargetEndpoint;
import com.wireprism.model.TlsSessionInfo;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TlsPostureAuditorTest {
    private static final Instant NOW = Instant.parse("2026-12-21T12:00:00Z");
    private static final String URL = "https://tls.example.com/";
    private static final TargetEndpoint HTTPS_TARGET = new TargetEndpoint(URI.create(URL), URL);

    @Test
    void flagsLegacyProtocolsWeakCiphersExpiryAndWeakSignatures() {
        TlsPostureAuditor auditor = new TlsPostureAuditor();

        for (String legacy : List.of("TLSv1.0", "TLSv1.1", "TLSv1", "SSLv3")) {
            TlsSessionInfo tls = new TlsSessionInfo(
                    legacy, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
                    NOW.minus(10, ChronoUnit.DAYS), NOW.plus(90, ChronoUnit.DAYS), 90L, "SHA256withRSA", 1);
            List<Finding> findings = auditor.evaluate(URL, tls, NOW, null);
            assertTrue(findings.stream().anyMatch(f -> f.ruleId().equals("TLS-LEGACY-PROTOCOL")
                    && f.severity() == Severity.HIGH), "Expected HIGH for " + legacy);
        }

        // Weak cipher -> MEDIUM.
        TlsSessionInfo weakCipher = new TlsSessionInfo(
                "TLSv1.2", "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
                NOW.minus(10, ChronoUnit.DAYS), NOW.plus(90, ChronoUnit.DAYS), 90L, "SHA256withRSA", 1);
        assertTrue(auditor.evaluate(URL, weakCipher, NOW, null).stream()
                .anyMatch(f -> f.ruleId().equals("TLS-WEAK-CIPHER") && f.severity() == Severity.MEDIUM));

        // Expired cert (even by 1 hour) -> HIGH.
        TlsSessionInfo expired = new TlsSessionInfo(
                "TLSv1.3", "TLS_AES_256_GCM_SHA384",
                NOW.minus(90, ChronoUnit.DAYS), NOW.minus(1, ChronoUnit.HOURS), -1L, "SHA256withRSA", 1);
        assertEquals(-1L, TlsSessionInfo.computeDaysUntilExpiry(NOW.minus(1, ChronoUnit.HOURS), NOW));
        assertTrue(auditor.evaluate(URL, expired, NOW, null).stream()
                .anyMatch(f -> f.ruleId().equals("TLS-CERT-EXPIRED") && f.severity() == Severity.HIGH));

        // Expiring in 5 days -> MEDIUM.
        TlsSessionInfo exp5 = new TlsSessionInfo(
                "TLSv1.3", "TLS_AES_256_GCM_SHA384",
                NOW.minus(90, ChronoUnit.DAYS), NOW.plus(5, ChronoUnit.DAYS), 5L, "SHA256withRSA", 1);
        assertTrue(auditor.evaluate(URL, exp5, NOW, null).stream()
                .anyMatch(f -> f.ruleId().equals("TLS-CERT-EXPIRING-SOON") && f.severity() == Severity.MEDIUM));

        // Expiring in 20 days -> LOW.
        TlsSessionInfo exp20 = new TlsSessionInfo(
                "TLSv1.3", "TLS_AES_256_GCM_SHA384",
                NOW.minus(90, ChronoUnit.DAYS), NOW.plus(20, ChronoUnit.DAYS), 20L, "SHA256withRSA", 1);
        assertTrue(auditor.evaluate(URL, exp20, NOW, null).stream()
                .anyMatch(f -> f.ruleId().equals("TLS-CERT-EXPIRING-SOON") && f.severity() == Severity.LOW));

        // Weak SHA1withRSA signature -> MEDIUM.
        TlsSessionInfo weakSig = new TlsSessionInfo(
                "TLSv1.3", "TLS_AES_256_GCM_SHA384",
                NOW.minus(10, ChronoUnit.DAYS), NOW.plus(90, ChronoUnit.DAYS), 90L, "SHA1withRSA", 1);
        assertTrue(auditor.evaluate(URL, weakSig, NOW, null).stream()
                .anyMatch(f -> f.ruleId().equals("TLS-WEAK-CERT-SIG") && f.severity() == Severity.MEDIUM));
    }

    @Test
    void passesModernTlsEmitsHstsPreloadHintInfoAndSkipsPlainHttp() {
        TlsPostureAuditor auditor = new TlsPostureAuditor();

        TlsSessionInfo modern = new TlsSessionInfo(
                "TLSv1.3", "TLS_AES_256_GCM_SHA384",
                NOW.minus(10, ChronoUnit.DAYS), NOW.plus(90, ChronoUnit.DAYS), 90L, "SHA256withECDSA", 2);

        HttpResponse hstsNoPreload = new HttpResponse(
                URI.create(URL), 200,
                Map.of("Strict-Transport-Security", List.of("max-age=31536000; includeSubDomains")),
                "", false, 5L, List.of(), modern);
        List<Finding> hints = auditor.evaluate(URL, modern, NOW, hstsNoPreload);
        assertEquals(1, hints.size());
        assertEquals("TLS-HSTS-PRELOAD-HINT", hints.getFirst().ruleId());
        assertEquals(Severity.INFO, hints.getFirst().severity());
        assertEquals(0.0, hints.getFirst().cvss().baseScore());
        assertTrue(hints.getFirst().description().toLowerCase().contains("does not check live browser preload-list"));

        // Preload without includeSubDomains -> INFO hint explicitly notes missing includeSubDomains.
        HttpResponse hstsPreloadOnly = new HttpResponse(
                URI.create(URL), 200,
                Map.of("Strict-Transport-Security", List.of("max-age=31536000; preload")),
                "", false, 5L, List.of(), modern);
        List<Finding> preloadOnly = auditor.evaluate(URL, modern, NOW, hstsPreloadOnly);
        assertTrue(preloadOnly.stream().anyMatch(f -> f.ruleId().equals("TLS-HSTS-PRELOAD-HINT")
                && f.description().contains("includeSubDomains")));

        // Full HSTS preload directives + TLS 1.3 + 90d cert -> zero findings.
        HttpResponse hstsFull = new HttpResponse(
                URI.create(URL), 200,
                Map.of("Strict-Transport-Security", List.of("max-age=31536000; includeSubDomains; preload")),
                "", false, 5L, List.of(), modern);
        assertTrue(auditor.evaluate(URL, modern, NOW, hstsFull).isEmpty());

        // Plaintext HTTP skipped completely.
        TargetEndpoint httpTarget = new TargetEndpoint(URI.create("http://plain.example.com/"), "http://plain.example.com/");
        HttpResponse httpResp = new HttpResponse(
                URI.create("http://plain.example.com/"), 200, Map.of(), "", false, 5L, List.of(), modern);
        assertTrue(auditor.scan(httpTarget, httpResp).isEmpty());

        // Live module scan with HTTPS + null session info produces no crash.
        HttpResponse httpsNoSession = new HttpResponse(URI.create(URL), 200, Map.of(), "", false, 5L, List.of(), null);
        assertFalse(auditor.scan(HTTPS_TARGET, httpsNoSession).stream().anyMatch(f -> f.severity() == Severity.HIGH));
    }
}
