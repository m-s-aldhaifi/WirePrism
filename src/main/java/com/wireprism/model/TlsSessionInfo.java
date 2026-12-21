package com.wireprism.model;

import com.wireprism.config.Sanitizer;

import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSession;
import java.security.cert.Certificate;
import java.security.cert.CertificateParsingException;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Collection;
import java.util.List;

/**
 * Compact, immutable TLS handshake metadata snapshot captured from {@code jdkResponse.sslSession()}.
 * Never retains raw certificate bytes, PEM payloads, or Subject/Issuer PII.
 */
public record TlsSessionInfo(
        String protocol,
        String cipherSuite,
        Instant certNotBefore,
        Instant certNotAfter,
        Long daysUntilExpiry,
        String sigAlgName,
        Integer sanCount
) {
    public TlsSessionInfo {
        protocol = protocol == null ? "" : Sanitizer.truncate(Sanitizer.stripControlAndAnsi(protocol).trim(), 64);
        cipherSuite = cipherSuite == null ? "" : Sanitizer.truncate(Sanitizer.stripControlAndAnsi(cipherSuite).trim(), 128);
        sigAlgName = (sigAlgName == null || sigAlgName.isBlank())
                ? null
                : Sanitizer.truncate(Sanitizer.stripControlAndAnsi(sigAlgName).trim(), 64);
    }

    public static TlsSessionInfo fromSslSession(SSLSession session, Instant now) {
        if (session == null) {
            return null;
        }
        Instant clock = now == null ? Instant.now() : now;
        String protocol = session.getProtocol();
        String cipherSuite = session.getCipherSuite();
        Instant notBefore = null;
        Instant notAfter = null;
        Long daysUntilExpiry = null;
        String sigAlgName = null;
        Integer sanCount = null;

        try {
            Certificate[] peerCerts = session.getPeerCertificates();
            if (peerCerts != null && peerCerts.length > 0 && peerCerts[0] instanceof X509Certificate leaf) {
                if (leaf.getNotBefore() != null) {
                    notBefore = leaf.getNotBefore().toInstant();
                }
                if (leaf.getNotAfter() != null) {
                    notAfter = leaf.getNotAfter().toInstant();
                    daysUntilExpiry = computeDaysUntilExpiry(notAfter, clock);
                }
                sigAlgName = leaf.getSigAlgName();
                try {
                    Collection<List<?>> sans = leaf.getSubjectAlternativeNames();
                    sanCount = sans == null ? 0 : sans.size();
                } catch (CertificateParsingException ignored) {
                    sanCount = null;
                }
            }
        } catch (SSLPeerUnverifiedException | RuntimeException ignored) {
            // Leave leaf certificate metadata null when peer certificates are unavailable.
        }

        return new TlsSessionInfo(protocol, cipherSuite, notBefore, notAfter, daysUntilExpiry, sigAlgName, sanCount);
    }

    public static long computeDaysUntilExpiry(Instant certNotAfter, Instant now) {
        Duration remaining = Duration.between(now, certNotAfter);
        long wholeDays = remaining.toDays();
        if (certNotAfter.isBefore(now) && wholeDays >= 0L) {
            return -1L;
        }
        return wholeDays;
    }
}
