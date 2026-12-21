package com.wireprism.http;

import com.wireprism.config.Sanitizer;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Collection;

/**
 * Builds an {@link SSLContext} that retains standard system root trust anchors and optionally
 * adds explicit X.509/PEM CA certificate(s) for internal staging endpoints without ever disabling
 * certificate or hostname validation.
 */
public final class CustomSslContextFactory {
    private static final int MAX_CA_FILE_BYTES = 262_144; // 256 KiB

    private CustomSslContextFactory() {
    }

    public static SSLContext create(Path caCertPath) {
        if (caCertPath == null) {
            try {
                return SSLContext.getDefault();
            } catch (GeneralSecurityException ex) {
                throw new IllegalStateException("Failed to initialize default SSLContext.", ex);
            }
        }

        Path safePath = Sanitizer.validateInputFile(caCertPath);
        byte[] certBytes = readBounded(safePath);

        try {
            CertificateFactory certFactory = CertificateFactory.getInstance("X.509");
            Collection<? extends Certificate> customCerts;
            try (InputStream in = new ByteArrayInputStream(certBytes)) {
                customCerts = certFactory.generateCertificates(in);
            }
            if (customCerts.isEmpty()) {
                throw new IllegalArgumentException("No X.509 certificates found in --ca-cert file: "
                        + Sanitizer.sanitizeForLog(caCertPath.toString()));
            }

            KeyStore combined = KeyStore.getInstance(KeyStore.getDefaultType());
            combined.load(null, null);

            int index = 0;
            // Preserve default JVM/OS root CAs.
            TrustManagerFactory defaultTmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            defaultTmf.init((KeyStore) null);
            for (TrustManager tm : defaultTmf.getTrustManagers()) {
                if (tm instanceof X509TrustManager x509Tm) {
                    for (X509Certificate accepted : x509Tm.getAcceptedIssuers()) {
                        combined.setCertificateEntry("system-ca-" + index++, accepted);
                    }
                }
            }

            // Add user-supplied staging/internal CA certificates.
            for (Certificate cert : customCerts) {
                if (!(cert instanceof X509Certificate x509)) {
                    throw new IllegalArgumentException("Non-X.509 certificate entry in --ca-cert file.");
                }
                combined.setCertificateEntry("custom-ca-" + index++, x509);
            }

            TrustManagerFactory combinedTmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            combinedTmf.init(combined);

            SSLContext sslContext = SSLContext.getInstance("TLS");
            sslContext.init(null, combinedTmf.getTrustManagers(), new SecureRandom());
            return sslContext;
        } catch (GeneralSecurityException | IOException ex) {
            throw new IllegalArgumentException(
                    "Failed to load custom CA certificate from '" + Sanitizer.sanitizeForLog(caCertPath.toString())
                            + "': " + Sanitizer.sanitizeForLog(ex.getMessage()),
                    ex);
        }
    }

    private static byte[] readBounded(Path safePath) {
        try (InputStream in = Files.newInputStream(safePath);
             ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buffer = new byte[4096];
            int total = 0;
            int read;
            while ((read = in.read(buffer)) != -1) {
                total += read;
                if (total > MAX_CA_FILE_BYTES) {
                    throw new IllegalArgumentException(
                            "--ca-cert file must be between 1 and " + MAX_CA_FILE_BYTES + " bytes.");
                }
                out.write(buffer, 0, read);
            }
            if (total == 0) {
                throw new IllegalArgumentException(
                        "--ca-cert file must be between 1 and " + MAX_CA_FILE_BYTES + " bytes.");
            }
            return out.toByteArray();
        } catch (IOException ex) {
            throw new IllegalArgumentException(
                    "Failed to read --ca-cert file: " + Sanitizer.sanitizeForLog(ex.getMessage()), ex);
        }
    }
}
