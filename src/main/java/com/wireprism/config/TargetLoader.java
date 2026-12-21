package com.wireprism.config;

import com.wireprism.model.TargetEndpoint;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Safely loads, validates, allowlist-checks, and deduplicates scan targets from CLI flags and files.
 */
public final class TargetLoader {
    public static final int MAX_TARGETS_FILE_BYTES = 1_048_576; // 1 MiB
    public static final int MAX_TARGETS_LINES = 1_000;

    private TargetLoader() {
    }

    public static List<TargetEndpoint> loadTargets(
            List<String> cliTargets,
            Path targetsFile,
            ScopeValidator scopeValidator
    ) {
        Set<TargetEndpoint> unique = new LinkedHashSet<>();

        if (cliTargets != null) {
            for (String raw : cliTargets) {
                unique.add(validateSingle(raw, scopeValidator, "CLI --target"));
            }
        }

        if (targetsFile != null) {
            Path safePath = Sanitizer.validateInputFile(targetsFile);
            String content = readBoundedUtf8(safePath);
            if (content.indexOf('\0') >= 0) {
                throw new IllegalArgumentException("Targets file contains forbidden NUL byte.");
            }
            if (content.startsWith("\uFEFF")) {
                content = content.substring(1);
            }
            String[] lines = content.split("\\r?\\n", -1);
            int effectiveLines = (lines.length > 0 && lines[lines.length - 1].isEmpty())
                    ? lines.length - 1
                    : lines.length;
            if (effectiveLines > MAX_TARGETS_LINES) {
                throw new IllegalArgumentException(
                        "Targets file exceeds maximum allowed line count (" + MAX_TARGETS_LINES + ").");
            }
            for (int i = 0; i < lines.length; i++) {
                String trimmed = lines[i].trim();
                if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                    continue;
                }
                unique.add(validateSingle(trimmed, scopeValidator, "targets-file line " + (i + 1)));
            }
        }

        if (unique.isEmpty()) {
            throw new IllegalArgumentException("No targets provided. Specify --target <url> and/or --targets-file <path>.");
        }
        return List.copyOf(unique);
    }

    private static TargetEndpoint validateSingle(String raw, ScopeValidator scopeValidator, String source) {
        try {
            URI normalized = ScopeValidator.normalizeAndValidateUri(raw);
            scopeValidator.validateAllowlist(normalized);
            String sanitizedUrl = Sanitizer.sanitizeUrl(normalized.toString());
            return new TargetEndpoint(normalized, sanitizedUrl);
        } catch (ScopeViolationException ex) {
            throw new ScopeViolationException("Rejected target from " + source + ": " + ex.getMessage(), ex);
        }
    }

    private static String readBoundedUtf8(Path path) {
        try {
            long size = Files.size(path);
            if (size > MAX_TARGETS_FILE_BYTES) {
                throw new IllegalArgumentException(
                        "Targets file exceeds maximum allowed size (" + MAX_TARGETS_FILE_BYTES + " bytes).");
            }
        } catch (IOException ex) {
            throw new IllegalArgumentException("Failed to inspect targets file: " + Sanitizer.sanitizeForLog(ex.getMessage()), ex);
        }

        try (InputStream in = Files.newInputStream(path);
             ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buffer = new byte[4096];
            int total = 0;
            int read;
            while ((read = in.read(buffer)) != -1) {
                total += read;
                if (total > MAX_TARGETS_FILE_BYTES) {
                    throw new IllegalArgumentException(
                            "Targets file exceeds maximum allowed size (" + MAX_TARGETS_FILE_BYTES + " bytes).");
                }
                out.write(buffer, 0, read);
            }
            CharsetDecoder decoder = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT);
            try {
                return decoder.decode(ByteBuffer.wrap(out.toByteArray())).toString();
            } catch (CharacterCodingException ex) {
                throw new IllegalArgumentException("Targets file must be valid UTF-8.", ex);
            }
        } catch (IOException ex) {
            throw new IllegalArgumentException("Failed to read targets file: " + Sanitizer.sanitizeForLog(ex.getMessage()), ex);
        }
    }
}
