package com.wireprism.report;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.wireprism.config.Sanitizer;
import com.wireprism.model.BaselineDiff;
import com.wireprism.model.Finding;
import com.wireprism.model.FindingFingerprint;
import com.wireprism.model.ScanReport;
import com.wireprism.model.TargetScanResult;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

/**
 * Hardened loader for previous WirePrism JSON reports used by {@code --baseline} CI/CD diffing.
 * Rejects symlinks, files larger than 16 MiB, malformed UTF-8, duplicate JSON keys, and
 * non-WirePrism JSON documents without enabling polymorphic deserialization.
 */
public final class BaselineLoader {
    public static final int MAX_BASELINE_BYTES = 16 * 1024 * 1024; // 16 MiB
    private static final int MAX_BASELINE_FINDINGS = 100_000;

    private static final ObjectMapper STRICT_JSON_MAPPER = JsonMapper.builder()
            .enable(JsonParser.Feature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_READING_DUP_TREE_KEY)
            .build();

    private BaselineLoader() {
    }

    public record LoadedBaseline(
            String label,
            Set<String> fingerprints,
            Set<String> targetUrls
    ) {
        public LoadedBaseline {
            fingerprints = fingerprints == null ? Set.of() : Set.copyOf(fingerprints);
            targetUrls = targetUrls == null ? Set.of() : Set.copyOf(targetUrls);
        }
    }

    public static LoadedBaseline load(Path rawPath) {
        if (rawPath == null) {
            throw new IllegalArgumentException("Baseline path must not be null.");
        }
        String rawText = rawPath.toString();
        if (rawText.isBlank() || rawText.indexOf('\0') >= 0) {
            throw new IllegalArgumentException("Invalid baseline file path.");
        }
        Path normalized = rawPath.toAbsolutePath().normalize();
        if (Files.isSymbolicLink(normalized)) {
            throw new IllegalArgumentException(
                    "Refusing to read symlinked baseline file: " + Sanitizer.sanitizeForLog(rawPath.getFileName().toString()));
        }
        Path safePath = Sanitizer.validateInputFile(normalized);
        if (Files.isSymbolicLink(safePath)) {
            throw new IllegalArgumentException("Refusing to read symlinked baseline file.");
        }
        String label = safePath.getFileName() == null
                ? "baseline.json"
                : Sanitizer.truncate(Sanitizer.stripControlAndAnsi(safePath.getFileName().toString()), 128);

        byte[] bytes = readBoundedBytes(safePath);
        String content = decodeStrictUtf8(bytes);
        if (content.indexOf('\0') >= 0) {
            throw new IllegalArgumentException("Baseline file contains forbidden NUL byte.");
        }
        return parseJson(label, content);
    }

    public static LoadedBaseline parseJson(String label, String jsonContent) {
        if (jsonContent == null || jsonContent.isBlank()) {
            throw new IllegalArgumentException("Baseline JSON file is empty.");
        }
        String normalized = jsonContent.startsWith("\uFEFF") ? jsonContent.substring(1) : jsonContent;
        JsonNode root;
        try {
            root = STRICT_JSON_MAPPER.readTree(normalized);
        } catch (JsonProcessingException ex) {
            throw new IllegalArgumentException(
                    "Invalid baseline JSON syntax: " + Sanitizer.sanitizeForLog(ex.getOriginalMessage()));
        }
        if (root == null || !root.isObject()) {
            throw new IllegalArgumentException("Baseline JSON root must be an object.");
        }
        JsonNode toolNameNode = root.get("toolName");
        if (toolNameNode == null || !toolNameNode.isTextual() || !"WirePrism".equals(toolNameNode.asText())) {
            throw new IllegalArgumentException("Baseline JSON is not a valid WirePrism report (missing toolName: WirePrism).");
        }
        JsonNode findingsNode = root.get("findings");
        if (findingsNode == null || !findingsNode.isArray()) {
            throw new IllegalArgumentException("Baseline JSON is missing a valid 'findings' array.");
        }
        if (findingsNode.size() > MAX_BASELINE_FINDINGS) {
            throw new IllegalArgumentException(
                    "Baseline JSON exceeds maximum supported finding count (" + MAX_BASELINE_FINDINGS + ").");
        }

        Set<String> fingerprints = new LinkedHashSet<>();
        for (int i = 0; i < findingsNode.size(); i++) {
            JsonNode item = findingsNode.get(i);
            if (item == null || !item.isObject()) {
                throw new IllegalArgumentException("Baseline finding entry #" + i + " must be an object.");
            }
            JsonNode ruleIdNode = item.get("ruleId");
            JsonNode targetUrlNode = item.get("targetUrl");
            JsonNode evidenceNode = item.get("evidence");
            if (ruleIdNode == null || !ruleIdNode.isTextual() || ruleIdNode.asText().isBlank()) {
                throw new IllegalArgumentException("Baseline finding entry #" + i + " is missing textual 'ruleId'.");
            }
            if (targetUrlNode == null || !targetUrlNode.isTextual() || targetUrlNode.asText().isBlank()) {
                throw new IllegalArgumentException("Baseline finding entry #" + i + " is missing textual 'targetUrl'.");
            }
            String evidence = "";
            if (evidenceNode != null && !evidenceNode.isNull()) {
                if (!evidenceNode.isTextual()) {
                    throw new IllegalArgumentException("Baseline finding entry #" + i + " has non-textual 'evidence'.");
                }
                evidence = evidenceNode.asText();
            }
            fingerprints.add(FindingFingerprint.of(ruleIdNode.asText(), targetUrlNode.asText(), evidence));
        }

        Set<String> targetUrls = new TreeSet<>();
        JsonNode targetsNode = root.get("targets");
        if (targetsNode != null && targetsNode.isArray()) {
            for (JsonNode t : targetsNode) {
                if (t == null || !t.isObject()) {
                    continue;
                }
                JsonNode urlNode = t.get("finalUrl");
                if (urlNode == null || !urlNode.isTextual() || urlNode.asText().isBlank()) {
                    urlNode = t.get("requestedUrl");
                }
                if (urlNode != null && urlNode.isTextual() && !urlNode.asText().isBlank()) {
                    targetUrls.add(Sanitizer.sanitizeUrl(urlNode.asText()));
                }
            }
        }
        return new LoadedBaseline(label, fingerprints, targetUrls);
    }

    public static ScanReport applyBaseline(LoadedBaseline baseline, ScanReport report) {
        if (baseline == null || report == null) {
            return report;
        }
        Set<String> currentFingerprints = new LinkedHashSet<>();
        List<String> newFingerprints = new ArrayList<>();
        Set<String> existingMatches = new LinkedHashSet<>();
        int newCount = 0;
        int existingCount = 0;

        for (Finding f : report.findings()) {
            String fp = FindingFingerprint.of(f);
            if (!currentFingerprints.add(fp)) {
                continue;
            }
            if (baseline.fingerprints().contains(fp)) {
                existingMatches.add(fp);
                existingCount++;
            } else {
                newFingerprints.add(fp);
                newCount++;
            }
        }

        int resolvedCount = 0;
        for (String oldFp : baseline.fingerprints()) {
            if (!currentFingerprints.contains(oldFp)) {
                resolvedCount++;
            }
        }

        Set<String> currentTargets = new TreeSet<>();
        for (TargetScanResult t : report.targets()) {
            currentTargets.add(Sanitizer.sanitizeUrl(t.finalUrl()));
        }
        boolean targetSetChanged = !baseline.targetUrls().isEmpty()
                && !baseline.targetUrls().equals(currentTargets);

        BaselineDiff diff = new BaselineDiff(
                true,
                baseline.label(),
                newCount,
                existingCount,
                resolvedCount,
                targetSetChanged,
                newFingerprints,
                existingMatches
        );

        return new ScanReport(
                report.toolName(),
                report.toolVersion(),
                report.generatedAt(),
                report.scanMode(),
                report.disclaimer(),
                report.enabledModules(),
                report.summary(),
                report.crawlStats(),
                report.targets(),
                report.groupedFindings(),
                report.findings(),
                report.errors(),
                report.warnings(),
                diff
        );
    }

    private static byte[] readBoundedBytes(Path safePath) {
        try {
            long size = Files.size(safePath);
            if (size > MAX_BASELINE_BYTES) {
                throw new IllegalArgumentException(
                        "Baseline file exceeds maximum allowed size (" + MAX_BASELINE_BYTES + " bytes).");
            }
            if (size == 0L) {
                throw new IllegalArgumentException("Baseline file is empty.");
            }
        } catch (IOException ex) {
            throw new IllegalArgumentException(
                    "Failed to inspect baseline file: " + Sanitizer.sanitizeForLog(ex.getMessage()), ex);
        }

        try (InputStream in = Files.newInputStream(safePath, LinkOption.NOFOLLOW_LINKS);
             ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buf = new byte[8192];
            int total = 0;
            int read;
            while ((read = in.read(buf)) != -1) {
                total += read;
                if (total > MAX_BASELINE_BYTES) {
                    throw new IllegalArgumentException(
                            "Baseline file exceeds maximum allowed size (" + MAX_BASELINE_BYTES + " bytes).");
                }
                out.write(buf, 0, read);
            }
            if (total == 0) {
                throw new IllegalArgumentException("Baseline file is empty.");
            }
            return out.toByteArray();
        } catch (IOException ex) {
            throw new IllegalArgumentException(
                    "Failed to read baseline file: " + Sanitizer.sanitizeForLog(ex.getMessage()), ex);
        }
    }

    private static String decodeStrictUtf8(byte[] bytes) {
        CharsetDecoder decoder = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT);
        try {
            return decoder.decode(ByteBuffer.wrap(bytes)).toString();
        } catch (CharacterCodingException ex) {
            throw new IllegalArgumentException("Baseline file must be valid UTF-8.", ex);
        }
    }
}
