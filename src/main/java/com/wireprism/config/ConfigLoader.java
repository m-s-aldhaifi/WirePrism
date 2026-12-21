package com.wireprism.config;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonMappingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.MapperFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.cfg.CoercionAction;
import com.fasterxml.jackson.databind.cfg.CoercionInputShape;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.fasterxml.jackson.databind.type.LogicalType;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactoryBuilder;
import com.fasterxml.jackson.dataformat.yaml.YAMLGenerator;
import com.wireprism.model.HttpMethod;
import com.wireprism.model.ReportFormat;
import com.wireprism.model.Severity;
import org.yaml.snakeyaml.LoaderOptions;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Hardened YAML configuration loader for {@code wireprism.yaml} enforcing anti-bomb
 * {@link LoaderOptions}, strict duplicate-key rejection, unknown-property rejection,
 * disabled custom tags/polymorphic typing, and bounded streaming file reads (max 64 KiB).
 */
public final class ConfigLoader {
    public static final int MAX_CONFIG_BYTES = 65_536; // 64 KiB
    private static final int MAX_ALIASES = 10;
    private static final int MAX_NESTING_DEPTH = 10;
    private static final int MAX_TREE_NODES = 500;

    private static final ObjectMapper YAML_MAPPER = createHardenedYamlMapper();

    private ConfigLoader() {
    }

    public record CrawlSettings(
            Boolean enabled,
            Integer maxPages,
            Integer maxDepth,
            Integer timeoutSec,
            Boolean respectRobots
    ) {
    }

    /**
     * Parsed YAML config where omitted values stay {@code null} so CLI flags cleanly override YAML.
     */
    public record LoadedConfig(
            List<String> targets,
            List<String> allowHosts,
            Boolean allowPrivateIps,
            Boolean includeWww,
            String caCert,
            String method,
            Map<String, String> headers,
            Map<String, String> headerEnv,
            String modulesSpec,
            CrawlSettings crawl,
            Integer threads,
            Boolean virtualThreads,
            Long rateLimitMs,
            Integer timeoutSec,
            Integer maxRedirects,
            Integer maxBodyKb,
            String formatsSpec,
            String out,
            String baseline,
            String failOn,
            Boolean quiet,
            Boolean verbose
    ) {
        public LoadedConfig {
            targets = targets == null ? null : List.copyOf(targets);
            allowHosts = allowHosts == null ? null : List.copyOf(allowHosts);
            headers = headers == null ? null : Map.copyOf(headers);
            headerEnv = headerEnv == null ? null : Map.copyOf(headerEnv);
        }
    }

    private record RawYamlConfig(
            List<String> targets,
            List<String> allowHosts,
            Boolean allowPrivateIps,
            Boolean includeWww,
            String caCert,
            String method,
            Map<String, String> headers,
            Map<String, String> headerEnv,
            JsonNode modules,
            CrawlSettings crawl,
            Integer threads,
            Boolean virtualThreads,
            Long rateLimitMs,
            Integer timeoutSec,
            Integer maxRedirects,
            Integer maxBodyKb,
            JsonNode formats,
            String out,
            String baseline,
            String failOn,
            Boolean quiet,
            Boolean verbose
    ) {
    }

    public static LoadedConfig load(Path configPath) {
        Path safePath = Sanitizer.validateInputFile(configPath);
        byte[] bytes = readBoundedBytes(safePath);
        CharsetDecoder decoder = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT);
        String content;
        try {
            content = decoder.decode(ByteBuffer.wrap(bytes)).toString();
        } catch (CharacterCodingException ex) {
            throw new IllegalArgumentException("YAML config must be valid UTF-8.", ex);
        }
        return parseYaml(content);
    }

    public static LoadedConfig parseYaml(String yamlContent) {
        if (yamlContent == null || yamlContent.isBlank()) {
            throw new IllegalArgumentException("YAML config must not be empty.");
        }
        byte[] utf8 = yamlContent.getBytes(StandardCharsets.UTF_8);
        if (utf8.length > MAX_CONFIG_BYTES) {
            throw new IllegalArgumentException(
                    "YAML config exceeds maximum allowed size (" + MAX_CONFIG_BYTES + " bytes).");
        }
        if (yamlContent.indexOf('\0') >= 0) {
            throw new IllegalArgumentException("YAML config contains forbidden NUL byte.");
        }
        String normalized = yamlContent.startsWith("\uFEFF") ? yamlContent.substring(1) : yamlContent;

        // Parse as tree first to catch duplicate keys reliably before typed binding (without echoing secret values).
        JsonNode root;
        try {
            root = YAML_MAPPER.readTree(normalized);
        } catch (JsonProcessingException ex) {
            throw new IllegalArgumentException("Invalid YAML configuration: " + summarizeYamlError(ex));
        } catch (RuntimeException ex) {
            throw new IllegalArgumentException("Rejected unsafe YAML configuration: " + summarizeSafeMessage(ex));
        }

        if (root == null || root.isNull() || !root.isObject()) {
            throw new IllegalArgumentException("YAML config root must be a mapping/object.");
        }
        enforceTreeLimits(root, 1, new int[]{0});

        RawYamlConfig raw;
        try {
            raw = YAML_MAPPER.treeToValue(root, RawYamlConfig.class);
        } catch (JsonProcessingException ex) {
            throw new IllegalArgumentException("Invalid YAML configuration schema: " + summarizeYamlError(ex));
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException("Invalid YAML configuration value: " + summarizeSafeMessage(ex));
        }

        if (raw == null) {
            throw new IllegalArgumentException("YAML config parsed to empty value.");
        }

        validateRawFields(raw, root);

        Map<String, String> validatedHeaders = validateHeaders(root.get("headers"));
        Map<String, String> validatedHeaderEnv = validateHeaderEnv(root.get("headerEnv"), validatedHeaders);
        String modulesSpec = parseStringOrStringList(raw.modules(), "modules");
        String formatsSpec = parseStringOrStringList(raw.formats(), "formats");

        if (raw.method() != null) {
            HttpMethod.parse(raw.method());
        }
        if (raw.failOn() != null && !"none".equalsIgnoreCase(raw.failOn().trim())) {
            Severity.parse(raw.failOn());
        }
        if (formatsSpec != null) {
            Set<ReportFormat> parsedFormats = EnumSet.noneOf(ReportFormat.class);
            for (String token : formatsSpec.split(",", -1)) {
                parsedFormats.add(ReportFormat.parse(token));
            }
            if (parsedFormats.isEmpty()) {
                throw new IllegalArgumentException("YAML 'formats' must contain at least one valid format.");
            }
        }
        if (raw.allowHosts() != null && !raw.allowHosts().isEmpty()) {
            ScopeValidator.parseAllowHosts(raw.allowHosts());
        }
        if (raw.caCert() != null && raw.caCert().indexOf('\0') >= 0) {
            throw new IllegalArgumentException("YAML 'caCert' contains forbidden NUL byte.");
        }
        if (raw.out() != null && raw.out().indexOf('\0') >= 0) {
            throw new IllegalArgumentException("YAML 'out' contains forbidden NUL byte.");
        }
        if (raw.baseline() != null && raw.baseline().indexOf('\0') >= 0) {
            throw new IllegalArgumentException("YAML 'baseline' contains forbidden NUL byte.");
        }
        if (Boolean.TRUE.equals(raw.verbose()) && Boolean.TRUE.equals(raw.quiet())) {
            throw new IllegalArgumentException("YAML 'verbose' and 'quiet' cannot both be true.");
        }
        if (raw.crawl() != null) {
            CrawlSettings c = raw.crawl();
            if (c.maxPages() != null
                    && (c.maxPages() < CrawlConfig.MIN_MAX_PAGES || c.maxPages() > CrawlConfig.MAX_MAX_PAGES)) {
                throw new IllegalArgumentException(
                        "YAML 'crawl.maxPages' must be between " + CrawlConfig.MIN_MAX_PAGES
                                + " and " + CrawlConfig.MAX_MAX_PAGES + ".");
            }
            if (c.maxDepth() != null
                    && (c.maxDepth() < CrawlConfig.MIN_MAX_DEPTH || c.maxDepth() > CrawlConfig.MAX_MAX_DEPTH)) {
                throw new IllegalArgumentException(
                        "YAML 'crawl.maxDepth' must be between " + CrawlConfig.MIN_MAX_DEPTH
                                + " and " + CrawlConfig.MAX_MAX_DEPTH + ".");
            }
            if (c.timeoutSec() != null
                    && (c.timeoutSec() < CrawlConfig.MIN_TIMEOUT_SEC || c.timeoutSec() > CrawlConfig.MAX_TIMEOUT_SEC)) {
                throw new IllegalArgumentException(
                        "YAML 'crawl.timeoutSec' must be between " + CrawlConfig.MIN_TIMEOUT_SEC
                                + " and " + CrawlConfig.MAX_TIMEOUT_SEC + ".");
            }
        }

        return new LoadedConfig(
                raw.targets(),
                raw.allowHosts(),
                raw.allowPrivateIps(),
                raw.includeWww(),
                (raw.caCert() == null || raw.caCert().isBlank()) ? null : raw.caCert().trim(),
                raw.method(),
                validatedHeaders,
                validatedHeaderEnv,
                modulesSpec,
                raw.crawl(),
                raw.threads(),
                raw.virtualThreads(),
                raw.rateLimitMs(),
                raw.timeoutSec(),
                raw.maxRedirects(),
                raw.maxBodyKb(),
                formatsSpec,
                (raw.out() == null || raw.out().isBlank()) ? null : raw.out().trim(),
                (raw.baseline() == null || raw.baseline().isBlank()) ? null : raw.baseline().trim(),
                raw.failOn(),
                raw.quiet(),
                raw.verbose()
        );
    }

    public static String starterYaml() {
        return """
                # WirePrism v1.2.1 passive security audit configuration.
                # Replace example.com with a target you own or have explicit written authorization to assess.
                # SECURITY WARNING: Do NOT commit API tokens, cookies, or credentials into this file.

                targets:
                  - https://example.com/
                allowHosts:
                  - example.com
                allowPrivateIps: false
                includeWww: false
                caCert: null
                method: GET
                headers: {}          # US-ASCII 0x20-0x7E only; avoid committing secrets here
                headerEnv: {}        # Map header name -> ENV_VAR_NAME (resolved at runtime; never echoed)
                modules: all         # or list: [headers, cookies, cors, info-leak, sqli-passive, xss-defense, tls, html-hygiene]
                crawl:
                  enabled: false
                  maxPages: 25
                  maxDepth: 2
                  timeoutSec: 60
                  respectRobots: true
                threads: 4
                virtualThreads: false
                rateLimitMs: 0       # 0..60000 (100ms polite default when crawl.enabled=true and omitted)
                timeoutSec: 10
                maxRedirects: 3
                maxBodyKb: 2048
                formats: [html, json]
                out: ./reports
                baseline: null       # optional path to previous wireprism-report.json for CI diffing
                failOn: high         # critical | high | medium | low | info | none
                quiet: false
                verbose: false
                """;
    }

    private static void validateRawFields(RawYamlConfig raw, JsonNode root) {
        if (raw.targets() != null) {
            for (String target : raw.targets()) {
                if (target == null || target.isBlank()) {
                    throw new IllegalArgumentException("YAML 'targets' must not contain blank entries.");
                }
            }
        }
        if (raw.allowHosts() != null) {
            for (String host : raw.allowHosts()) {
                if (host == null || host.isBlank()) {
                    throw new IllegalArgumentException("YAML 'allowHosts' must not contain blank entries.");
                }
            }
        }
        // Explicitly reject non-string elements in targets/allowHosts by verifying JSON node types.
        checkStringArrayNode(root.get("targets"), "targets");
        checkStringArrayNode(root.get("allowHosts"), "allowHosts");
        if (raw.threads() != null && (raw.threads() < ScanConfig.MIN_THREADS || raw.threads() > ScanConfig.MAX_THREADS)) {
            throw new IllegalArgumentException(
                    "YAML 'threads' must be between " + ScanConfig.MIN_THREADS + " and " + ScanConfig.MAX_THREADS + ".");
        }
        if (raw.rateLimitMs() != null
                && (raw.rateLimitMs() < ScanConfig.MIN_RATE_LIMIT_MS || raw.rateLimitMs() > ScanConfig.MAX_RATE_LIMIT_MS)) {
            throw new IllegalArgumentException(
                    "YAML 'rateLimitMs' must be between " + ScanConfig.MIN_RATE_LIMIT_MS
                            + " and " + ScanConfig.MAX_RATE_LIMIT_MS + ".");
        }
        if (raw.timeoutSec() != null
                && (raw.timeoutSec() < ScanConfig.MIN_TIMEOUT_SEC || raw.timeoutSec() > ScanConfig.MAX_TIMEOUT_SEC)) {
            throw new IllegalArgumentException(
                    "YAML 'timeoutSec' must be between " + ScanConfig.MIN_TIMEOUT_SEC
                            + " and " + ScanConfig.MAX_TIMEOUT_SEC + ".");
        }
        if (raw.maxRedirects() != null
                && (raw.maxRedirects() < ScanConfig.MIN_REDIRECTS || raw.maxRedirects() > ScanConfig.MAX_REDIRECTS)) {
            throw new IllegalArgumentException(
                    "YAML 'maxRedirects' must be between " + ScanConfig.MIN_REDIRECTS
                            + " and " + ScanConfig.MAX_REDIRECTS + ".");
        }
        if (raw.maxBodyKb() != null
                && (raw.maxBodyKb() < ScanConfig.MIN_BODY_KB || raw.maxBodyKb() > ScanConfig.MAX_BODY_KB)) {
            throw new IllegalArgumentException(
                    "YAML 'maxBodyKb' must be between " + ScanConfig.MIN_BODY_KB
                            + " and " + ScanConfig.MAX_BODY_KB + ".");
        }
    }

    private static void checkStringArrayNode(JsonNode node, String fieldName) {
        if (node == null || node.isNull()) {
            return;
        }
        if (!node.isArray()) {
            throw new IllegalArgumentException("YAML '" + fieldName + "' must be a list of strings.");
        }
        for (JsonNode item : node) {
            if (!item.isTextual()) {
                throw new IllegalArgumentException("YAML '" + fieldName + "' entries must be strings.");
            }
        }
    }

    private static Map<String, String> validateHeaders(JsonNode headersNode) {
        if (headersNode == null || headersNode.isNull()) {
            return null;
        }
        if (!headersNode.isObject()) {
            throw new IllegalArgumentException("YAML 'headers' must be a mapping of header name to string value.");
        }
        Map<String, String> result = new LinkedHashMap<>();
        Set<String> seenLower = new HashSet<>();
        Iterator<Map.Entry<String, JsonNode>> fields = headersNode.properties().iterator();
        while (fields.hasNext()) {
            Map.Entry<String, JsonNode> entry = fields.next();
            String name = entry.getKey();
            JsonNode valueNode = entry.getValue();
            if (valueNode == null || !valueNode.isTextual()) {
                throw new IllegalArgumentException(
                        "YAML header value for '" + Sanitizer.sanitizeForLog(name) + "' must be a string.");
            }
            String value = valueNode.asText();
            Map.Entry<String, String> validated;
            try {
                validated = Sanitizer.validateHeaderEntry(name, value);
            } catch (IllegalArgumentException ex) {
                throw new IllegalArgumentException(
                        "Invalid YAML header '" + Sanitizer.sanitizeForLog(name) + "': "
                                + Sanitizer.sanitizeForLog(ex.getMessage()));
            }
            String lower = validated.getKey().toLowerCase(Locale.ROOT);
            if (!seenLower.add(lower)) {
                throw new IllegalArgumentException(
                        "Duplicate header '" + Sanitizer.sanitizeForLog(validated.getKey())
                                + "' in YAML config (header names are case-insensitive).");
            }
            result.put(validated.getKey(), validated.getValue());
        }
        return result;
    }

    private static Map<String, String> validateHeaderEnv(JsonNode headerEnvNode, Map<String, String> literalHeaders) {
        if (headerEnvNode == null || headerEnvNode.isNull()) {
            return null;
        }
        if (!headerEnvNode.isObject()) {
            throw new IllegalArgumentException(
                    "YAML 'headerEnv' must be a mapping of header name to environment variable name.");
        }
        Map<String, String> result = new LinkedHashMap<>();
        Set<String> seenLower = new HashSet<>();
        if (literalHeaders != null) {
            for (String key : literalHeaders.keySet()) {
                seenLower.add(key.toLowerCase(Locale.ROOT));
            }
        }
        Iterator<Map.Entry<String, JsonNode>> fields = headerEnvNode.properties().iterator();
        while (fields.hasNext()) {
            Map.Entry<String, JsonNode> entry = fields.next();
            String name = entry.getKey();
            JsonNode valueNode = entry.getValue();
            if (valueNode == null || !valueNode.isTextual()) {
                throw new IllegalArgumentException(
                        "YAML headerEnv value for '" + Sanitizer.sanitizeForLog(name)
                                + "' must be an environment variable name string.");
            }
            String envVarName = valueNode.asText().trim();
            Sanitizer.validateHeaderNameForEnv(name);
            Sanitizer.validateEnvVarName(envVarName);
            String lower = name.trim().toLowerCase(Locale.ROOT);
            if (!seenLower.add(lower)) {
                throw new IllegalArgumentException(
                        "Duplicate header '" + Sanitizer.sanitizeForLog(name.trim())
                                + "' across YAML headers/headerEnv (header names are case-insensitive).");
            }
            result.put(name.trim(), envVarName);
        }
        return result;
    }

    private static String parseStringOrStringList(JsonNode node, String fieldName) {
        if (node == null || node.isNull()) {
            return null;
        }
        if (node.isTextual()) {
            String value = node.asText().trim();
            if (value.isEmpty()) {
                throw new IllegalArgumentException("YAML '" + fieldName + "' must not be blank.");
            }
            return value;
        }
        if (node.isArray()) {
            List<String> items = new ArrayList<>();
            for (JsonNode item : node) {
                if (!item.isTextual() || item.asText().isBlank()) {
                    throw new IllegalArgumentException(
                            "YAML '" + fieldName + "' list entries must be non-blank strings.");
                }
                items.add(item.asText().trim());
            }
            if (items.isEmpty()) {
                throw new IllegalArgumentException("YAML '" + fieldName + "' list must not be empty.");
            }
            return String.join(",", items);
        }
        throw new IllegalArgumentException("YAML '" + fieldName + "' must be a string or list of strings.");
    }

    private static byte[] readBoundedBytes(Path safePath) {
        try (InputStream in = Files.newInputStream(safePath);
             ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buffer = new byte[4096];
            int total = 0;
            int read;
            while ((read = in.read(buffer)) != -1) {
                total += read;
                if (total > MAX_CONFIG_BYTES) {
                    throw new IllegalArgumentException(
                            "YAML config exceeds maximum allowed size (" + MAX_CONFIG_BYTES + " bytes).");
                }
                out.write(buffer, 0, read);
            }
            if (total == 0) {
                throw new IllegalArgumentException("YAML config file is empty.");
            }
            return out.toByteArray();
        } catch (IOException ex) {
            throw new IllegalArgumentException(
                    "Failed to read YAML config: " + Sanitizer.sanitizeForLog(ex.getMessage()), ex);
        }
    }

    private static ObjectMapper createHardenedYamlMapper() {
        LoaderOptions loaderOptions = new LoaderOptions();
        loaderOptions.setMaxAliasesForCollections(MAX_ALIASES);
        loaderOptions.setAllowRecursiveKeys(false);
        loaderOptions.setNestingDepthLimit(MAX_NESTING_DEPTH);
        loaderOptions.setCodePointLimit(MAX_CONFIG_BYTES);
        loaderOptions.setTagInspector(tag -> false);

        YAMLFactory yamlFactory = new YAMLFactoryBuilder(new YAMLFactory())
                .loaderOptions(loaderOptions)
                .disable(YAMLGenerator.Feature.WRITE_DOC_START_MARKER)
                .build();
        yamlFactory.enable(JsonParser.Feature.STRICT_DUPLICATE_DETECTION);

        ObjectMapper mapper = JsonMapper.builder(yamlFactory)
                .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
                .enable(DeserializationFeature.FAIL_ON_READING_DUP_TREE_KEY)
                .enable(DeserializationFeature.FAIL_ON_NULL_FOR_PRIMITIVES)
                .disable(DeserializationFeature.ACCEPT_FLOAT_AS_INT)
                .disable(MapperFeature.ALLOW_COERCION_OF_SCALARS)
                .build();
        mapper.coercionConfigFor(LogicalType.Textual)
                .setCoercion(CoercionInputShape.Integer, CoercionAction.Fail)
                .setCoercion(CoercionInputShape.Float, CoercionAction.Fail)
                .setCoercion(CoercionInputShape.Boolean, CoercionAction.Fail);
        return mapper;
    }

    private static void enforceTreeLimits(JsonNode node, int depth, int[] counter) {
        if (depth > MAX_NESTING_DEPTH) {
            throw new IllegalArgumentException(
                    "YAML config exceeds maximum nesting depth (" + MAX_NESTING_DEPTH + ").");
        }
        counter[0]++;
        if (counter[0] > MAX_TREE_NODES) {
            throw new IllegalArgumentException(
                    "YAML config exceeds maximum node count (" + MAX_TREE_NODES + ").");
        }
        if (node.isObject()) {
            Iterator<Map.Entry<String, JsonNode>> fields = node.properties().iterator();
            while (fields.hasNext()) {
                enforceTreeLimits(fields.next().getValue(), depth + 1, counter);
            }
        } else if (node.isArray()) {
            for (JsonNode child : node) {
                enforceTreeLimits(child, depth + 1, counter);
            }
        }
    }

    private static String summarizeYamlError(JsonProcessingException ex) {
        if (ex instanceof JsonMappingException jme && jme.getPath() != null) {
            for (var ref : jme.getPath()) {
                if ("headers".equals(ref.getFieldName()) || "headerEnv".equals(ref.getFieldName())) {
                    return "invalid header entry syntax or type";
                }
            }
        }
        String msg = ex.getOriginalMessage();
        if (msg == null || msg.isBlank()) {
            return ex.getClass().getSimpleName();
        }
        // Avoid echoing header secret values that Jackson might include in token context.
        String lower = msg.toLowerCase(Locale.ROOT);
        if ((lower.contains("headers") || lower.contains("headerenv")) && lower.contains("value")) {
            return "invalid header entry syntax or type";
        }
        return Sanitizer.sanitizeForLog(Sanitizer.redactSecretsInText(msg));
    }

    private static String summarizeSafeMessage(RuntimeException ex) {
        String msg = ex.getMessage();
        if (msg == null || msg.isBlank()) {
            return ex.getClass().getSimpleName();
        }
        return Sanitizer.sanitizeForLog(Sanitizer.redactSecretsInText(msg));
    }
}
