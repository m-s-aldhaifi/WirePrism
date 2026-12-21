package com.wireprism.ui;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonMappingException;
import com.fasterxml.jackson.databind.MapperFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.cfg.CoercionAction;
import com.fasterxml.jackson.databind.cfg.CoercionInputShape;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.fasterxml.jackson.databind.type.LogicalType;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.wireprism.config.ConfigLoader;
import com.wireprism.config.CrawlConfig;
import com.wireprism.config.Sanitizer;
import com.wireprism.config.ScanConfig;
import com.wireprism.config.ScopeValidator;
import com.wireprism.config.ScopeViolationException;
import com.wireprism.config.TargetLoader;
import com.wireprism.engine.ScanEngine;
import com.wireprism.engine.SiteCrawler;
import com.wireprism.http.HttpClientService;
import com.wireprism.http.JdkHttpClientService;
import com.wireprism.model.HttpMethod;
import com.wireprism.model.ReportFormat;
import com.wireprism.model.ScanReport;
import com.wireprism.model.ScanSummary;
import com.wireprism.model.Severity;
import com.wireprism.model.TargetEndpoint;
import com.wireprism.modules.ModuleRegistry;
import com.wireprism.modules.VulnerabilityModule;
import com.wireprism.report.HtmlReportGenerator;
import com.wireprism.report.JsonReportGenerator;
import com.wireprism.report.PdfReportGenerator;
import com.wireprism.report.ReportContextSupport;
import com.wireprism.report.ReportGenerator;
import com.wireprism.report.SarifReportGenerator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Deque;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * Hardened, loopback-only local Web UI served via JDK 21's built-in {@link HttpServer}.
 * Enforces strict Host allowlisting, 256-bit per-session fragment token authentication,
 * Origin/Sec-Fetch-Site CSRF guards, strict CSP without unsafe-inline, bounded bodies,
 * single concurrent scan execution, UUID-validated report retrieval, and owner-only file modes.
 */
public final class WirePrismWebUiServer implements AutoCloseable {
    private static final Logger log = LoggerFactory.getLogger(WirePrismWebUiServer.class);

    public static final int DEFAULT_PORT = 8787;
    public static final int MIN_NON_EPHEMERAL_PORT = 1024;
    public static final int MAX_PORT = 65535;
    public static final int MAX_SCAN_BODY_BYTES = 16_384; // 16 KiB
    public static final int MAX_YAML_REQUEST_BYTES = 73_728; // 64 KiB YAML + JSON envelope
    public static final long MAX_DOWNLOAD_BYTES = 33_554_432L; // 32 MiB
    public static final int MAX_RECENT_RUNS = 10;
    private static final int MAX_CUSTOM_HEADERS = 32;
    private static final int MAX_ALLOW_HOSTS = 50;
    private static final long MAX_SCAN_FUTURE_TIMEOUT_SEC = 600L;

    static final String STRICT_CSP =
            "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
                    + "img-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

    private static final String TOKEN_HEADER = "X-WirePrism-Token";
    private static final Pattern UUID_PATTERN = Pattern.compile(
            "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$");
    private static final Set<PosixFilePermission> OWNER_DIR_PERMS =
            PosixFilePermissions.fromString("rwx------");
    private static final Set<PosixFilePermission> OWNER_FILE_PERMS =
            PosixFilePermissions.fromString("rw-------");

    private static final ObjectMapper STRICT_READ_MAPPER = createStrictReadMapper();

    private static ObjectMapper createStrictReadMapper() {
        ObjectMapper mapper = JsonMapper.builder()
                .enable(JsonParser.Feature.STRICT_DUPLICATE_DETECTION)
                .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
                .enable(DeserializationFeature.FAIL_ON_READING_DUP_TREE_KEY)
                .disable(DeserializationFeature.ACCEPT_FLOAT_AS_INT)
                .disable(MapperFeature.ALLOW_COERCION_OF_SCALARS)
                .build();
        // Reject integer/float/boolean-to-String coercion (e.g. {"headers":{"Authorization":123456789}}).
        mapper.coercionConfigFor(LogicalType.Textual)
                .setCoercion(CoercionInputShape.Integer, CoercionAction.Fail)
                .setCoercion(CoercionInputShape.Float, CoercionAction.Fail)
                .setCoercion(CoercionInputShape.Boolean, CoercionAction.Fail);
        return mapper;
    }

    private static final ObjectMapper WRITE_MAPPER = new ObjectMapper()
            .registerModule(new JavaTimeModule())
            .disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS);

    private final HttpServer server;
    private final int boundPort;
    private final Path canonicalOutDir;
    private final byte[] sessionTokenBytes;
    private final String sessionToken;
    private final ModuleRegistry moduleRegistry;
    private final ExecutorService httpExecutor;
    private final ExecutorService scanExecutor;
    private final Semaphore scanPermit = new Semaphore(1, true);
    private final Deque<RunRecord> recentRuns = new ArrayDeque<>();
    private final Object runsLock = new Object();

    private final Map<String, StaticAsset> staticAssets;

    public WirePrismWebUiServer(int port, Path outDir) throws IOException {
        this(port, outDir, new ModuleRegistry());
    }

    public WirePrismWebUiServer(int port, Path outDir, ModuleRegistry moduleRegistry) throws IOException {
        if (port != 0 && (port < MIN_NON_EPHEMERAL_PORT || port > MAX_PORT)) {
            throw new IllegalArgumentException(
                    "UI --port must be 0 (ephemeral) or between " + MIN_NON_EPHEMERAL_PORT + " and " + MAX_PORT + ".");
        }
        this.moduleRegistry = moduleRegistry;
        this.canonicalOutDir = Sanitizer.validateAndPrepareOutputDir(outDir);
        applyOwnerDirPermissions(this.canonicalOutDir);

        byte[] raw = new byte[32];
        new SecureRandom().nextBytes(raw);
        this.sessionToken = Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
        this.sessionTokenBytes = this.sessionToken.getBytes(StandardCharsets.UTF_8);

        this.staticAssets = loadStaticAssets();

        this.httpExecutor = Executors.newFixedThreadPool(4, r -> {
            Thread t = new Thread(r, "wireprism-ui-http");
            t.setDaemon(true);
            return t;
        });
        this.scanExecutor = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "wireprism-ui-scan");
            t.setDaemon(true);
            return t;
        });

        this.server = HttpServer.create(
                new InetSocketAddress(InetAddress.getByAddress(new byte[]{127, 0, 0, 1}), port), 0);
        this.boundPort = this.server.getAddress().getPort();
        this.server.setExecutor(this.httpExecutor);
        this.server.createContext("/", this::handleRequest);
    }

    public void start() {
        server.start();
    }

    public int port() {
        return boundPort;
    }

    public String sessionToken() {
        return sessionToken;
    }

    public String launchUrl() {
        return "http://127.0.0.1:" + boundPort + "/#token=" + sessionToken;
    }

    @Override
    public void close() {
        server.stop(1);
        shutdownExecutor(scanExecutor);
        shutdownExecutor(httpExecutor);
    }

    private void handleRequest(HttpExchange ex) throws IOException {
        try {
            applySecurityHeaders(ex);

            String method = ex.getRequestMethod();
            if (!"GET".equals(method) && !"POST".equals(method) && !"HEAD".equals(method)) {
                sendJsonError(ex, 405, "Method not allowed.");
                return;
            }

            if (!isAllowedHostHeader(ex)) {
                sendJsonError(ex, 403, "Forbidden Host header (anti-DNS-rebinding guard).");
                return;
            }

            String path = ex.getRequestURI().getRawPath();
            if (path == null || path.isEmpty()) {
                path = "/";
            }

            if (path.startsWith("/api/")) {
                handleApi(ex, method, path);
                return;
            }

            if (!"GET".equals(method) && !"HEAD".equals(method)) {
                sendJsonError(ex, 405, "Method not allowed.");
                return;
            }
            handleStatic(ex, method, path);
        } catch (Exception exAny) {
            log.warn("Web UI request failed: {}", Sanitizer.sanitizeForLog(exAny.getMessage()));
            try {
                sendJsonError(ex, 500, "Internal UI server error.");
            } catch (IOException ignored) {
                // Connection already closed.
            }
        } finally {
            ex.close();
        }
    }

    private void handleStatic(HttpExchange ex, String method, String path) throws IOException {
        String key = "/".equals(path) ? "/index.html" : path;
        StaticAsset asset = staticAssets.get(key);
        if (asset == null) {
            sendJsonError(ex, 404, "Not found.");
            return;
        }
        ex.getResponseHeaders().set("Content-Type", asset.contentType());
        if ("HEAD".equals(method)) {
            ex.getResponseHeaders().set("Content-Length", Integer.toString(asset.bytes().length));
            ex.sendResponseHeaders(200, -1);
            return;
        }
        ex.sendResponseHeaders(200, asset.bytes().length);
        ex.getResponseBody().write(asset.bytes());
    }

    private void handleApi(HttpExchange ex, String method, String path) throws IOException {
        // Constant-time per-session token verification for ALL /api/* endpoints.
        int authStatus = verifyToken(ex);
        if (authStatus != 200) {
            sendJsonError(ex, authStatus, authStatus == 401
                    ? "Missing X-WirePrism-Token header."
                    : "Invalid X-WirePrism-Token header.");
            return;
        }

        if ("POST".equals(method)) {
            if (!isAllowedPostOrigin(ex)) {
                sendJsonError(ex, 403, "Cross-origin POST request blocked.");
                return;
            }
            List<String> contentTypes = ex.getRequestHeaders().get("Content-Type");
            if (contentTypes == null || contentTypes.size() != 1) {
                sendJsonError(ex, 415, "Content-Type must be application/json.");
                return;
            }
            String mediaType = Sanitizer.extractMediaType(Optional.ofNullable(contentTypes.getFirst()));
            if (!"application/json".equals(mediaType)) {
                sendJsonError(ex, 415, "Content-Type must be application/json.");
                return;
            }
        }

        if ("/api/meta".equals(path) && ("GET".equals(method) || "HEAD".equals(method))) {
            handleMeta(ex, method);
            return;
        }
        if ("/api/runs".equals(path) && ("GET".equals(method) || "HEAD".equals(method))) {
            handleListRuns(ex, method);
            return;
        }
        if ("/api/parse-config".equals(path) && "POST".equals(method)) {
            handleParseConfig(ex);
            return;
        }
        if ("/api/scan".equals(path) && "POST".equals(method)) {
            handleStartScan(ex);
            return;
        }
        if (path.startsWith("/api/runs/") && ("GET".equals(method) || "HEAD".equals(method))) {
            handleRunSubroute(ex, method, path.substring("/api/runs/".length()));
            return;
        }
        sendJsonError(ex, 404, "Unknown API endpoint.");
    }

    private void handleMeta(HttpExchange ex, String method) throws IOException {
        List<Map<String, String>> modules = new ArrayList<>();
        for (VulnerabilityModule m : moduleRegistry.allModules()) {
            modules.add(Map.of(
                    "id", m.id(),
                    "name", m.name(),
                    "description", m.description()
            ));
        }
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("toolName", ScanReport.TOOL_NAME);
        payload.put("toolVersion", ScanReport.TOOL_VERSION);
        payload.put("schemaVersion", ScanReport.SCHEMA_VERSION);
        payload.put("scanMode", ScanReport.SCAN_MODE);
        payload.put("modules", modules);
        payload.put("formats", List.of("html", "pdf", "json", "sarif"));
        payload.put("failOnLevels", List.of("critical", "high", "medium", "low", "info", "none"));
        Map<String, Object> defaults = new LinkedHashMap<>();
        defaults.put("method", "GET");
        defaults.put("formats", List.of("html", "json"));
        defaults.put("failOn", "high");
        defaults.put("maxPages", CrawlConfig.DEFAULT_MAX_PAGES);
        defaults.put("maxDepth", CrawlConfig.DEFAULT_MAX_DEPTH);
        defaults.put("crawlTimeoutSec", CrawlConfig.DEFAULT_TIMEOUT_SEC);
        defaults.put("respectRobots", true);
        defaults.put("threads", 4);
        defaults.put("timeoutSec", 10);
        defaults.put("maxRedirects", 3);
        defaults.put("maxBodyKb", 2048);
        payload.put("defaults", defaults);
        sendJson(ex, method, 200, payload);
    }

    private void handleListRuns(HttpExchange ex, String method) throws IOException {
        List<Map<String, Object>> list = new ArrayList<>();
        synchronized (runsLock) {
            for (RunRecord r : recentRuns) {
                Map<String, Object> item = new LinkedHashMap<>();
                item.put("scanId", r.scanId());
                item.put("generatedAt", r.generatedAt());
                item.put("summary", r.summary());
                item.put("targets", r.targets());
                item.put("formats", r.formats());
                item.put("crawlEnabled", r.crawlEnabled());
                list.add(item);
            }
        }
        sendJson(ex, method, 200, Map.of("runs", list));
    }

    private void handleParseConfig(HttpExchange ex) throws IOException {
        byte[] body;
        try {
            body = readBoundedBody(ex.getRequestBody(), MAX_YAML_REQUEST_BYTES);
        } catch (IllegalArgumentException exSize) {
            sendJsonError(ex, 413, exSize.getMessage());
            return;
        }
        ParseConfigRequest req;
        try {
            req = STRICT_READ_MAPPER.readValue(body, ParseConfigRequest.class);
        } catch (JsonProcessingException exJson) {
            sendJsonError(ex, 400, "Invalid JSON payload.");
            return;
        }
        if (req == null || req.yaml() == null || req.yaml().isBlank()) {
            sendJsonError(ex, 400, "YAML content must not be empty.");
            return;
        }
        try {
            ConfigLoader.LoadedConfig loaded = ConfigLoader.parseYaml(req.yaml());
            Map<String, Object> parsed = new LinkedHashMap<>();
            parsed.put("targets", loaded.targets() == null ? List.of() : loaded.targets());
            parsed.put("allowHosts", loaded.allowHosts() == null ? List.of() : loaded.allowHosts());
            parsed.put("allowPrivateIps", Boolean.TRUE.equals(loaded.allowPrivateIps()));
            parsed.put("includeWww", Boolean.TRUE.equals(loaded.includeWww()));
            parsed.put("method", loaded.method() == null ? "GET" : loaded.method().toUpperCase(Locale.ROOT));
            parsed.put("modules", loaded.modulesSpec() == null ? "all" : loaded.modulesSpec());
            parsed.put("formats", loaded.formatsSpec() == null ? "html,json" : loaded.formatsSpec());
            parsed.put("failOn", loaded.failOn() == null ? "high" : loaded.failOn().toLowerCase(Locale.ROOT));
            if (loaded.rateLimitMs() != null) {
                parsed.put("rateLimitMs", loaded.rateLimitMs());
            }
            if (loaded.threads() != null) {
                parsed.put("threads", loaded.threads());
            }
            if (loaded.timeoutSec() != null) {
                parsed.put("timeoutSec", loaded.timeoutSec());
            }
            if (loaded.maxRedirects() != null) {
                parsed.put("maxRedirects", loaded.maxRedirects());
            }
            if (loaded.maxBodyKb() != null) {
                parsed.put("maxBodyKb", loaded.maxBodyKb());
            }
            if (loaded.crawl() != null) {
                parsed.put("crawl", Map.of(
                        "enabled", Boolean.TRUE.equals(loaded.crawl().enabled()),
                        "maxPages", loaded.crawl().maxPages() == null
                                ? CrawlConfig.DEFAULT_MAX_PAGES : loaded.crawl().maxPages(),
                        "maxDepth", loaded.crawl().maxDepth() == null
                                ? CrawlConfig.DEFAULT_MAX_DEPTH : loaded.crawl().maxDepth(),
                        "timeoutSec", loaded.crawl().timeoutSec() == null
                                ? CrawlConfig.DEFAULT_TIMEOUT_SEC : loaded.crawl().timeoutSec(),
                        "respectRobots", loaded.crawl().respectRobots() == null
                                || loaded.crawl().respectRobots()
                ));
            }
            List<String> ignoredFields = collectIgnoredYamlFields(loaded);
            Map<String, Object> response = new LinkedHashMap<>();
            response.put("config", parsed);
            response.put("ignoredFields", ignoredFields);
            sendJson(ex, "POST", 200, response);
        } catch (IllegalArgumentException exYaml) {
            sendJsonError(ex, 400, Sanitizer.sanitizeForLog(exYaml.getMessage()));
        }
    }

    private void handleStartScan(HttpExchange ex) throws IOException {
        byte[] body;
        try {
            body = readBoundedBody(ex.getRequestBody(), MAX_SCAN_BODY_BYTES);
        } catch (IllegalArgumentException exSize) {
            sendJsonError(ex, 413, exSize.getMessage());
            return;
        }

        ScanRequestDto req;
        try {
            req = STRICT_READ_MAPPER.readValue(body, ScanRequestDto.class);
        } catch (JsonProcessingException exJson) {
            sendJsonError(ex, 400, "Invalid scan request JSON: " + summarizeJsonError(exJson));
            return;
        }
        if (req == null) {
            sendJsonError(ex, 400, "Scan request payload must not be empty.");
            return;
        }

        PreparedScan prepared;
        try {
            prepared = validateAndPrepareScan(req);
        } catch (IllegalArgumentException | ScopeViolationException exVal) {
            sendJsonError(ex, 400, Sanitizer.sanitizeForLog(Sanitizer.redactSecretsInText(exVal.getMessage())));
            return;
        }

        if (!scanPermit.tryAcquire()) {
            sendJsonError(ex, 429, "Another passive scan is currently running. Please wait until it finishes.");
            return;
        }

        String scanId = UUID.randomUUID().toString();
        boolean permitTransferred = false;
        Future<RunResult> future;
        try {
            future = scanExecutor.submit(() -> {
                try {
                    return executeAndPersist(scanId, prepared);
                } finally {
                    scanPermit.release();
                }
            });
            permitTransferred = true;
        } catch (RuntimeException exSubmit) {
            if (!permitTransferred) {
                scanPermit.release();
            }
            sendJsonError(ex, 503, "Scan executor is unavailable.");
            return;
        }

        long maxWaitSec = computeScanFutureTimeoutSec(prepared.config());
        RunResult result;
        try {
            result = future.get(maxWaitSec, TimeUnit.SECONDS);
        } catch (TimeoutException timeoutEx) {
            future.cancel(true);
            sendJsonError(ex, 504, "Passive scan timed out after " + maxWaitSec + "s.");
            return;
        } catch (InterruptedException intEx) {
            future.cancel(true);
            Thread.currentThread().interrupt();
            sendJsonError(ex, 503, "Scan interrupted.");
            return;
        } catch (ExecutionException execEx) {
            Throwable cause = execEx.getCause() == null ? execEx : execEx.getCause();
            if (cause instanceof IllegalArgumentException || cause instanceof ScopeViolationException) {
                sendJsonError(ex, 400, Sanitizer.sanitizeForLog(Sanitizer.redactSecretsInText(cause.getMessage())));
            } else {
                log.warn("UI scan {} failed: {}", scanId, Sanitizer.sanitizeForLog(Sanitizer.redactSecretsInText(cause.getMessage())));
                sendJsonError(ex, 500, "Passive scan failed: " + Sanitizer.sanitizeForLog(Sanitizer.redactSecretsInText(cause.getMessage())));
            }
            return;
        }

        Map<String, Object> response = new LinkedHashMap<>();
        response.put("scanId", result.record().scanId());
        response.put("availableFormats", result.record().formats());
        response.put("report", result.dto());
        response.put("hostingContexts", result.record().hostingContexts());
        sendJson(ex, "POST", 200, response);
    }

    private void handleRunSubroute(HttpExchange ex, String method, String tail) throws IOException {
        if (tail.isEmpty() || tail.indexOf('/') == 0 || tail.contains("..") || tail.indexOf('\\') >= 0) {
            sendJsonError(ex, 400, "Invalid run identifier.");
            return;
        }
        String[] parts = tail.split("/", -1);
        String scanId = parts[0];
        if (!UUID_PATTERN.matcher(scanId).matches()) {
            sendJsonError(ex, 400, "Invalid scanId format (UUID required).");
            return;
        }

        Path runDir = canonicalOutDir.resolve(scanId).normalize();
        if (!runDir.startsWith(canonicalOutDir)
                || Files.isSymbolicLink(runDir)
                || !Files.isDirectory(runDir, LinkOption.NOFOLLOW_LINKS)) {
            sendJsonError(ex, 404, "Scan run not found.");
            return;
        }
        Path canonicalRunDir = runDir.toRealPath();
        if (!canonicalRunDir.startsWith(canonicalOutDir)) {
            sendJsonError(ex, 404, "Scan run not found.");
            return;
        }

        RunRecord record = findRun(scanId);
        if (record == null) {
            sendJsonError(ex, 404, "Scan run not found.");
            return;
        }

        if (parts.length == 1) {
            Map<String, Object> response = new LinkedHashMap<>();
            response.put("scanId", record.scanId());
            response.put("availableFormats", record.formats());
            response.put("report", record.reportDto());
            response.put("hostingContexts", record.hostingContexts());
            sendJson(ex, method, 200, response);
            return;
        }

        if (parts.length == 3 && "report".equals(parts[1])) {
            ReportFormat format;
            try {
                format = ReportFormat.parse(parts[2]);
            } catch (IllegalArgumentException exFmt) {
                sendJsonError(ex, 400, "Unsupported report format.");
                return;
            }
            Path reportPath = Sanitizer.safeReportFile(canonicalRunDir, format);
            if (Files.isSymbolicLink(reportPath)
                    || !Files.isRegularFile(reportPath, LinkOption.NOFOLLOW_LINKS)) {
                sendJsonError(ex, 404, "Requested report format was not generated for this run.");
                return;
            }
            long fileSize = Files.size(reportPath);
            if (fileSize > MAX_DOWNLOAD_BYTES) {
                sendJsonError(ex, 413, "Report file exceeds maximum download size (32 MiB).");
                return;
            }
            String contentType = switch (format) {
                case HTML -> "text/html; charset=UTF-8";
                case PDF -> "application/pdf";
                case JSON -> "application/json; charset=UTF-8";
                case SARIF -> "application/sarif+json; charset=UTF-8";
            };
            String disposition = switch (format) {
                case JSON, SARIF -> "attachment; filename=\"" + format.fileName() + "\"";
                case HTML, PDF -> "inline; filename=\"" + format.fileName() + "\"";
            };
            ex.getResponseHeaders().set("Content-Type", contentType);
            ex.getResponseHeaders().set("Content-Disposition", disposition);
            if ("HEAD".equals(method)) {
                ex.getResponseHeaders().set("Content-Length", Long.toString(fileSize));
                ex.sendResponseHeaders(200, -1);
                return;
            }
            if (fileSize == 0L) {
                ex.sendResponseHeaders(200, -1);
                return;
            }
            try (InputStream in = Files.newInputStream(reportPath, LinkOption.NOFOLLOW_LINKS)) {
                ex.sendResponseHeaders(200, fileSize);
                OutputStream out = ex.getResponseBody();
                byte[] buf = new byte[8192];
                long remaining = fileSize;
                while (remaining > 0L) {
                    int toRead = (int) Math.min(buf.length, remaining);
                    int read = in.read(buf, 0, toRead);
                    if (read == -1) {
                        break;
                    }
                    out.write(buf, 0, read);
                    remaining -= read;
                }
            }
            return;
        }

        sendJsonError(ex, 404, "Unknown run resource.");
    }

    private PreparedScan validateAndPrepareScan(ScanRequestDto req) {
        if (req.targets() == null || req.targets().isEmpty()) {
            throw new IllegalArgumentException("At least one target URL is required.");
        }
        List<String> cleanTargets = new ArrayList<>();
        for (String raw : req.targets()) {
            if (raw != null && !raw.isBlank()) {
                cleanTargets.add(raw.trim());
            }
        }
        if (cleanTargets.isEmpty()) {
            throw new IllegalArgumentException("At least one non-blank target URL is required.");
        }
        if (cleanTargets.size() > 50) {
            throw new IllegalArgumentException("Maximum 50 seed target URLs allowed per UI scan.");
        }

        boolean allowPrivateIps = Boolean.TRUE.equals(req.allowPrivateIps());
        boolean includeWww = Boolean.TRUE.equals(req.includeWww());
        HttpMethod method = req.method() == null || req.method().isBlank()
                ? HttpMethod.GET : HttpMethod.parse(req.method());
        Severity failOn = (req.failOn() == null || req.failOn().isBlank())
                ? Severity.HIGH
                : ("none".equalsIgnoreCase(req.failOn().trim()) ? null : Severity.parse(req.failOn()));

        Set<ReportFormat> formats = EnumSet.noneOf(ReportFormat.class);
        if (req.formats() == null || req.formats().isEmpty()) {
            formats.add(ReportFormat.HTML);
            formats.add(ReportFormat.JSON);
        } else {
            for (String f : req.formats()) {
                formats.add(ReportFormat.parse(f));
            }
        }

        String modulesSpec = (req.modules() == null || req.modules().isEmpty())
                ? "all" : String.join(",", req.modules());
        List<VulnerabilityModule> selectedModules = moduleRegistry.select(modulesSpec);
        List<String> enabledIds = selectedModules.stream().map(VulnerabilityModule::id).toList();

        CrawlRequestDto crawlReq = req.crawl();
        boolean crawlEnabled = crawlReq != null && Boolean.TRUE.equals(crawlReq.enabled());
        CrawlConfig crawlConfig = new CrawlConfig(
                crawlEnabled,
                crawlReq != null && crawlReq.maxPages() != null ? crawlReq.maxPages() : CrawlConfig.DEFAULT_MAX_PAGES,
                crawlReq != null && crawlReq.maxDepth() != null ? crawlReq.maxDepth() : CrawlConfig.DEFAULT_MAX_DEPTH,
                crawlReq != null && crawlReq.timeoutSec() != null ? crawlReq.timeoutSec() : CrawlConfig.DEFAULT_TIMEOUT_SEC,
                crawlReq == null || crawlReq.respectRobots() == null || crawlReq.respectRobots()
        );

        long rateLimitMs;
        if (req.rateLimitMs() != null) {
            rateLimitMs = req.rateLimitMs();
        } else if (crawlEnabled) {
            rateLimitMs = CrawlConfig.DEFAULT_CRAWL_RATE_LIMIT_MS;
        } else {
            rateLimitMs = 0L;
        }

        int threads = req.threads() == null ? 4 : req.threads();
        int timeoutSec = req.timeoutSec() == null ? 10 : req.timeoutSec();
        int maxRedirects = req.maxRedirects() == null ? 3 : req.maxRedirects();
        int maxBodyKb = req.maxBodyKb() == null ? 2048 : req.maxBodyKb();

        List<String> allowHosts = new ArrayList<>();
        if (req.allowHosts() != null) {
            for (String h : req.allowHosts()) {
                if (h != null && !h.isBlank()) {
                    allowHosts.add(h.trim());
                }
            }
        }
        if (allowHosts.size() > MAX_ALLOW_HOSTS) {
            throw new IllegalArgumentException("Maximum " + MAX_ALLOW_HOSTS + " allowHosts entries permitted per UI scan.");
        }
        if (allowHosts.isEmpty()) {
            allowHosts.addAll(derivePinnedHosts(cleanTargets));
        }
        if (includeWww) {
            allowHosts = expandWwwHosts(allowHosts);
        }

        Map<String, String> validatedHeaders = new LinkedHashMap<>();
        if (req.headers() != null) {
            if (req.headers().size() > MAX_CUSTOM_HEADERS) {
                throw new IllegalArgumentException("Maximum " + MAX_CUSTOM_HEADERS + " custom headers permitted per UI scan.");
            }
            Set<String> seenLower = new HashSet<>();
            for (Map.Entry<String, String> entry : req.headers().entrySet()) {
                Map.Entry<String, String> valid = Sanitizer.validateHeaderEntry(entry.getKey(), entry.getValue());
                String lower = valid.getKey().toLowerCase(Locale.ROOT);
                if (!seenLower.add(lower)) {
                    throw new IllegalArgumentException("Duplicate header '" + Sanitizer.sanitizeForLog(valid.getKey()) + "'.");
                }
                validatedHeaders.put(valid.getKey(), valid.getValue());
            }
        }

        ScopeValidator scopeValidator = new ScopeValidator(allowHosts, allowPrivateIps);
        List<TargetEndpoint> loadedTargets = TargetLoader.loadTargets(cleanTargets, null, scopeValidator);

        ScanConfig config = new ScanConfig(
                loadedTargets,
                allowHosts,
                allowPrivateIps,
                null,
                method,
                validatedHeaders,
                enabledIds,
                threads,
                false,
                rateLimitMs,
                timeoutSec,
                maxRedirects,
                maxBodyKb,
                formats,
                canonicalOutDir,
                failOn,
                false,
                true,
                crawlConfig,
                includeWww
        );
        return new PreparedScan(config, scopeValidator, selectedModules);
    }

    private RunResult executeAndPersist(String scanId, PreparedScan prepared) throws Exception {
        ScanConfig config = prepared.config();
        Path runDir = canonicalOutDir.resolve(scanId).normalize();
        if (!runDir.startsWith(canonicalOutDir) || Files.isSymbolicLink(runDir)) {
            throw new IllegalArgumentException("Resolved run directory escapes output root or is a symlink.");
        }
        Files.createDirectory(runDir);
        applyOwnerDirPermissions(runDir);
        Path canonicalRunDir = runDir.toRealPath();
        if (!canonicalRunDir.startsWith(canonicalOutDir)) {
            throw new IllegalArgumentException("Resolved run directory escapes output root.");
        }

        boolean persisted = false;
        try {
            ScanReport report;
            try (HttpClientService httpClient = new JdkHttpClientService(
                    prepared.scopeValidator(), null, config.timeoutSec(), config.maxRedirects(), config.maxBodyKb())) {
                ScanEngine engine = new ScanEngine(httpClient, prepared.modules(), config, prepared.scopeValidator());
                report = engine.execute();
            }

            Map<ReportFormat, ReportGenerator> generators = new EnumMap<>(ReportFormat.class);
            generators.put(ReportFormat.HTML, new HtmlReportGenerator());
            generators.put(ReportFormat.PDF, new PdfReportGenerator());
            generators.put(ReportFormat.JSON, new JsonReportGenerator());
            generators.put(ReportFormat.SARIF, new SarifReportGenerator());

            List<String> writtenFormats = new ArrayList<>();
            for (ReportFormat fmt : ReportFormat.values()) {
                if (config.formats().contains(fmt)) {
                    Path file = generators.get(fmt).generate(report, canonicalRunDir);
                    applyOwnerFilePermissions(file);
                    writtenFormats.add(fmt.id());
                }
            }

            JsonReportGenerator.JsonReportDto dto = JsonReportGenerator.toDto(report);
            List<ReportContextSupport.HostingContextView> hostingContexts =
                    ReportContextSupport.buildHostingContexts(report.targets());
            List<String> targetUrls = config.targets().stream().map(TargetEndpoint::sanitizedUrl).toList();
            RunRecord record = new RunRecord(
                    scanId,
                    report.generatedAt(),
                    report.summary(),
                    targetUrls,
                    List.copyOf(writtenFormats),
                    report.crawlStats().enabled(),
                    dto,
                    hostingContexts
            );

            synchronized (runsLock) {
                recentRuns.addFirst(record);
                while (recentRuns.size() > MAX_RECENT_RUNS) {
                    RunRecord evicted = recentRuns.removeLast();
                    deleteRunDirSafely(evicted.scanId());
                }
            }
            persisted = true;
            return new RunResult(record, dto);
        } finally {
            if (!persisted) {
                deleteRunDirSafely(scanId);
            }
        }
    }

    private RunRecord findRun(String scanId) {
        synchronized (runsLock) {
            for (RunRecord r : recentRuns) {
                if (r.scanId().equals(scanId)) {
                    return r;
                }
            }
        }
        return null;
    }

    private void deleteRunDirSafely(String scanId) {
        if (!UUID_PATTERN.matcher(scanId).matches()) {
            return;
        }
        Path runDir = canonicalOutDir.resolve(scanId).normalize();
        if (!runDir.startsWith(canonicalOutDir)
                || Files.isSymbolicLink(runDir)
                || !Files.isDirectory(runDir, LinkOption.NOFOLLOW_LINKS)) {
            return;
        }
        try {
            Path canonicalRunDir = runDir.toRealPath();
            if (!canonicalRunDir.startsWith(canonicalOutDir) || canonicalRunDir.equals(canonicalOutDir)) {
                return;
            }
            try (Stream<Path> walk = Files.list(canonicalRunDir)) {
                for (Path child : walk.toList()) {
                    if (!Files.isSymbolicLink(child) && Files.isRegularFile(child, LinkOption.NOFOLLOW_LINKS)) {
                        Files.deleteIfExists(child);
                    }
                }
            }
            Files.deleteIfExists(canonicalRunDir);
        } catch (IOException ex) {
            log.debug("Failed to remove evicted run directory {}: {}", scanId, Sanitizer.sanitizeForLog(ex.getMessage()));
        }
    }

    private boolean isAllowedHostHeader(HttpExchange ex) {
        List<String> hosts = ex.getRequestHeaders().get("Host");
        if (hosts == null || hosts.size() != 1) {
            return false;
        }
        String host = hosts.getFirst().trim().toLowerCase(Locale.ROOT);
        return host.equals("127.0.0.1:" + boundPort) || host.equals("localhost:" + boundPort);
    }

    private int verifyToken(HttpExchange ex) {
        List<String> tokens = ex.getRequestHeaders().get(TOKEN_HEADER);
        if (tokens == null || tokens.isEmpty()) {
            return 401;
        }
        if (tokens.size() != 1) {
            return 403;
        }
        String first = tokens.getFirst();
        if (first == null || first.isEmpty()) {
            return 401;
        }
        byte[] provided = first.getBytes(StandardCharsets.UTF_8);
        return MessageDigest.isEqual(sessionTokenBytes, provided) ? 200 : 403;
    }

    private boolean isAllowedPostOrigin(HttpExchange ex) {
        List<String> secFetchHeaders = ex.getRequestHeaders().get("Sec-Fetch-Site");
        if (secFetchHeaders != null && !secFetchHeaders.isEmpty()) {
            if (secFetchHeaders.size() != 1) {
                return false;
            }
            String secFetch = secFetchHeaders.getFirst();
            if (secFetch != null && !secFetch.isBlank()) {
                String lower = secFetch.trim().toLowerCase(Locale.ROOT);
                if (!"same-origin".equals(lower) && !"none".equals(lower)) {
                    return false;
                }
            }
        }
        List<String> origins = ex.getRequestHeaders().get("Origin");
        if (origins != null && !origins.isEmpty()) {
            if (origins.size() != 1) {
                return false;
            }
            String origin = origins.getFirst();
            if (origin != null && !origin.isBlank()) {
                String lowerOrigin = origin.trim().toLowerCase(Locale.ROOT);
                String requestHost = ex.getRequestHeaders().getFirst("Host");
                if (requestHost == null) {
                    return false;
                }
                return lowerOrigin.equals("http://" + requestHost.trim().toLowerCase(Locale.ROOT));
            }
        }
        return true;
    }

    private static long computeScanFutureTimeoutSec(ScanConfig config) {
        long perTarget = ((long) config.timeoutSec() * (config.maxRedirects() + 1L))
                + ((config.rateLimitMs() + 999L) / 1000L) + 10L;
        long estimate = config.crawlConfig().enabled()
                ? config.crawlConfig().timeoutSec() + perTarget + 30L
                : (perTarget * config.targets().size()) + 30L;
        return Math.min(MAX_SCAN_FUTURE_TIMEOUT_SEC, Math.max(30L, estimate));
    }

    private static String summarizeJsonError(JsonProcessingException ex) {
        if (ex instanceof JsonMappingException jme && jme.getPath() != null) {
            for (var ref : jme.getPath()) {
                if ("headers".equals(ref.getFieldName())) {
                    return "invalid header entry syntax or type";
                }
            }
        }
        String msg = ex.getOriginalMessage();
        if (msg == null || msg.isBlank()) {
            return ex.getClass().getSimpleName();
        }
        return Sanitizer.sanitizeForLog(Sanitizer.redactSecretsInText(msg));
    }

    private static List<String> collectIgnoredYamlFields(ConfigLoader.LoadedConfig loaded) {
        List<String> ignored = new ArrayList<>();
        if (loaded.virtualThreads() != null) {
            ignored.add("virtualThreads");
        }
        if (loaded.caCert() != null) {
            ignored.add("caCert");
        }
        if (loaded.headers() != null && !loaded.headers().isEmpty()) {
            ignored.add("headers");
        }
        if (loaded.headerEnv() != null && !loaded.headerEnv().isEmpty()) {
            ignored.add("headerEnv");
        }
        if (loaded.maxBodyKb() != null) {
            ignored.add("maxBodyKb");
        }
        if (loaded.out() != null) {
            ignored.add("out");
        }
        if (loaded.baseline() != null) {
            ignored.add("baseline");
        }
        if (loaded.quiet() != null) {
            ignored.add("quiet");
        }
        if (loaded.verbose() != null) {
            ignored.add("verbose");
        }
        return List.copyOf(ignored);
    }

    private static void applySecurityHeaders(HttpExchange ex) {
        var h = ex.getResponseHeaders();
        h.set("Content-Security-Policy", STRICT_CSP);
        h.set("X-Content-Type-Options", "nosniff");
        h.set("X-Frame-Options", "DENY");
        h.set("Referrer-Policy", "no-referrer");
        h.set("Cache-Control", "no-store");
        h.set("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
        h.set("Cross-Origin-Opener-Policy", "same-origin");
        h.set("Cross-Origin-Embedder-Policy", "require-corp");
        h.set("Cross-Origin-Resource-Policy", "same-origin");
    }

    private void sendJson(HttpExchange ex, String method, int status, Object payload) throws IOException {
        byte[] bytes = WRITE_MAPPER.writeValueAsBytes(payload);
        ex.getResponseHeaders().set("Content-Type", "application/json; charset=UTF-8");
        if ("HEAD".equals(method)) {
            ex.getResponseHeaders().set("Content-Length", Integer.toString(bytes.length));
            ex.sendResponseHeaders(status, -1);
            return;
        }
        ex.sendResponseHeaders(status, bytes.length);
        ex.getResponseBody().write(bytes);
    }

    private void sendJsonError(HttpExchange ex, int status, String message) throws IOException {
        Map<String, String> err = Map.of("error", Sanitizer.sanitizeForLog(message));
        sendJson(ex, ex.getRequestMethod(), status, err);
    }

    private static byte[] readBoundedBody(InputStream in, int maxBytes) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        int total = 0;
        int read;
        while ((read = in.read(buf)) != -1) {
            total += read;
            if (total > maxBytes) {
                throw new IllegalArgumentException("Request body exceeds maximum allowed size (" + maxBytes + " bytes).");
            }
            out.write(buf, 0, read);
        }
        return out.toByteArray();
    }

    private static List<String> derivePinnedHosts(List<String> targetUrls) {
        Set<String> pinned = new LinkedHashSet<>();
        for (String raw : targetUrls) {
            URI normalized = ScopeValidator.normalizeAndValidateUri(raw);
            String host = ScopeValidator.normalizeHost(normalized.getHost());
            int port = normalized.getPort();
            String displayHost = host.contains(":") ? "[" + host + "]" : host;
            pinned.add(port == -1 ? displayHost : displayHost + ":" + port);
        }
        return List.copyOf(pinned);
    }

    private static List<String> expandWwwHosts(List<String> baseAllowHosts) {
        Set<String> expanded = new LinkedHashSet<>(baseAllowHosts);
        for (ScopeValidator.AllowedHost allowed : ScopeValidator.parseAllowHosts(baseAllowHosts)) {
            if (SiteCrawler.isPublicDnsHostForWww(allowed.normalizedHost())) {
                String sibling = "www." + allowed.normalizedHost();
                expanded.add(allowed.port() == null ? sibling : sibling + ":" + allowed.port());
            }
        }
        return List.copyOf(expanded);
    }

    private static Map<String, StaticAsset> loadStaticAssets() throws IOException {
        Map<String, StaticAsset> map = new LinkedHashMap<>();
        map.put("/index.html", loadResource("/ui/index.html", "text/html; charset=UTF-8"));
        map.put("/styles.css", loadResource("/ui/styles.css", "text/css; charset=UTF-8"));
        map.put("/app.js", loadResource("/ui/app.js", "application/javascript; charset=UTF-8"));
        map.put("/favicon.svg", loadResource("/ui/favicon.svg", "image/svg+xml; charset=utf-8"));
        return map;
    }

    private static StaticAsset loadResource(String path, String contentType) throws IOException {
        try (InputStream in = WirePrismWebUiServer.class.getResourceAsStream(path)) {
            if (in == null) {
                throw new IOException("Missing bundled UI resource: " + path);
            }
            return new StaticAsset(in.readAllBytes(), contentType);
        }
    }

    private static void applyOwnerDirPermissions(Path dir) {
        try {
            Files.setPosixFilePermissions(dir, OWNER_DIR_PERMS);
        } catch (UnsupportedOperationException | IOException ignored) {
            // Non-POSIX filesystem fallback.
        }
    }

    private static void applyOwnerFilePermissions(Path file) {
        try {
            Files.setPosixFilePermissions(file, OWNER_FILE_PERMS);
        } catch (UnsupportedOperationException | IOException ignored) {
            // Non-POSIX filesystem fallback.
        }
    }

    private static void shutdownExecutor(ExecutorService executor) {
        executor.shutdown();
        try {
            if (!executor.awaitTermination(5, TimeUnit.SECONDS)) {
                executor.shutdownNow();
                executor.awaitTermination(5, TimeUnit.SECONDS);
            }
        } catch (InterruptedException ex) {
            executor.shutdownNow();
            Thread.currentThread().interrupt();
        }
    }

    private record StaticAsset(byte[] bytes, String contentType) {
    }

    private record PreparedScan(ScanConfig config, ScopeValidator scopeValidator, List<VulnerabilityModule> modules) {
    }

    private record RunRecord(
            String scanId,
            Instant generatedAt,
            ScanSummary summary,
            List<String> targets,
            List<String> formats,
            boolean crawlEnabled,
            JsonReportGenerator.JsonReportDto reportDto,
            List<ReportContextSupport.HostingContextView> hostingContexts
    ) {
    }

    private record RunResult(RunRecord record, JsonReportGenerator.JsonReportDto dto) {
    }

    private record ParseConfigRequest(String yaml) {
    }

    private record CrawlRequestDto(
            Boolean enabled,
            Integer maxPages,
            Integer maxDepth,
            Integer timeoutSec,
            Boolean respectRobots
    ) {
    }

    private record ScanRequestDto(
            List<String> targets,
            List<String> allowHosts,
            Boolean allowPrivateIps,
            Boolean includeWww,
            String method,
            Map<String, String> headers,
            List<String> modules,
            CrawlRequestDto crawl,
            List<String> formats,
            String failOn,
            Integer threads,
            Long rateLimitMs,
            Integer timeoutSec,
            Integer maxRedirects,
            Integer maxBodyKb
    ) {
    }
}
