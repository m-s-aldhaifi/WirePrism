package com.wireprism.http;

import com.wireprism.config.Sanitizer;
import com.wireprism.config.ScanConfig;
import com.wireprism.config.ScopeValidator;
import com.wireprism.config.ScopeViolationException;
import com.wireprism.model.HttpMethod;
import com.wireprism.model.HttpRequest;
import com.wireprism.model.HttpResponse;
import com.wireprism.model.ScanReport;
import com.wireprism.model.TlsSessionInfo;

import javax.net.ssl.SSLContext;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpTimeoutException;
import java.nio.ByteBuffer;
import java.nio.charset.Charset;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.IllegalCharsetNameException;
import java.nio.charset.StandardCharsets;
import java.nio.charset.UnsupportedCharsetException;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Thread-safe passive HTTP client wrapping a single reused JDK {@link HttpClient} with strict TLS,
 * manual scoped redirects, {@code Accept-Encoding: identity}, end-to-end per-request deadlines,
 * binary skipping, and bounded streaming body reads.
 */
public final class JdkHttpClientService implements HttpClientService {
    private static final String DEFAULT_USER_AGENT =
            ScanReport.TOOL_NAME + "/" + ScanReport.TOOL_VERSION + " (Passive Security Policy Auditor)";
    private static final Set<Integer> REDIRECT_STATUSES = Set.of(301, 302, 303, 307, 308);
    private static final int READ_CHUNK_SIZE = 8192;

    private final HttpClient httpClient;
    private final ScopeValidator scopeValidator;
    private final int timeoutSec;
    private final int maxRedirects;
    private final int maxBodyBytes;
    private final ScheduledExecutorService deadlineScheduler;

    public JdkHttpClientService(
            ScopeValidator scopeValidator,
            Path caCertPath,
            int timeoutSec,
            int maxRedirects,
            int maxBodyKb
    ) {
        this.scopeValidator = Objects.requireNonNull(scopeValidator, "scopeValidator must not be null");
        if (timeoutSec < ScanConfig.MIN_TIMEOUT_SEC || timeoutSec > ScanConfig.MAX_TIMEOUT_SEC) {
            throw new IllegalArgumentException(
                    "timeoutSec must be between " + ScanConfig.MIN_TIMEOUT_SEC + " and " + ScanConfig.MAX_TIMEOUT_SEC + ".");
        }
        if (maxRedirects < ScanConfig.MIN_REDIRECTS || maxRedirects > ScanConfig.MAX_REDIRECTS) {
            throw new IllegalArgumentException(
                    "maxRedirects must be between " + ScanConfig.MIN_REDIRECTS + " and " + ScanConfig.MAX_REDIRECTS + ".");
        }
        if (maxBodyKb < ScanConfig.MIN_BODY_KB || maxBodyKb > ScanConfig.MAX_BODY_KB) {
            throw new IllegalArgumentException(
                    "maxBodyKb must be between " + ScanConfig.MIN_BODY_KB + " and " + ScanConfig.MAX_BODY_KB + ".");
        }
        this.timeoutSec = timeoutSec;
        this.maxRedirects = maxRedirects;
        this.maxBodyBytes = Math.multiplyExact(maxBodyKb, 1024);

        SSLContext sslContext = CustomSslContextFactory.create(caCertPath);
        this.httpClient = HttpClient.newBuilder()
                .version(HttpClient.Version.HTTP_1_1)
                .followRedirects(HttpClient.Redirect.NEVER)
                .connectTimeout(Duration.ofSeconds(timeoutSec))
                .sslContext(sslContext)
                .build();

        this.deadlineScheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "wireprism-deadline-guard");
            t.setDaemon(true);
            return t;
        });
    }

    @Override
    public HttpResponse execute(HttpRequest request) throws IOException, InterruptedException {
        Objects.requireNonNull(request, "request must not be null");
        long overallStartNanos = System.nanoTime();
        URI currentUri = scopeValidator.validateScopeAndResolve(request.uri());
        String initialScheme = currentUri.getScheme().toLowerCase(Locale.ROOT);
        String initialHost = ScopeValidator.normalizeHost(currentUri.getHost());
        int initialPort = effectivePort(initialScheme, currentUri.getPort());
        boolean stripSensitiveHeaders = false;

        Set<String> visited = new LinkedHashSet<>();
        visited.add(currentUri.toString());
        List<String> redirectChain = new ArrayList<>();

        for (int hop = 0; hop <= maxRedirects; hop++) {
            long hopDeadlineNanos = System.nanoTime() + TimeUnit.SECONDS.toNanos(timeoutSec);
            java.net.http.HttpRequest jdkRequest = buildJdkRequest(
                    request.method(), currentUri, request.headers(), stripSensitiveHeaders);

            CompletableFuture<java.net.http.HttpResponse<InputStream>> future =
                    httpClient.sendAsync(jdkRequest, java.net.http.HttpResponse.BodyHandlers.ofInputStream());

            java.net.http.HttpResponse<InputStream> jdkResponse;
            try {
                long remaining = Math.max(1L, hopDeadlineNanos - System.nanoTime());
                jdkResponse = future.get(remaining, TimeUnit.NANOSECONDS);
            } catch (TimeoutException ex) {
                if (!future.cancel(true)) {
                    future.thenAccept(r -> {
                        if (r != null) {
                            closeQuietly(r.body());
                        }
                    });
                }
                throw new HttpTimeoutException("Request timed out after " + timeoutSec + "s for "
                        + Sanitizer.sanitizeUrl(currentUri.toString()));
            } catch (ExecutionException ex) {
                Throwable cause = ex.getCause();
                if (cause instanceof IOException ioEx) {
                    throw ioEx;
                }
                if (cause instanceof InterruptedException intEx) {
                    Thread.currentThread().interrupt();
                    throw intEx;
                }
                throw new IOException("HTTP transport failure for " + Sanitizer.sanitizeUrl(currentUri.toString())
                        + ": " + Sanitizer.sanitizeForLog(cause == null ? ex.getMessage() : cause.getMessage()), cause);
            } catch (InterruptedException ex) {
                future.cancel(true);
                throw ex;
            }

            int status = jdkResponse.statusCode();
            Map<String, List<String>> responseHeaders = jdkResponse.headers().map();
            TlsSessionInfo tlsInfo = "https".equalsIgnoreCase(currentUri.getScheme())
                    ? jdkResponse.sslSession().map(s -> TlsSessionInfo.fromSslSession(s, Instant.now())).orElse(null)
                    : null;

            if (REDIRECT_STATUSES.contains(status)) {
                closeQuietly(jdkResponse.body());
                List<String> rawLocations = jdkResponse.headers().allValues("location");
                Set<String> distinctLocations = new LinkedHashSet<>();
                boolean hasBlankLocation = false;
                for (String loc : rawLocations) {
                    if (loc == null || loc.isBlank()) {
                        hasBlankLocation = true;
                        continue;
                    }
                    distinctLocations.add(loc.trim());
                }
                if (rawLocations.size() > 1 && (hasBlankLocation || distinctLocations.size() > 1)) {
                    throw new IOException("Ambiguous redirect response with multiple Location headers.");
                }
                if (distinctLocations.isEmpty()) {
                    long durationMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - overallStartNanos);
                    return new HttpResponse(currentUri, status, responseHeaders, "", false, durationMs, redirectChain, tlsInfo);
                }
                if (hop == maxRedirects) {
                    throw new IOException("Maximum redirects (" + maxRedirects + ") exceeded starting from "
                            + Sanitizer.sanitizeUrl(request.uri().toString()));
                }
                URI nextCandidate = resolveRedirect(currentUri, distinctLocations.iterator().next());
                URI nextNormalized = ScopeValidator.normalizeAndValidateUri(nextCandidate.toString());
                if ("https".equalsIgnoreCase(currentUri.getScheme())
                        && "http".equalsIgnoreCase(nextNormalized.getScheme())) {
                    throw new ScopeViolationException(
                            "Blocked HTTPS-to-HTTP redirect downgrade to "
                                    + Sanitizer.sanitizeUrl(nextNormalized.toString()));
                }
                URI nextValidated = scopeValidator.validateScopeAndResolve(nextNormalized);
                if (!visited.add(nextValidated.toString())) {
                    throw new IOException("Redirect loop detected toward " + Sanitizer.sanitizeUrl(nextValidated.toString()));
                }
                String nextScheme = nextValidated.getScheme().toLowerCase(Locale.ROOT);
                String nextHost = ScopeValidator.normalizeHost(nextValidated.getHost());
                int nextPort = effectivePort(nextScheme, nextValidated.getPort());
                if (!nextScheme.equals(initialScheme) || !nextHost.equals(initialHost) || nextPort != initialPort) {
                    stripSensitiveHeaders = true;
                }
                redirectChain.add(Sanitizer.sanitizeUrl(currentUri.toString()) + " -> " + status + " -> "
                        + Sanitizer.sanitizeUrl(nextValidated.toString()));
                currentUri = nextValidated;
                continue;
            }

            ReadResult bodyResult = readBoundedBody(
                    request.method(),
                    jdkResponse.body(),
                    jdkResponse.headers().firstValue("content-type"),
                    jdkResponse.headers().allValues("content-encoding"),
                    hopDeadlineNanos,
                    future,
                    currentUri
            );
            long durationMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - overallStartNanos);
            return new HttpResponse(
                    currentUri,
                    status,
                    responseHeaders,
                    bodyResult.text(),
                    bodyResult.truncated(),
                    durationMs,
                    redirectChain,
                    tlsInfo
            );
        }

        throw new IOException("Maximum redirects (" + maxRedirects + ") exceeded.");
    }

    private java.net.http.HttpRequest buildJdkRequest(
            HttpMethod method,
            URI uri,
            Map<String, String> customHeaders,
            boolean stripSensitiveHeaders
    ) {
        java.net.http.HttpRequest.Builder builder = java.net.http.HttpRequest.newBuilder()
                .uri(uri)
                .timeout(Duration.ofSeconds(timeoutSec));

        boolean hasUserAgent = false;
        for (Map.Entry<String, String> entry : customHeaders.entrySet()) {
            String name = entry.getKey();
            if ("accept-encoding".equalsIgnoreCase(name)) {
                continue;
            }
            if (stripSensitiveHeaders && Sanitizer.isSensitiveHeader(name)) {
                continue;
            }
            if ("user-agent".equalsIgnoreCase(name)) {
                hasUserAgent = true;
            }
            builder.header(name, entry.getValue());
        }
        if (!hasUserAgent) {
            builder.header("User-Agent", DEFAULT_USER_AGENT);
        }
        // Explicitly disable content compression to defend against compressed response bombs.
        builder.header("Accept-Encoding", "identity");

        return switch (method) {
            case GET -> builder.GET().build();
            case HEAD -> builder.method("HEAD", java.net.http.HttpRequest.BodyPublishers.noBody()).build();
        };
    }

    private URI resolveRedirect(URI baseUri, String rawLocation) throws IOException {
        String trimmed = rawLocation.trim();
        if (Sanitizer.containsControlChars(trimmed)) {
            throw new IOException("Redirect Location header contains forbidden control characters.");
        }
        try {
            return baseUri.resolve(trimmed);
        } catch (IllegalArgumentException ex) {
            throw new IOException("Malformed redirect Location header: " + Sanitizer.sanitizeUrl(trimmed), ex);
        }
    }

    private ReadResult readBoundedBody(
            HttpMethod method,
            InputStream bodyStream,
            Optional<String> contentTypeHeader,
            List<String> contentEncodingHeaders,
            long deadlineNanos,
            CompletableFuture<java.net.http.HttpResponse<InputStream>> future,
            URI currentUri
    ) throws IOException {
        if (bodyStream == null) {
            return new ReadResult("", false);
        }
        try (InputStream in = bodyStream) {
            if (method == HttpMethod.HEAD
                    || !Sanitizer.isTextContentType(contentTypeHeader)
                    || hasNonIdentityContentEncoding(contentEncodingHeaders)) {
                return new ReadResult("", false);
            }

            AtomicBoolean timedOut = new AtomicBoolean(false);
            long remainingNanos = deadlineNanos - System.nanoTime();
            if (remainingNanos <= 0) {
                future.cancel(true);
                throw new HttpTimeoutException("Request deadline exceeded after " + timeoutSec + "s for "
                        + Sanitizer.sanitizeUrl(currentUri.toString()));
            }

            ScheduledFuture<?> guard = deadlineScheduler.schedule(() -> {
                timedOut.set(true);
                future.cancel(true);
                closeQuietly(in);
            }, remainingNanos, TimeUnit.NANOSECONDS);

            try (ByteArrayOutputStream out = new ByteArrayOutputStream(Math.min(maxBodyBytes, READ_CHUNK_SIZE))) {
                byte[] buffer = new byte[READ_CHUNK_SIZE];
                int total = 0;
                boolean truncated = false;
                while (true) {
                    if (timedOut.get() || System.nanoTime() > deadlineNanos) {
                        timedOut.set(true);
                        future.cancel(true);
                        throw new HttpTimeoutException("Response body read exceeded deadline (" + timeoutSec + "s) for "
                                + Sanitizer.sanitizeUrl(currentUri.toString()));
                    }
                    int allowed = Math.min(buffer.length, (maxBodyBytes - total) + 1);
                    int read = in.read(buffer, 0, allowed);
                    if (read == -1) {
                        break;
                    }
                    int remainingCapacity = maxBodyBytes - total;
                    if (read > remainingCapacity) {
                        if (remainingCapacity > 0) {
                            out.write(buffer, 0, remainingCapacity);
                            total += remainingCapacity;
                        }
                        truncated = true;
                        break;
                    }
                    out.write(buffer, 0, read);
                    total += read;
                }
                Charset charset = resolveCharset(contentTypeHeader);
                String decoded = decodeSafely(out.toByteArray(), charset);
                return new ReadResult(decoded, truncated);
            } catch (IOException ex) {
                if (timedOut.get()) {
                    throw new HttpTimeoutException("Response body read exceeded deadline (" + timeoutSec + "s) for "
                            + Sanitizer.sanitizeUrl(currentUri.toString()));
                }
                throw ex;
            } finally {
                guard.cancel(false);
            }
        }
    }

    private static boolean hasNonIdentityContentEncoding(List<String> headerValues) {
        if (headerValues == null || headerValues.isEmpty()) {
            return false;
        }
        for (String header : headerValues) {
            if (header == null) {
                continue;
            }
            for (String token : header.split(",", -1)) {
                String trimmed = token.trim();
                if (!trimmed.isEmpty() && !"identity".equalsIgnoreCase(trimmed)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static Charset resolveCharset(Optional<String> contentTypeHeader) {
        Optional<String> charsetName = Sanitizer.extractCharset(contentTypeHeader);
        if (charsetName.isEmpty()) {
            return StandardCharsets.UTF_8;
        }
        try {
            return Charset.forName(charsetName.get());
        } catch (IllegalCharsetNameException | UnsupportedCharsetException ex) {
            return StandardCharsets.UTF_8;
        }
    }

    private static String decodeSafely(byte[] bytes, Charset charset) {
        CharsetDecoder decoder = charset.newDecoder()
                .onMalformedInput(CodingErrorAction.REPLACE)
                .onUnmappableCharacter(CodingErrorAction.REPLACE);
        try {
            return decoder.decode(ByteBuffer.wrap(bytes)).toString();
        } catch (Exception ex) {
            return new String(bytes, StandardCharsets.UTF_8);
        }
    }

    private static int effectivePort(String lowerScheme, int uriPort) {
        if (uriPort != -1) {
            return uriPort;
        }
        return "https".equals(lowerScheme) ? 443 : 80;
    }

    private static void closeQuietly(InputStream stream) {
        if (stream == null) {
            return;
        }
        try {
            stream.close();
        } catch (IOException ignored) {
            // Best-effort stream close.
        }
    }

    @Override
    public void close() {
        deadlineScheduler.shutdownNow();
        httpClient.close();
    }

    private record ReadResult(String text, boolean truncated) {
    }
}
