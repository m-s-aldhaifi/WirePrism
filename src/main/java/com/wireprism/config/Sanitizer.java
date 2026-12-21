package com.wireprism.config;

import com.wireprism.model.ReportFormat;

import java.io.IOException;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.AccessDeniedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Central input validation, redaction, log/terminal sanitization, and path safety utility.
 */
public final class Sanitizer {
    public static final int MAX_EVIDENCE_LENGTH = 300;
    public static final int MAX_LOG_LENGTH = 1024;

    private static final String REDACTED = "[REDACTED]";

    // Linear, bounded ANSI escape sequence stripping (7-bit ESC CSI/OSC/ST and 8-bit C1 CSI/OSC).
    private static final Pattern ANSI_PATTERN = Pattern.compile(
            "\\u001B(?:\\[[0-?]{0,16}[ -/]{0,4}[@-~]|\\][^\\u0007\\u001B]{0,4096}(?:\\u0007|\\u001B\\\\)|[@-Z\\\\-_])"
                    + "|\\u009B[0-?]{0,16}[ -/]{0,4}[@-~]"
                    + "|\\u009D[^\\u0007\\u009C]{0,4096}(?:\\u0007|\\u009C)");

    // RFC 9110 Section 5.6.2 HTTP token syntax.
    private static final Pattern HTTP_TOKEN_PATTERN = Pattern.compile("^[!#$%&'*+\\-.^_`|~0-9A-Za-z]+$");

    // Strict POSIX/environment variable identifier for --header-env and YAML headerEnv.
    private static final Pattern ENV_VAR_NAME_PATTERN = Pattern.compile("^[A-Za-z_][A-Za-z0-9_]{0,127}$");

    // Charset parameter extraction from Content-Type header (linear, no nested quantifiers).
    private static final Pattern CHARSET_PATTERN = Pattern.compile(
            "(?i)(?:^|;)\\s*charset\\s*=\\s*(?:\"([^\"]{1,64})\"|([^;\\s\"]{1,64}))");

    // Bounded, non-backtracking best-effort secret redaction patterns for error snippets (WP-001).
    private static final int MAX_REDACT_INPUT_LENGTH = 4096;
    private static final String SECRET_KEYS =
            "password|passwd|pwd|secret|token|access_token|refresh_token|id_token|api_key|apikey|private_key|"
                    + "client_secret|authorization|sessionid|phpsessid|cookie|x-api-key";
    private static final Pattern URI_USERINFO_PATTERN = Pattern.compile(
            "([A-Za-z][A-Za-z0-9+.:-]{1,47}://)([^\\s/:@\"'<>]{1,128}:[^\\s/@\"'<>]{1,128}@)");
    private static final Pattern KV_DOUBLE_QUOTED_SECRET = Pattern.compile(
            "(?i)(\\b(?:" + SECRET_KEYS + ")[\"']?\\s*[:=]\\s*\")[^\"\\r\\n]{1,512}(\")");
    private static final Pattern KV_SINGLE_QUOTED_SECRET = Pattern.compile(
            "(?i)(\\b(?:" + SECRET_KEYS + ")[\"']?\\s*[:=]\\s*')[^'\\r\\n]{1,512}(')");
    private static final Pattern KV_UNQUOTED_SECRET = Pattern.compile(
            "(?i)(\\b(?:" + SECRET_KEYS + ")[\"']?\\s*[:=]\\s*)(?:(?:Bearer|Basic)\\s+)?([^\\s&;,\"'}\\]<>]{1,512})");
    private static final Pattern AUTH_SCHEME_TOKEN = Pattern.compile(
            "(?i)\\b(Bearer|Basic)\\s+(?!\\[REDACTED\\])[A-Za-z0-9._~+/=-]{1,512}");

    private static final Set<String> RESTRICTED_HEADERS = Set.of(
            "host",
            "connection",
            "content-length",
            "expect",
            "upgrade"
    );

    private static final Set<String> SENSITIVE_HEADERS = Set.of(
            "authorization",
            "proxy-authorization",
            "cookie",
            "set-cookie",
            "x-api-key",
            "x-auth-token",
            "x-csrf-token",
            "x-xsrf-token",
            "x-access-token",
            "x-session-token",
            "x-amz-security-token",
            "private-token"
    );

    private static final Set<String> SENSITIVE_QUERY_PARAMS = Set.of(
            "token",
            "access_token",
            "refresh_token",
            "id_token",
            "api_key",
            "apikey",
            "key",
            "secret",
            "password",
            "passwd",
            "auth",
            "bearer",
            "session",
            "sessionid",
            "sid",
            "phpsessid",
            "jsessionid",
            "csrf",
            "csrftoken",
            "xsrf",
            "state",
            "nonce",
            "jwt",
            "code",
            "sig",
            "signature"
    );

    private Sanitizer() {
    }

    /**
     * Strips ANSI escape sequences (7-bit and 8-bit C1), C0/C1 control characters (including CR/LF),
     * Unicode bidi override/isolate controls, XML 1.0 illegal non-characters ({@code U+FFFE}/{@code U+FFFF}),
     * and unpaired UTF-16 surrogates to prevent log injection (CWE-117), terminal spoofing, and XHTML parse failures.
     */
    public static String stripControlAndAnsi(String input) {
        if (input == null || input.isEmpty()) {
            return "";
        }
        String withoutAnsi = ANSI_PATTERN.matcher(input).replaceAll("");
        StringBuilder out = new StringBuilder(withoutAnsi.length());
        for (int i = 0; i < withoutAnsi.length(); i++) {
            char ch = withoutAnsi.charAt(i);
            if (Character.isHighSurrogate(ch)) {
                if (i + 1 < withoutAnsi.length() && Character.isLowSurrogate(withoutAnsi.charAt(i + 1))) {
                    out.append(ch);
                    out.append(withoutAnsi.charAt(++i));
                } else {
                    out.append(' ');
                }
            } else if (Character.isLowSurrogate(ch)
                    || isForbiddenControlOrXmlChar(ch)) {
                out.append(' ');
            } else {
                out.append(ch);
            }
        }
        return out.toString();
    }

    private static boolean isForbiddenControlOrXmlChar(char ch) {
        return ch <= 0x1F
                || (ch >= 0x7F && ch <= 0x9F)
                || ch == '\uFFFE'
                || ch == '\uFFFF'
                || (ch >= '\u202A' && ch <= '\u202E')
                || (ch >= '\u2066' && ch <= '\u2069');
    }

    public static String sanitizeForLog(String input) {
        String cleaned = stripControlAndAnsi(input).trim();
        return truncate(cleaned, MAX_LOG_LENGTH);
    }

    public static String sanitizeEvidence(String input) {
        String cleaned = stripControlAndAnsi(input).replaceAll(" {2,}", " ").trim();
        return truncate(cleaned, MAX_EVIDENCE_LENGTH);
    }

    /**
     * Best-effort, bounded, ReDoS-safe redaction of labelled credentials, Bearer/Basic tokens,
     * and URI userinfo inside untrusted text snippets. Cannot detect arbitrary unlabelled secrets.
     */
    public static String redactSecretsInText(String input) {
        if (input == null || input.isEmpty()) {
            return "";
        }
        String bounded = input.length() > MAX_REDACT_INPUT_LENGTH
                ? input.substring(0, MAX_REDACT_INPUT_LENGTH)
                : input;
        String masked = URI_USERINFO_PATTERN.matcher(bounded).replaceAll("$1" + REDACTED + "@");
        masked = KV_DOUBLE_QUOTED_SECRET.matcher(masked).replaceAll("$1" + REDACTED + "$2");
        masked = KV_SINGLE_QUOTED_SECRET.matcher(masked).replaceAll("$1" + REDACTED + "$2");
        masked = KV_UNQUOTED_SECRET.matcher(masked).replaceAll("$1" + REDACTED);
        masked = AUTH_SCHEME_TOKEN.matcher(masked).replaceAll("$1 " + REDACTED);
        return masked;
    }

    public static String truncate(String input, int maxLength) {
        if (input == null) {
            return "";
        }
        if (maxLength <= 0) {
            return "";
        }
        if (input.length() <= maxLength) {
            return input;
        }
        if (maxLength <= 3) {
            int cut = maxLength;
            if (cut > 0 && Character.isHighSurrogate(input.charAt(cut - 1))) {
                cut--;
            }
            return input.substring(0, cut);
        }
        int cut = maxLength - 3;
        if (cut > 0 && Character.isHighSurrogate(input.charAt(cut - 1))) {
            cut--;
        }
        return input.substring(0, cut) + "...";
    }

    public static boolean isSensitiveHeader(String name) {
        return name != null && SENSITIVE_HEADERS.contains(name.trim().toLowerCase(Locale.ROOT));
    }

    public static String redactHeaderValue(String name, String value) {
        if (isSensitiveHeader(name)) {
            return REDACTED;
        }
        return stripControlAndAnsi(value);
    }

    /**
     * Redacts sensitive query parameter values and any accidental userinfo from a URL before
     * logging or embedding in reports.
     */
    public static String sanitizeUrl(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank()) {
            return "";
        }
        String cleaned = stripControlAndAnsi(rawUrl.trim());
        try {
            URI uri = URI.create(cleaned);
            String scheme = uri.getScheme();
            String host = uri.getHost();
            if (scheme == null || host == null) {
                return sanitizeFallbackUrl(cleaned);
            }
            StringBuilder out = new StringBuilder();
            out.append(scheme.toLowerCase(Locale.ROOT)).append("://");
            if (uri.getRawUserInfo() != null) {
                out.append(REDACTED).append('@');
            }
            out.append(host.toLowerCase(Locale.ROOT));
            if (uri.getPort() != -1) {
                out.append(':').append(uri.getPort());
            }
            String rawPath = uri.getRawPath();
            out.append(rawPath == null || rawPath.isEmpty() ? "/" : rawPath);
            String rawQuery = uri.getRawQuery();
            if (rawQuery != null && !rawQuery.isEmpty()) {
                out.append('?').append(redactQueryString(rawQuery));
            }
            return sanitizeForLog(out.toString());
        } catch (IllegalArgumentException ex) {
            return sanitizeFallbackUrl(cleaned);
        }
    }

    private static String sanitizeFallbackUrl(String cleaned) {
        int hashIdx = cleaned.indexOf('#');
        String withoutFragment = hashIdx >= 0 ? cleaned.substring(0, hashIdx) : cleaned;
        int schemeEnd = withoutFragment.indexOf("://");
        int qIdx = withoutFragment.indexOf('?');
        String base = qIdx >= 0 ? withoutFragment.substring(0, qIdx) : withoutFragment;
        if (schemeEnd >= 0) {
            int authorityStart = schemeEnd + 3;
            int slashIdx = base.indexOf('/', authorityStart);
            int authorityEnd = slashIdx >= 0 ? slashIdx : base.length();
            int atIdx = base.lastIndexOf('@', authorityEnd - 1);
            if (atIdx >= authorityStart) {
                base = base.substring(0, authorityStart) + REDACTED + base.substring(atIdx);
            }
        }
        if (qIdx < 0) {
            return sanitizeForLog(base);
        }
        String query = withoutFragment.substring(qIdx + 1);
        return sanitizeForLog(base + "?" + redactQueryString(query));
    }

    private static String redactQueryString(String rawQuery) {
        StringBuilder out = new StringBuilder(rawQuery.length());
        int start = 0;
        int len = rawQuery.length();
        for (int i = 0; i <= len; i++) {
            if (i == len || rawQuery.charAt(i) == '&' || rawQuery.charAt(i) == ';') {
                String pair = rawQuery.substring(start, i);
                int eq = pair.indexOf('=');
                if (eq < 0) {
                    out.append(pair);
                } else {
                    String key = pair.substring(0, eq);
                    String normalizedKey = decodeQueryKey(key).trim().toLowerCase(Locale.ROOT);
                    if (SENSITIVE_QUERY_PARAMS.contains(normalizedKey)) {
                        out.append(key).append('=').append(REDACTED);
                    } else {
                        out.append(pair);
                    }
                }
                if (i < len) {
                    out.append(rawQuery.charAt(i));
                }
                start = i + 1;
            }
        }
        return out.toString();
    }

    private static String decodeQueryKey(String rawKey) {
        String current = rawKey;
        for (int pass = 0; pass < 2; pass++) {
            if (current.indexOf('%') < 0 && current.indexOf('+') < 0) {
                break;
            }
            try {
                String decoded = URLDecoder.decode(current, StandardCharsets.UTF_8);
                if (decoded.equals(current)) {
                    break;
                }
                current = decoded;
            } catch (IllegalArgumentException ex) {
                break;
            }
        }
        return current;
    }

    /**
     * Validates a CLI {@code Name: Value} header strictly against RFC 9110 token syntax,
     * control-character rules, and JDK HttpClient restricted header names.
     */
    public static Map.Entry<String, String> validateCustomHeader(String rawHeader) {
        if (rawHeader == null || rawHeader.isBlank()) {
            throw new IllegalArgumentException("Header must not be blank. Expected format: \"Name: Value\".");
        }
        if (containsControlChars(rawHeader)) {
            throw new IllegalArgumentException("Header contains forbidden CR, LF, NUL, or control characters.");
        }
        int colonIdx = rawHeader.indexOf(':');
        if (colonIdx <= 0) {
            throw new IllegalArgumentException(
                    "Invalid header syntax '" + sanitizeForLog(rawHeader) + "'. Expected format: \"Name: Value\".");
        }
        String name = rawHeader.substring(0, colonIdx).trim();
        String value = rawHeader.substring(colonIdx + 1).trim();
        return validateHeaderEntry(name, value);
    }

    /**
     * Validates an already-split HTTP header name/value pair against RFC 9110 token syntax,
     * control-character rules, length caps, restricted headers, and pinned {@code Accept-Encoding}.
     */
    public static Map.Entry<String, String> validateHeaderEntry(String name, String value) {
        if (name == null || name.isBlank()) {
            throw new IllegalArgumentException("Header name must not be blank.");
        }
        if (value == null) {
            throw new IllegalArgumentException("Header value must not be null.");
        }
        if (containsControlChars(name) || containsControlChars(value)) {
            throw new IllegalArgumentException("Header contains forbidden CR, LF, NUL, or control characters.");
        }
        if (containsNonAsciiChars(value)) {
            throw new IllegalArgumentException(
                    "Header value contains non-ASCII characters; only printable US-ASCII (0x20-0x7E) is permitted.");
        }
        if (!HTTP_TOKEN_PATTERN.matcher(name).matches()) {
            throw new IllegalArgumentException(
                    "Invalid HTTP header name '" + sanitizeForLog(name) + "'. Must conform to RFC 9110 token syntax.");
        }
        if (name.length() > 128 || value.length() > 4096) {
            throw new IllegalArgumentException("Header name or value exceeds maximum allowed length.");
        }
        String lower = name.toLowerCase(Locale.ROOT);
        if (RESTRICTED_HEADERS.contains(lower)) {
            throw new IllegalArgumentException(
                    "Header '" + name + "' is restricted by JDK HttpClient and cannot be overridden via --header.");
        }
        if ("accept-encoding".equals(lower) && !"identity".equalsIgnoreCase(value)) {
            throw new IllegalArgumentException(
                    "Header 'Accept-Encoding' is pinned to 'identity' by WirePrism to prevent compressed response bombs.");
        }
        return Map.entry(name, value);
    }

    /**
     * Validates a {@code Header-Name=ENV_VAR} CLI specification without inspecting environment values.
     */
    public static Map.Entry<String, String> parseHeaderEnvSpec(String rawSpec) {
        if (rawSpec == null || rawSpec.isBlank()) {
            throw new IllegalArgumentException("--header-env must not be blank. Expected format: Header-Name=ENV_VAR.");
        }
        if (containsControlChars(rawSpec)) {
            throw new IllegalArgumentException("--header-env contains forbidden CR, LF, NUL, or control characters.");
        }
        int eqIdx = rawSpec.indexOf('=');
        if (eqIdx <= 0 || eqIdx == rawSpec.length() - 1) {
            throw new IllegalArgumentException(
                    "Invalid --header-env syntax '" + sanitizeForLog(rawSpec)
                            + "'. Expected format: Header-Name=ENV_VAR.");
        }
        String headerName = rawSpec.substring(0, eqIdx).trim();
        String envVarName = rawSpec.substring(eqIdx + 1).trim();
        validateHeaderNameForEnv(headerName);
        validateEnvVarName(envVarName);
        return Map.entry(headerName, envVarName);
    }

    public static void validateHeaderNameForEnv(String headerName) {
        if (headerName == null || headerName.isBlank()) {
            throw new IllegalArgumentException("Header name in --header-env/headerEnv must not be blank.");
        }
        if (containsControlChars(headerName)) {
            throw new IllegalArgumentException("Header name contains forbidden CR, LF, NUL, or control characters.");
        }
        if (!HTTP_TOKEN_PATTERN.matcher(headerName).matches()) {
            throw new IllegalArgumentException(
                    "Invalid HTTP header name '" + sanitizeForLog(headerName)
                            + "'. Must conform to RFC 9110 token syntax.");
        }
        if (headerName.length() > 128) {
            throw new IllegalArgumentException("Header name exceeds maximum allowed length.");
        }
        String lower = headerName.toLowerCase(Locale.ROOT);
        if (RESTRICTED_HEADERS.contains(lower)) {
            throw new IllegalArgumentException(
                    "Header '" + headerName + "' is restricted by JDK HttpClient and cannot be overridden via --header-env.");
        }
        if ("accept-encoding".equals(lower)) {
            throw new IllegalArgumentException(
                    "Header 'Accept-Encoding' is pinned to 'identity' and cannot be loaded via --header-env.");
        }
    }

    public static void validateEnvVarName(String envVarName) {
        if (envVarName == null || !ENV_VAR_NAME_PATTERN.matcher(envVarName).matches()) {
            throw new IllegalArgumentException(
                    "Invalid environment variable name '" + sanitizeForLog(envVarName)
                            + "'. Expected POSIX identifier matching ^[A-Za-z_][A-Za-z0-9_]{0,127}$.");
        }
    }

    /**
     * Resolves a header value from an environment lookup function. Never echoes the resolved value
     * in error messages under any circumstance.
     */
    public static Map.Entry<String, String> resolveHeaderFromEnv(
            String headerName,
            String envVarName,
            Function<String, String> envLookup
    ) {
        validateHeaderNameForEnv(headerName);
        validateEnvVarName(envVarName);
        if (envLookup == null) {
            throw new IllegalArgumentException("Environment lookup function must not be null.");
        }
        String resolved = envLookup.apply(envVarName);
        if (resolved == null || resolved.isEmpty()) {
            throw new IllegalArgumentException(
                    "Environment variable '" + envVarName + "' for header '" + headerName
                            + "' is missing or empty.");
        }
        if (resolved.length() > 4096) {
            throw new IllegalArgumentException(
                    "Environment variable '" + envVarName + "' for header '" + headerName
                            + "' exceeds maximum allowed header value length (4096).");
        }
        if (containsControlChars(resolved)) {
            throw new IllegalArgumentException(
                    "Environment variable '" + envVarName + "' for header '" + headerName
                            + "' contains forbidden CR, LF, NUL, or control characters.");
        }
        if (containsNonAsciiChars(resolved)) {
            throw new IllegalArgumentException(
                    "Environment variable '" + envVarName + "' for header '" + headerName
                            + "' contains non-ASCII characters; only printable US-ASCII (0x20-0x7E) is permitted.");
        }
        try {
            return validateHeaderEntry(headerName, resolved);
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException(
                    "Environment variable '" + envVarName + "' for header '" + headerName
                            + "' failed header validation.");
        }
    }

    public static boolean containsControlChars(String value) {
        if (value == null) {
            return false;
        }
        for (int i = 0; i < value.length(); i++) {
            char ch = value.charAt(i);
            if (ch <= 0x1F || (ch >= 0x7F && ch <= 0x9F)) {
                return true;
            }
        }
        return false;
    }

    private static boolean containsNonAsciiChars(String value) {
        for (int i = 0; i < value.length(); i++) {
            if (value.charAt(i) > 0x7E) {
                return true;
            }
        }
        return false;
    }

    /**
     * Validates that an input path exists, is a readable regular file, and contains no NUL byte.
     * Legitimate symlinks are intentionally supported and canonicalized via {@link Path#toRealPath}.
     */
    public static Path validateInputFile(Path path) {
        if (path == null) {
            throw new IllegalArgumentException("Input file path must not be null.");
        }
        String raw = path.toString();
        if (raw.indexOf('\0') >= 0 || raw.isBlank()) {
            throw new IllegalArgumentException("Invalid input file path.");
        }
        Path normalized = path.toAbsolutePath().normalize();
        if (!Files.exists(normalized)) {
            throw new IllegalArgumentException("Input file does not exist: " + sanitizeForLog(raw));
        }
        if (!Files.isRegularFile(normalized)) {
            throw new IllegalArgumentException("Input path is not a regular file: " + sanitizeForLog(raw));
        }
        if (!Files.isReadable(normalized)) {
            throw new IllegalArgumentException("Input file is not readable: " + sanitizeForLog(raw));
        }
        try {
            return normalized.toRealPath();
        } catch (IOException ex) {
            throw new IllegalArgumentException(
                    "Failed to canonicalize input file path: " + sanitizeForLog(ex.getMessage()), ex);
        }
    }

    public static Path validateAndPrepareOutputDir(Path outDir) {
        if (outDir == null) {
            throw new IllegalArgumentException("Output directory must not be null.");
        }
        String raw = outDir.toString();
        if (raw.indexOf('\0') >= 0 || raw.isBlank()) {
            throw new IllegalArgumentException("Invalid output directory path.");
        }
        Path normalized = outDir.toAbsolutePath().normalize();
        if (Files.exists(normalized) && !Files.isDirectory(normalized)) {
            throw new IllegalArgumentException("Output path exists and is not a directory: " + sanitizeForLog(raw));
        }
        try {
            Files.createDirectories(normalized);
            return normalized.toRealPath();
        } catch (AccessDeniedException ex) {
            throw new IllegalArgumentException(
                    "Permission denied writing reports to '" + sanitizeForLog(raw)
                            + "'. Ensure the directory is writable by the current user "
                            + "(on rootless Podman, add --userns=keep-id:uid=10001,gid=10001 and mount with :Z on SELinux hosts).",
                    ex);
        } catch (IOException ex) {
            throw new IllegalArgumentException(
                    "Failed to prepare output directory '" + sanitizeForLog(raw) + "': " + sanitizeForLog(ex.getMessage()),
                    ex);
        }
    }

    public static Path safeReportFile(Path canonicalOutDir, ReportFormat format) {
        Path resolved = canonicalOutDir.resolve(format.fileName()).normalize();
        if (!resolved.startsWith(canonicalOutDir)) {
            throw new IllegalArgumentException("Resolved report path escapes output directory.");
        }
        if (Files.isSymbolicLink(resolved)) {
            throw new IllegalArgumentException("Refusing to overwrite symlinked report path: "
                    + sanitizeForLog(resolved.toString()));
        }
        return resolved;
    }

    public static String extractMediaType(Optional<String> contentTypeHeader) {
        if (contentTypeHeader == null || contentTypeHeader.isEmpty()) {
            return "";
        }
        String raw = contentTypeHeader.get().trim();
        if (raw.isEmpty()) {
            return "";
        }
        int semi = raw.indexOf(';');
        String mediaType = (semi >= 0 ? raw.substring(0, semi) : raw).trim().toLowerCase(Locale.ROOT);
        return mediaType;
    }

    public static boolean isTextContentType(Optional<String> contentTypeHeader) {
        String mediaType = extractMediaType(contentTypeHeader);
        if (mediaType.isEmpty()) {
            return false;
        }
        if (mediaType.startsWith("text/")) {
            return true;
        }
        return mediaType.equals("application/json")
                || mediaType.equals("application/xml")
                || mediaType.equals("application/xhtml+xml")
                || mediaType.equals("application/javascript")
                || mediaType.endsWith("+json")
                || mediaType.endsWith("+xml");
    }

    public static boolean isHtmlContentType(Optional<String> contentTypeHeader) {
        String mediaType = extractMediaType(contentTypeHeader);
        return "text/html".equals(mediaType) || "application/xhtml+xml".equals(mediaType);
    }

    public static Optional<String> extractCharset(Optional<String> contentTypeHeader) {
        if (contentTypeHeader == null || contentTypeHeader.isEmpty()) {
            return Optional.empty();
        }
        String raw = contentTypeHeader.get();
        if (raw.length() > 512) {
            raw = raw.substring(0, 512);
        }
        Matcher matcher = CHARSET_PATTERN.matcher(raw);
        if (!matcher.find()) {
            return Optional.empty();
        }
        String value = matcher.group(1) != null ? matcher.group(1) : matcher.group(2);
        if (value == null || value.isBlank()) {
            return Optional.empty();
        }
        return Optional.of(value.trim());
    }
}
