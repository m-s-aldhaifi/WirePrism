package com.wireprism.config;

import java.net.IDN;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.UnknownHostException;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;

/**
 * Strict URL normalization, allowlist matching, and anti-SSRF IP validation guard.
 *
 * <p>Note: Default JDK {@code HttpClient} performs its own internal DNS resolution after this
 * pre-flight check, leaving a theoretical DNS-rebinding TOCTOU window outside custom SocketFactory
 * control. This limitation is documented honestly in the README.
 */
public final class ScopeValidator {
    private static final int MAX_HOSTNAME_LENGTH = 253;
    private static final int MAX_IPV6_LENGTH = 45;

    @FunctionalInterface
    public interface HostResolver {
        InetAddress[] resolve(String host) throws UnknownHostException;
    }

    public record AllowedHost(String normalizedHost, Integer port) {
        public AllowedHost {
            Objects.requireNonNull(normalizedHost, "normalizedHost must not be null");
            if (port != null && (port < 1 || port > 65535)) {
                throw new IllegalArgumentException("Allowlist port out of range (1-65535): " + port);
            }
        }

        public boolean matches(String host, int effectivePort) {
            return normalizedHost.equals(host) && (port == null || port == effectivePort);
        }

        @Override
        public String toString() {
            String hostDisplay = normalizedHost.contains(":") ? "[" + normalizedHost + "]" : normalizedHost;
            return port == null ? hostDisplay : hostDisplay + ":" + port;
        }
    }

    private final Set<AllowedHost> allowedHosts;
    private final boolean allowPrivateIps;
    private final HostResolver hostResolver;

    public ScopeValidator(Collection<String> rawAllowHosts, boolean allowPrivateIps) {
        this(rawAllowHosts, allowPrivateIps, InetAddress::getAllByName);
    }

    public ScopeValidator(Collection<String> rawAllowHosts, boolean allowPrivateIps, HostResolver hostResolver) {
        Objects.requireNonNull(hostResolver, "hostResolver must not be null");
        Set<AllowedHost> parsed = parseAllowHosts(rawAllowHosts);
        if (parsed.isEmpty()) {
            throw new IllegalArgumentException("At least one --allow-host entry is required.");
        }
        this.allowedHosts = Collections.unmodifiableSet(parsed);
        this.allowPrivateIps = allowPrivateIps;
        this.hostResolver = hostResolver;
    }

    public Set<AllowedHost> allowedHosts() {
        return allowedHosts;
    }

    public boolean allowPrivateIps() {
        return allowPrivateIps;
    }

    /**
     * Parses repeatable or comma-separated {@code --allow-host} entries.
     */
    public static Set<AllowedHost> parseAllowHosts(Collection<String> rawEntries) {
        if (rawEntries == null || rawEntries.isEmpty()) {
            return Set.of();
        }
        Set<AllowedHost> result = new LinkedHashSet<>();
        for (String entry : rawEntries) {
            if (entry == null) {
                continue;
            }
            for (String token : entry.split(",", -1)) {
                String trimmed = token.trim();
                if (trimmed.isEmpty()) {
                    throw new IllegalArgumentException("Empty entry in --allow-host list.");
                }
                result.add(parseAllowedHost(trimmed));
            }
        }
        return result;
    }

    private static AllowedHost parseAllowedHost(String raw) {
        if (Sanitizer.containsControlChars(raw) || containsWhitespaceOrSpace(raw)) {
            throw new IllegalArgumentException("Invalid whitespace or control character in --allow-host: "
                    + Sanitizer.sanitizeForLog(raw));
        }
        if (raw.contains("*") || raw.contains("@") || raw.contains("/") || raw.contains("?")
                || raw.contains("#") || raw.contains("\\") || raw.contains("%")) {
            throw new IllegalArgumentException(
                    "Invalid --allow-host entry '" + Sanitizer.sanitizeForLog(raw)
                            + "'. Specify an exact host or host:port without wildcards, userinfo, backslashes, percent-escapes, or paths.");
        }

        String hostPart;
        Integer portPart = null;

        if (raw.startsWith("[")) {
            int closeIdx = raw.indexOf(']');
            if (closeIdx <= 1) {
                throw new IllegalArgumentException("Malformed IPv6 host in --allow-host: " + Sanitizer.sanitizeForLog(raw));
            }
            hostPart = raw.substring(1, closeIdx);
            if (!hostPart.contains(":")) {
                throw new IllegalArgumentException("Bracketed host in --allow-host must be an IPv6 literal: "
                        + Sanitizer.sanitizeForLog(raw));
            }
            String remainder = raw.substring(closeIdx + 1);
            if (!remainder.isEmpty()) {
                if (!remainder.startsWith(":")) {
                    throw new IllegalArgumentException("Malformed port suffix in --allow-host: " + Sanitizer.sanitizeForLog(raw));
                }
                portPart = parsePort(remainder.substring(1), raw);
            }
        } else {
            int firstColon = raw.indexOf(':');
            int lastColon = raw.lastIndexOf(':');
            if (firstColon >= 0 && firstColon == lastColon) {
                hostPart = raw.substring(0, firstColon);
                portPart = parsePort(raw.substring(firstColon + 1), raw);
            } else {
                // Either hostname/IPv4 without port, or bare IPv6 literal.
                hostPart = raw;
            }
        }

        String normalized = normalizeHost(hostPart);
        return new AllowedHost(normalized, portPart);
    }

    private static int parsePort(String portStr, String rawContext) {
        if (portStr.isEmpty() || !portStr.chars().allMatch(c -> c >= '0' && c <= '9')) {
            throw new IllegalArgumentException("Invalid port in --allow-host: " + Sanitizer.sanitizeForLog(rawContext));
        }
        try {
            int port = Integer.parseInt(portStr);
            if (port < 1 || port > 65535) {
                throw new IllegalArgumentException("Port out of range (1-65535) in --allow-host: "
                        + Sanitizer.sanitizeForLog(rawContext));
            }
            return port;
        } catch (NumberFormatException ex) {
            throw new IllegalArgumentException("Port out of range in --allow-host: "
                    + Sanitizer.sanitizeForLog(rawContext), ex);
        }
    }

    /**
     * Parses and strictly normalizes a target or redirect URL without performing DNS resolution.
     */
    public static URI normalizeAndValidateUri(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank()) {
            throw new ScopeViolationException("URL must not be blank.");
        }
        String trimmed = rawUrl.trim();
        if (Sanitizer.containsControlChars(trimmed)) {
            throw new ScopeViolationException("URL contains forbidden control characters.");
        }
        if (trimmed.contains("\\")) {
            throw new ScopeViolationException("URL contains forbidden backslash character: " + Sanitizer.sanitizeUrl(trimmed));
        }
        if (containsWhitespaceOrSpace(trimmed)) {
            throw new ScopeViolationException("URL contains unencoded whitespace: " + Sanitizer.sanitizeUrl(trimmed));
        }

        String preCheckAuthority = sliceRawAuthority(trimmed);
        if (preCheckAuthority != null) {
            if (preCheckAuthority.indexOf('@') >= 0) {
                throw new ScopeViolationException("URLs containing userinfo (user:pass@host) are rejected for parser safety.");
            }
            if (preCheckAuthority.indexOf('%') >= 0) {
                throw new ScopeViolationException("URL authority containing percent-encoding is rejected for parser safety.");
            }
            rejectEmptyTrailingPort(preCheckAuthority);
        }

        URI parsed;
        try {
            parsed = new URI(trimmed);
        } catch (URISyntaxException ex) {
            throw new ScopeViolationException("Malformed URL: " + Sanitizer.sanitizeUrl(trimmed), ex);
        }

        String scheme = parsed.getScheme();
        if (scheme == null) {
            throw new ScopeViolationException("URL is missing scheme (http or https): " + Sanitizer.sanitizeUrl(trimmed));
        }
        String lowerScheme = scheme.toLowerCase(Locale.ROOT);
        if (!"http".equals(lowerScheme) && !"https".equals(lowerScheme)) {
            throw new ScopeViolationException(
                    "Disallowed URL scheme '" + Sanitizer.sanitizeForLog(lowerScheme)
                            + "'. Only http and https are permitted.");
        }

        if (parsed.getRawUserInfo() != null) {
            throw new ScopeViolationException("URLs containing userinfo (user:pass@host) are rejected for parser safety.");
        }

        ParsedAuthority authority = extractAuthority(parsed);
        if (authority.host() == null || authority.host().isBlank()) {
            throw new ScopeViolationException("URL is missing a valid host: " + Sanitizer.sanitizeUrl(trimmed));
        }
        String normalizedHost = normalizeHost(authority.host());

        int port = authority.port();
        if (port != -1 && (port < 1 || port > 65535)) {
            throw new ScopeViolationException("URL port out of range (1-65535): " + port);
        }
        int effectivePort = effectivePort(lowerScheme, port);
        int defaultPort = defaultPort(lowerScheme);
        int uriPort = (effectivePort == defaultPort) ? -1 : effectivePort;

        String rawPath = parsed.getRawPath();
        String normalizedPath = (rawPath == null || rawPath.isEmpty()) ? "/" : rawPath;
        String rawQuery = parsed.getRawQuery();

        String uriHost = normalizedHost.contains(":") ? "[" + normalizedHost + "]" : normalizedHost;
        StringBuilder rebuilt = new StringBuilder();
        rebuilt.append(lowerScheme).append("://").append(uriHost);
        if (uriPort != -1) {
            rebuilt.append(':').append(uriPort);
        }
        rebuilt.append(normalizedPath);
        if (rawQuery != null && !rawQuery.isEmpty()) {
            rebuilt.append('?').append(rawQuery);
        }

        try {
            URI normalized = new URI(rebuilt.toString());
            if (normalized.getRawUserInfo() != null) {
                throw new ScopeViolationException("Normalized URL unexpectedly contains userinfo; rejecting.");
            }
            ParsedAuthority normalizedAuth = extractAuthority(normalized);
            if (normalizedAuth.host() == null || normalizedAuth.host().isBlank()) {
                throw new ScopeViolationException("Normalized URL is missing a valid host; rejecting.");
            }
            return normalized;
        } catch (URISyntaxException ex) {
            throw new ScopeViolationException("Failed to normalize URL: " + Sanitizer.sanitizeUrl(trimmed), ex);
        }
    }

    /**
     * Checks allowlist scope membership without DNS resolution (used during pre-flight config loading).
     */
    public void validateAllowlist(URI normalizedUri) {
        String scheme = normalizedUri.getScheme() == null ? "" : normalizedUri.getScheme().toLowerCase(Locale.ROOT);
        if (!"http".equals(scheme) && !"https".equals(scheme)) {
            throw new ScopeViolationException("Disallowed URL scheme: " + Sanitizer.sanitizeForLog(scheme));
        }
        if (normalizedUri.getRawUserInfo() != null) {
            throw new ScopeViolationException("URLs containing userinfo are forbidden.");
        }
        String rawHost = extractHost(normalizedUri);
        if (rawHost == null || rawHost.isBlank()) {
            throw new ScopeViolationException("URL is missing a valid host.");
        }
        String host = normalizeHost(rawHost);
        int port = effectivePort(scheme, normalizedUri.getPort());
        boolean matched = false;
        for (AllowedHost allowed : allowedHosts) {
            if (allowed.matches(host, port)) {
                matched = true;
                break;
            }
        }
        if (!matched) {
            throw new ScopeViolationException(
                    "Host '" + formatHostPort(host, port) + "' is not in --allow-host allowlist ("
                            + allowedHosts + ").");
        }
    }

    /**
     * Performs full scheme, allowlist, port, and DNS/private-IP verification before sending a request
     * or following a redirect hop.
     */
    public URI validateScopeAndResolve(URI candidate) {
        URI normalized = normalizeAndValidateUri(candidate.toString());
        validateAllowlist(normalized);

        String host = normalizeHost(extractHost(normalized));
        InetAddress[] addresses;
        try {
            addresses = hostResolver.resolve(host);
        } catch (UnknownHostException ex) {
            throw new ScopeViolationException("Unable to resolve host '" + Sanitizer.sanitizeForLog(host) + "'.", ex);
        }

        if (addresses == null || addresses.length == 0) {
            throw new ScopeViolationException("Host '" + Sanitizer.sanitizeForLog(host) + "' resolved to no addresses.");
        }

        if (!allowPrivateIps) {
            for (InetAddress address : addresses) {
                if (isBlockedAddress(address)) {
                    throw new ScopeViolationException(
                            "Blocked non-public IP address resolved for host '" + Sanitizer.sanitizeForLog(host)
                                    + "'. Pass --allow-private-ips only for authorized local/staging targets.");
                }
            }
        }
        return normalized;
    }

    /**
     * Returns {@code true} for loopback, RFC1918 private, link-local (incl. cloud metadata),
     * multicast, unspecified, RFC6598 shared, and IPv6 unique-local/site-local addresses.
     */
    public static boolean isBlockedAddress(InetAddress address) {
        if (address == null) {
            return true;
        }
        if (address.isAnyLocalAddress()
                || address.isLoopbackAddress()
                || address.isLinkLocalAddress()
                || address.isSiteLocalAddress()
                || address.isMulticastAddress()) {
            return true;
        }

        byte[] raw = address.getAddress();
        if (address instanceof Inet4Address && raw.length == 4) {
            return isBlockedIpv4Bytes(raw, 0);
        }
        if (address instanceof Inet6Address && raw.length == 16) {
            int b0 = raw[0] & 0xFF;
            int b1 = raw[1] & 0xFF;
            int b2 = raw[2] & 0xFF;
            int b3 = raw[3] & 0xFF;
            int b4 = raw[4] & 0xFF;
            int b5 = raw[5] & 0xFF;
            // IPv6 Unique Local Address (fc00::/7)
            if ((b0 & 0xFE) == 0xFC) {
                return true;
            }
            // Discard-only prefix (100::/64)
            if (b0 == 0x01 && b1 == 0x00 && b2 == 0 && b3 == 0 && b4 == 0 && b5 == 0 && raw[6] == 0 && raw[7] == 0) {
                return true;
            }
            // NAT64 well-known prefix (64:ff9b::/96) and local-use prefix (64:ff9b:1::/48)
            if (b0 == 0x00 && b1 == 0x64 && b2 == 0xFF && b3 == 0x9B) {
                boolean localUse = (b4 == 0x00 && b5 == 0x01);
                boolean wellKnown = (b4 == 0 && b5 == 0 && raw[6] == 0 && raw[7] == 0
                        && raw[8] == 0 && raw[9] == 0 && raw[10] == 0 && raw[11] == 0);
                if (localUse || wellKnown) {
                    return true;
                }
            }
            // Teredo (2001:0000::/32) and Documentation (2001:db8::/32)
            if (b0 == 0x20 && b1 == 0x01 && ((b2 == 0x00 && b3 == 0x00) || (b2 == 0x0D && b3 == 0xB8))) {
                return true;
            }
            // 6to4 (2002::/16)
            if (b0 == 0x20 && b1 == 0x02) {
                return true;
            }
            // First 10 bytes zero covers both IPv4-compatible (::/96) and IPv4-mapped (::ffff:0:0/96)
            boolean firstTenZero = true;
            for (int i = 0; i < 10; i++) {
                if (raw[i] != 0) {
                    firstTenZero = false;
                    break;
                }
            }
            if (firstTenZero) {
                if (raw[10] == 0 && raw[11] == 0) {
                    // Deprecated IPv4-compatible IPv6 (::/96)
                    return true;
                }
                if ((raw[10] & 0xFF) == 0xFF && (raw[11] & 0xFF) == 0xFF) {
                    return isBlockedIpv4Bytes(raw, 12);
                }
            }
        }
        return false;
    }

    private static boolean isBlockedIpv4Bytes(byte[] raw, int offset) {
        int b0 = raw[offset] & 0xFF;
        int b1 = raw[offset + 1] & 0xFF;
        int b2 = raw[offset + 2] & 0xFF;
        // 0.0.0.0/8 "this network"
        if (b0 == 0) {
            return true;
        }
        // 10.0.0.0/8
        if (b0 == 10) {
            return true;
        }
        // 100.64.0.0/10 carrier-grade NAT / shared space (RFC 6598)
        if (b0 == 100 && (b1 >= 64 && b1 <= 127)) {
            return true;
        }
        // 127.0.0.0/8 loopback
        if (b0 == 127) {
            return true;
        }
        // 169.254.0.0/16 link-local incl. 169.254.169.254 metadata
        if (b0 == 169 && b1 == 254) {
            return true;
        }
        // 172.16.0.0/12
        if (b0 == 172 && (b1 >= 16 && b1 <= 31)) {
            return true;
        }
        // 192.0.0.0/24 IETF protocol assignments & 192.0.2.0/24 TEST-NET-1
        if (b0 == 192 && b1 == 0 && (b2 == 0 || b2 == 2)) {
            return true;
        }
        // 192.168.0.0/16
        if (b0 == 192 && b1 == 168) {
            return true;
        }
        // 198.18.0.0/15 benchmarking
        if (b0 == 198 && (b1 == 18 || b1 == 19)) {
            return true;
        }
        // 198.51.100.0/24 TEST-NET-2
        if (b0 == 198 && b1 == 51 && b2 == 100) {
            return true;
        }
        // 203.0.113.0/24 TEST-NET-3
        if (b0 == 203 && b1 == 0 && b2 == 113) {
            return true;
        }
        // 224.0.0.0/4 multicast and 240.0.0.0/4 reserved
        return b0 >= 224;
    }

    public static String normalizeHost(String rawHost) {
        if (rawHost == null || rawHost.isBlank()) {
            throw new ScopeViolationException("Host must not be blank.");
        }
        if (Sanitizer.containsControlChars(rawHost) || containsWhitespaceOrSpace(rawHost)) {
            throw new ScopeViolationException("Host contains forbidden whitespace or control characters.");
        }
        String host = rawHost.trim();
        if (host.startsWith("[") || host.endsWith("]")) {
            if (!(host.startsWith("[") && host.endsWith("]") && host.length() > 2)) {
                throw new ScopeViolationException("Malformed bracketed host: " + Sanitizer.sanitizeForLog(host));
            }
            host = host.substring(1, host.length() - 1);
            if (!host.contains(":")) {
                throw new ScopeViolationException("Bracketed host must be an IPv6 literal: " + Sanitizer.sanitizeForLog(host));
            }
        }
        if (host.indexOf('%') >= 0 || host.indexOf('\\') >= 0) {
            throw new ScopeViolationException("Host contains forbidden character: " + Sanitizer.sanitizeForLog(host));
        }
        if (host.contains(":")) {
            if (host.endsWith(".")) {
                throw new ScopeViolationException("IPv6 literal must not end with a trailing dot: "
                        + Sanitizer.sanitizeForLog(host));
            }
            // IPv6 literal: validate and canonicalize per RFC 5952 without DNS lookups or IDN.toASCII.
            return canonicalizeIpv6(host.toLowerCase(Locale.ROOT));
        }
        // Strip trailing root dots (e.g. example.com.)
        while (host.endsWith(".")) {
            host = host.substring(0, host.length() - 1);
        }
        if (host.isEmpty()) {
            throw new ScopeViolationException("Host must not be blank after normalization.");
        }
        if (host.length() > MAX_HOSTNAME_LENGTH) {
            throw new ScopeViolationException("Host exceeds maximum length (" + MAX_HOSTNAME_LENGTH + "): "
                    + Sanitizer.sanitizeForLog(host));
        }
        try {
            String ascii = IDN.toASCII(host, IDN.USE_STD3_ASCII_RULES);
            while (ascii.endsWith(".")) {
                ascii = ascii.substring(0, ascii.length() - 1);
            }
            if (ascii.isEmpty()) {
                throw new ScopeViolationException("Host normalized to empty string.");
            }
            String lower = ascii.toLowerCase(Locale.ROOT);
            if (lower.length() > MAX_HOSTNAME_LENGTH) {
                throw new ScopeViolationException("Host exceeds maximum length after IDN normalization ("
                        + MAX_HOSTNAME_LENGTH + "): " + Sanitizer.sanitizeForLog(host));
            }
            for (int i = 0; i < lower.length(); i++) {
                char c = lower.charAt(i);
                boolean ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-';
                if (!ok) {
                    throw new ScopeViolationException("Host contains invalid hostname character after IDN normalization: "
                            + Sanitizer.sanitizeForLog(host));
                }
            }
            return lower;
        } catch (IllegalArgumentException ex) {
            throw new ScopeViolationException("Invalid internationalized domain name: " + Sanitizer.sanitizeForLog(host), ex);
        }
    }

    private static String canonicalizeIpv6(String lower) {
        if (lower.length() > MAX_IPV6_LENGTH) {
            throw new ScopeViolationException("Invalid IPv6 literal (too long): " + Sanitizer.sanitizeForLog(lower));
        }
        if (!lower.chars().allMatch(c ->
                (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || c == ':' || c == '.')) {
            throw new ScopeViolationException("Invalid IPv6 literal: " + Sanitizer.sanitizeForLog(lower));
        }
        int doubleColon = lower.indexOf("::");
        if (doubleColon >= 0 && lower.indexOf("::", doubleColon + 2) >= 0) {
            throw new ScopeViolationException("Invalid IPv6 literal (multiple '::'): " + Sanitizer.sanitizeForLog(lower));
        }
        int[] left = doubleColon >= 0 ? parseIpv6Side(lower.substring(0, doubleColon), false, lower)
                : parseIpv6Side(lower, true, lower);
        int[] right = doubleColon >= 0 ? parseIpv6Side(lower.substring(doubleColon + 2), true, lower)
                : new int[0];

        int[] groups = new int[8];
        if (doubleColon >= 0) {
            if (left.length + right.length >= 8) {
                throw new ScopeViolationException("Invalid IPv6 literal (too many groups): " + Sanitizer.sanitizeForLog(lower));
            }
            System.arraycopy(left, 0, groups, 0, left.length);
            System.arraycopy(right, 0, groups, 8 - right.length, right.length);
        } else {
            if (left.length != 8) {
                throw new ScopeViolationException("Invalid IPv6 literal (expected 8 groups): " + Sanitizer.sanitizeForLog(lower));
            }
            System.arraycopy(left, 0, groups, 0, 8);
        }

        // Format per RFC 5952: compress the longest run of >= 2 zero hextets (leftmost wins ties).
        int bestStart = -1;
        int bestLen = 0;
        int curStart = -1;
        int curLen = 0;
        for (int i = 0; i < 8; i++) {
            if (groups[i] == 0) {
                if (curStart < 0) {
                    curStart = i;
                    curLen = 1;
                } else {
                    curLen++;
                }
                if (curLen > bestLen) {
                    bestStart = curStart;
                    bestLen = curLen;
                }
            } else {
                curStart = -1;
                curLen = 0;
            }
        }
        if (bestLen < 2) {
            bestStart = -1;
        }
        StringBuilder out = new StringBuilder(39);
        for (int i = 0; i < 8; i++) {
            if (i == bestStart) {
                out.append("::");
                i += bestLen - 1;
                continue;
            }
            if (i > 0 && out.charAt(out.length() - 1) != ':') {
                out.append(':');
            }
            out.append(Integer.toHexString(groups[i]));
        }
        return out.toString();
    }

    private static int[] parseIpv6Side(String side, boolean allowIpv4Tail, String original) {
        if (side.isEmpty()) {
            return new int[0];
        }
        String[] parts = side.split(":", -1);
        int capacity = parts.length + 1;
        int[] out = new int[capacity];
        int count = 0;
        for (int i = 0; i < parts.length; i++) {
            String part = parts[i];
            if (part.isEmpty()) {
                throw new ScopeViolationException("Invalid IPv6 literal: " + Sanitizer.sanitizeForLog(original));
            }
            if (part.indexOf('.') >= 0) {
                if (!allowIpv4Tail || i != parts.length - 1) {
                    throw new ScopeViolationException("Invalid embedded IPv4 in IPv6 literal: " + Sanitizer.sanitizeForLog(original));
                }
                String[] octets = part.split("\\.", -1);
                if (octets.length != 4) {
                    throw new ScopeViolationException("Invalid embedded IPv4 in IPv6 literal: " + Sanitizer.sanitizeForLog(original));
                }
                int[] b = new int[4];
                for (int j = 0; j < 4; j++) {
                    if (octets[j].isEmpty() || octets[j].length() > 3
                            || (octets[j].length() > 1 && octets[j].startsWith("0"))
                            || !octets[j].chars().allMatch(c -> c >= '0' && c <= '9')) {
                        throw new ScopeViolationException("Invalid embedded IPv4 octet: " + Sanitizer.sanitizeForLog(original));
                    }
                    b[j] = Integer.parseInt(octets[j]);
                    if (b[j] > 255) {
                        throw new ScopeViolationException("Invalid embedded IPv4 octet: " + Sanitizer.sanitizeForLog(original));
                    }
                }
                out[count++] = (b[0] << 8) | b[1];
                out[count++] = (b[2] << 8) | b[3];
            } else {
                if (part.length() > 4) {
                    throw new ScopeViolationException("Invalid IPv6 group: " + Sanitizer.sanitizeForLog(original));
                }
                out[count++] = Integer.parseInt(part, 16);
            }
        }
        int[] trimmed = new int[count];
        System.arraycopy(out, 0, trimmed, 0, count);
        return trimmed;
    }

    private static ParsedAuthority extractAuthority(URI uri) {
        String host = uri.getHost();
        if (host != null) {
            return new ParsedAuthority(host, uri.getPort());
        }
        String rawAuthority = uri.getRawAuthority();
        if (rawAuthority == null || rawAuthority.isBlank()) {
            return new ParsedAuthority(null, -1);
        }
        if (rawAuthority.startsWith("[")) {
            int close = rawAuthority.indexOf(']');
            if (close <= 1) {
                throw new ScopeViolationException("Malformed IPv6 authority: " + Sanitizer.sanitizeForLog(rawAuthority));
            }
            String ipv6 = rawAuthority.substring(1, close);
            String remainder = rawAuthority.substring(close + 1);
            if (remainder.isEmpty()) {
                return new ParsedAuthority(ipv6, -1);
            }
            if (!remainder.startsWith(":")) {
                throw new ScopeViolationException("Malformed port in authority: " + Sanitizer.sanitizeForLog(rawAuthority));
            }
            return new ParsedAuthority(ipv6, parseAuthorityPort(remainder.substring(1), rawAuthority));
        }
        int firstColon = rawAuthority.indexOf(':');
        int lastColon = rawAuthority.lastIndexOf(':');
        if (firstColon >= 0 && firstColon == lastColon) {
            String hostPart = rawAuthority.substring(0, firstColon);
            int port = parseAuthorityPort(rawAuthority.substring(firstColon + 1), rawAuthority);
            return new ParsedAuthority(hostPart, port);
        }
        if (firstColon >= 0) {
            throw new ScopeViolationException("Malformed authority: " + Sanitizer.sanitizeForLog(rawAuthority));
        }
        return new ParsedAuthority(rawAuthority, -1);
    }

    private static int parseAuthorityPort(String portStr, String rawAuthority) {
        if (portStr.isEmpty() || !portStr.chars().allMatch(c -> c >= '0' && c <= '9')) {
            throw new ScopeViolationException("Invalid URL port in authority: " + Sanitizer.sanitizeForLog(rawAuthority));
        }
        try {
            int port = Integer.parseInt(portStr);
            if (port < 1 || port > 65535) {
                throw new ScopeViolationException("URL port out of range (1-65535): " + port);
            }
            return port;
        } catch (NumberFormatException ex) {
            throw new ScopeViolationException("URL port out of range: " + Sanitizer.sanitizeForLog(rawAuthority), ex);
        }
    }

    private static String extractHost(URI uri) {
        return extractAuthority(uri).host();
    }

    private record ParsedAuthority(String host, int port) {
    }

    private static String sliceRawAuthority(String rawUrl) {
        int schemeEnd = rawUrl.indexOf("://");
        if (schemeEnd < 0) {
            return null;
        }
        int start = schemeEnd + 3;
        int end = rawUrl.length();
        for (int i = start; i < rawUrl.length(); i++) {
            char c = rawUrl.charAt(i);
            if (c == '/' || c == '?' || c == '#') {
                end = i;
                break;
            }
        }
        return rawUrl.substring(start, end);
    }

    private static void rejectEmptyTrailingPort(String rawAuthority) {
        if (rawAuthority.startsWith("[")) {
            int close = rawAuthority.indexOf(']');
            if (close > 1 && close + 1 < rawAuthority.length() && rawAuthority.substring(close + 1).equals(":")) {
                throw new ScopeViolationException("URL contains empty trailing port in authority: "
                        + Sanitizer.sanitizeForLog(rawAuthority));
            }
        } else if (rawAuthority.endsWith(":")) {
            throw new ScopeViolationException("URL contains empty trailing port in authority: "
                    + Sanitizer.sanitizeForLog(rawAuthority));
        }
    }

    private static boolean containsWhitespaceOrSpace(String value) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (Character.isWhitespace(c) || Character.isSpaceChar(c)) {
                return true;
            }
        }
        return false;
    }

    private static int defaultPort(String lowerScheme) {
        return "https".equals(lowerScheme) ? 443 : 80;
    }

    private static int effectivePort(String lowerScheme, int uriPort) {
        return uriPort == -1 ? defaultPort(lowerScheme) : uriPort;
    }

    private static String formatHostPort(String normalizedHost, int port) {
        String h = normalizedHost.contains(":") ? "[" + normalizedHost + "]" : normalizedHost;
        return h + ":" + port;
    }
}
