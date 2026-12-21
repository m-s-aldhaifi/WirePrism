package com.wireprism.modules;

import com.wireprism.config.Sanitizer;
import com.wireprism.model.HttpResponse;

import java.util.List;
import java.util.Locale;
import java.util.Optional;

/**
 * Strictly passive managed-hosting / CDN platform detector inspecting response headers only
 * (zero extra requests, linear matching) to provide honest, platform-appropriate remediation hints.
 */
public final class PlatformDetector {
    public static final String GITHUB_PAGES = "GitHub Pages";
    public static final String VERCEL = "Vercel";
    public static final String NETLIFY = "Netlify";
    public static final String CLOUDFLARE = "Cloudflare";
    public static final String AWS_CLOUDFRONT = "AWS CloudFront";
    public static final String FASTLY = "Fastly";
    public static final String RENDER = "Render";
    public static final String FLY_IO = "Fly.io";
    public static final String HCDN = "Hostinger CDN (hcdn)";

    private PlatformDetector() {
    }

    public static Optional<String> detect(HttpResponse response) {
        if (response == null) {
            return Optional.empty();
        }
        List<String> serverValues = response.headers("server").stream()
                .filter(v -> v != null && !v.isBlank())
                .map(v -> v.trim().toLowerCase(Locale.ROOT))
                .toList();

        // Edge/CDN headers checked first when a proxy fronts an origin host.
        if (hasNonBlankHeader(response, "cf-ray") || serverValues.contains("cloudflare")) {
            return Optional.of(CLOUDFLARE);
        }
        if (serverValues.contains("github.com") || hasNonBlankHeader(response, "x-github-request-id")) {
            return Optional.of(GITHUB_PAGES);
        }
        if (hasNonBlankHeader(response, "x-vercel-id") || serverValues.contains("vercel")) {
            return Optional.of(VERCEL);
        }
        if (hasNonBlankHeader(response, "x-nf-request-id") || serverValues.contains("netlify")) {
            return Optional.of(NETLIFY);
        }
        if (hasNonBlankHeader(response, "x-amz-cf-id") || hasNonBlankHeader(response, "x-amz-cf-pop")) {
            return Optional.of(AWS_CLOUDFRONT);
        }
        if (hasNonBlankHeader(response, "x-fastly-request-id") && hasFastlyCacheHeader(response)) {
            return Optional.of(FASTLY);
        }
        if (hasNonBlankHeader(response, "x-render-origin-server")) {
            return Optional.of(RENDER);
        }
        if (hasNonBlankHeader(response, "fly-request-id")) {
            return Optional.of(FLY_IO);
        }
        if (serverValues.stream().anyMatch(s -> "hcdn".equals(s) || s.startsWith("hcdn/"))) {
            return Optional.of(HCDN);
        }
        return Optional.empty();
    }

    /**
     * Single source of truth for managed-hosting callout guidance rendered across HTML, PDF, and Web UI.
     */
    public static String hostingGuidance(String platform) {
        if (platform == null || platform.isBlank()) {
            return "";
        }
        return headerRemediationHint(Optional.of(platform))
                .orElse("Response headers indicate traffic is served via " + platform
                        + ". Platform-managed Server banners without numeric versions typically cannot be stripped from origin code.");
    }

    public static Optional<String> headerRemediationHint(Optional<String> platformOpt) {
        if (platformOpt == null || platformOpt.isEmpty()) {
            return Optional.empty();
        }
        return switch (platformOpt.get()) {
            case GITHUB_PAGES -> Optional.of(
                    "Platform note (GitHub Pages): Custom HTTP security headers (CSP, X-Frame-Options, "
                            + "X-Content-Type-Options, HSTS, Permissions-Policy) cannot be configured natively on "
                            + "GitHub Pages. Place a reverse proxy/CDN (such as Cloudflare) in front to add custom "
                            + "headers, enable 'Enforce HTTPS' in repository settings, and use <meta> fallbacks where supported.");
            case VERCEL -> Optional.of(
                    "Platform note (Vercel): Custom response headers can be configured in vercel.json using the headers array.");
            case NETLIFY -> Optional.of(
                    "Platform note (Netlify): Custom response headers can be configured in _headers or netlify.toml.");
            default -> Optional.empty();
        };
    }

    public static Optional<String> bannerRemediationHint(
            Optional<String> platformOpt,
            String headerName,
            String headerValue
    ) {
        if (platformOpt == null || platformOpt.isEmpty() || !"server".equalsIgnoreCase(headerName)) {
            return Optional.empty();
        }
        String platform = platformOpt.get();
        String safeValue = Sanitizer.sanitizeEvidence(headerValue);
        if (HCDN.equals(platform)) {
            return Optional.of(
                    "Platform note (" + platform + "): '" + headerName + ": " + safeValue
                            + "' is a CDN/edge identifier without a numeric version (typically associated with "
                            + "Hostinger CDN) and typically cannot be stripped from application code alone "
                            + "(distinct from versioned origin banners such as Apache/2.4.x, nginx/1.x, or PHP/8.2.x). "
                            + "Custom security headers may still be configurable via the CDN/edge or reverse proxy.");
        }
        return Optional.of(
                "Platform note (" + platform + "): '" + headerName + ": " + safeValue
                        + "' is a standard CDN/hosting identifier without a numeric version and typically cannot "
                        + "be stripped directly from application code (distinct from self-hosted versioned banners "
                        + "such as Apache/2.4.x or nginx/1.x).");
    }

    private static boolean hasNonBlankHeader(HttpResponse response, String name) {
        return response.headers(name).stream().anyMatch(v -> v != null && !v.isBlank());
    }

    private static boolean hasFastlyCacheHeader(HttpResponse response) {
        return response.headers("x-served-by").stream()
                .anyMatch(v -> v != null && v.toLowerCase(Locale.ROOT).contains("cache-"));
    }
}
