package com.wireprism.config;

/**
 * Thrown when a URL violates WirePrism's scheme, allowlist, port, parser, or private-IP policies.
 */
public final class ScopeViolationException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    public ScopeViolationException(String message) {
        super(message);
    }

    public ScopeViolationException(String message, Throwable cause) {
        super(message, cause);
    }
}
