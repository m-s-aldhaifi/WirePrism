# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `1.2.x` | Yes |
| `< 1.2.0` | No (upgrade to `1.2.x`) |

## Reporting a Vulnerability

Please report security vulnerabilities **privately** — do **not** open a public GitHub issue or pull request containing exploit details, credentials, cookies, `Authorization` headers, or sensitive private scan reports.

Use **GitHub Private Vulnerability Reporting** on this repository:

1. Go to the repository's **Security** tab.
2. Select **Report a vulnerability**.
3. Provide the affected WirePrism version, environment (OS, Java version, CLI / Web UI / container), reproduction steps, and sanitized proof of impact.

This project is maintained independently on a best-effort basis. Reports will be acknowledged and triaged as promptly as practical without guaranteeing fixed enterprise SLA windows.

## Scope & Passive-Only Guarantee

WirePrism is a **strictly defensive, passive-only** HTTP/HTTPS security and policy auditor (`PASSIVE_ONLY`):

- Sends only single baseline `GET` or `HEAD` requests per endpoint (plus optional bounded, strictly passive crawling via `--crawl`).
- Zero active exploit payloads, fuzzing, brute-forcing, credential stuffing, or state-changing requests.
- Zero telemetry, zero analytics beacons, zero remote font/CDN calls, and zero outbound report uploads.

### Core Self-Hardening Invariants

- Fail-closed host allowlisting and anti-SSRF DNS/IP filtering in `ScopeValidator`, with `Redirect.NEVER` manual hop re-validation, loop detection, `https -> http` downgrade blocking, and cross-origin/port sensitive header stripping.
- Strict TLS 1.2/1.3 certificate and hostname verification (no `--insecure` flag); optional additive `--ca-cert`.
- `Accept-Encoding: identity`, binary body skipping, bounded streaming reads, end-to-end per-hop deadlines, and linear/bounded regex scanning (ReDoS resilience).
- Secret redaction for sensitive headers, query parameters, and labelled body error snippets (best-effort heuristic), plus ANSI/C0/C1/bidi/illegal-XML stripping.
- Offline CSP-locked HTML reports (`th:text` only), XXE-hardened XHTML PDF rendering with a deny-all `FSUriResolver`, and atomic owner-only `0600` report writes (`NOFOLLOW_LINKS`, symlink refusal).
- Hardened loopback-only Web UI (`127.0.0.1`) enforcing strict `Host` checks, constant-time 256-bit `X-WirePrism-Token` auth, `Origin`/`Sec-Fetch-Site`/`Content-Type` CSRF checks, strict CSP without `'unsafe-inline'`, zero DOM XSS sinks, bounded bodies, single concurrent scan semaphore, and UUID-validated run paths.

### Known Residual Limits (Out of Scope Unless Bypassing Documented Guarantees)

- JDK `HttpClient` performs its own internal DNS resolution after WirePrism's pre-flight resolution (theoretical DNS-rebinding TOCTOU window).
- Best-effort credential redaction in `SqlInjectionScanner` cannot detect arbitrary unlabelled secrets.
- WirePrism does not execute JavaScript, so client-side SPA routes are not rendered.

## Supply-Chain Controls

- **Dependabot:** Weekly automated update checks for Maven (minor/patch grouped), Docker, and GitHub Actions (`.github/dependabot.yml`).
- **Pinned Builds:** `Dockerfile` base images are pinned to verified multi-arch OCI manifest-list `@sha256:` digests; all GitHub Actions in `.github/workflows/` are pinned to 40-char commit SHAs with `persist-credentials: false` and least-privilege `permissions:`.
- **Container Release Gate:** `.github/workflows/ghcr.yml` scans the built `linux/amd64` candidate image with a directly downloaded, SHA-256 checksum-verified `Trivy v0.77.0` binary (`--scanners vuln,secret`, `CRITICAL,HIGH`, `--ignore-unfixed`, `--exit-code 1`) before pushing multi-arch `linux/amd64,linux/arm64` images with `provenance: mode=max` and `sbom: true`.
- **Future Hardening (Planned):** Keyless `cosign` image/release signing and Maven-level CycloneDX SBOM generation are planned for a future release (not yet enabled in `v1.2.1`).
