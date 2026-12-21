<div align="center">
  <img src="./assets/wireprism-logo.png" alt="WirePrism shield and optical prism emblem" width="120" />
  <h1>WirePrism v1.2.1</h1>
  <p><strong>Strictly passive, offline single-JAR Web Security &amp; Policy Auditor for CI/CD and production</strong></p>
  <p>
    <code>PASSIVE_ONLY</code> &nbsp;&middot;&nbsp;
    <code>JDK 21</code> &nbsp;&middot;&nbsp;
    <code>8 Modules</code> &nbsp;&middot;&nbsp;
    <code>HTML / PDF / JSON v1.1 / SARIF 2.1.0</code> &nbsp;&middot;&nbsp;
    <code>Apache-2.0</code>
  </p>
</div>

---

Like an optical prism dispersing light without altering its source, **WirePrism** sends **one baseline `GET` or `HEAD` request per endpoint** (with optional bounded, strictly passive crawling via `--crawl`), passes each immutable response across eight passive audit modules, and emits hardened offline reports with deterministic CI/CD exit codes.

| What WirePrism Is | What WirePrism Is Not |
| :--- | :--- |
| A defensive HTTP/HTTPS security header, cookie, CORS, TLS, HTML hygiene, and error-disclosure auditor | Not an active vulnerability scanner, exploit framework, or penetration testing suite |
| Safe for production baselines, staging gates, and CI/CD regression checks (single `GET`/`HEAD`, polite rate limit) | Sends **zero** attack payloads, SQLi/XSS probes, fuzzing inputs, dirbusting, form submissions, or state-changing methods |
| Offline-first single shaded JAR (`target/wireprism.jar`) with zero external CDNs, fonts, or telemetry | Not a headless browser (does **not** execute JavaScript or render client-side SPA routes) |
| Honest posture estimator with platform-aware guidance and transparent residual limits | Not a substitute for manual security review, SAST/DAST, or authorized penetration testing |

---

## Architecture Flow

```text
Target URL(s) / wireprism.yaml / --targets-file / --header-env
                              |
                              v
         ScopeValidator & Anti-SSRF (fail-closed allowlist)
   (exact host[:port], DNS/IP filtering, Redirect.NEVER manual hops)
                              |
                              v
   JDK 21 HttpClient (TLS 1.2/1.3, 1 GET/HEAD, Accept-Encoding: identity)
         (bounded body read, binary skip, end-to-end deadline)
                              |
                              v
         Immutable HttpResponse  -->  optional SiteCrawler (--crawl)
                              |
                              v
         8 Offline Passive Modules (shared response, zero extra requests)
    headers | cookies | cors | info-leak | sqli-passive | xss-defense | tls | html-hygiene
                              |
                              v
   Sanitizer, Redaction, SHA-256 Fingerprints, GroupedFindings & CVSS v3.1
                              |
                              v
   Atomic 0600 Reports (HTML / PDF / JSON v1.1 / SARIF 2.1.0) + --baseline Gate
                       Exit codes: 0 | 1 | 2
```

---

## Passive Audit Modules (All 8)

All modules execute strictly offline against the shared immutable `HttpResponse`.

| Module ID | Auditor Class | Core Checks | Key Rule IDs | Severity Range | Noise-Control Highlights |
| :--- | :--- | :--- | :--- | :---: | :--- |
| `headers` | `SecurityHeadersAuditor` | HSTS (HTTPS only), enforcing vs `Report-Only` vs `<meta>` CSP, `X-Content-Type-Options: nosniff`, clickjacking (`frame-ancestors` / `X-Frame-Options`), `Referrer-Policy` & `<meta name="referrer">`, `Permissions-Policy`, `COOP`/`COEP`/`CORP`, sensitive `Cache-Control: no-store`. | `HDR-HSTS-*`, `HDR-CSP-*`, `HDR-XCTO-*`, `HDR-CLICKJACKING-MISSING`, `HDR-XFO-OBSOLETE`, `HDR-REFERRER-*`, `HDR-PERMISSIONS-POLICY-MISSING`, `HDR-COOP/COEP/CORP-MISSING`, `HDR-CACHE-SENSITIVE-NOSTORE` | `INFO`–`MEDIUM` | `<meta>` CSP is not falsely counted as framing protection; static vs dynamic CSP guidance; managed-hosting hints (`GitHub Pages`, `Vercel`, `Netlify`, etc.). |
| `cookies` | `CookieSecurityAuditor` | `Set-Cookie` attributes (`HttpOnly`, `Secure`, `SameSite`, `SameSite=None` without `Secure`, invalid `SameSite`, broad parent `Domain`) and RFC 6265bis `__Secure-` / `__Host-` prefix contracts. | `CK-NO-HTTPONLY`, `CK-NO-HTTPONLY-CSRF`, `CK-NO-SECURE`, `CK-NO-SAMESITE`, `CK-SAMESITE-NONE-INSECURE`, `CK-INVALID-SAMESITE`, `CK-PREFIX-*`, `CK-INSECURE-ORIGIN-SECURE-COOKIE`, `CK-BROAD-DOMAIN` | `INFO`–`MEDIUM` | Double-submit CSRF cookie awareness (`CK-NO-HTTPONLY-CSRF` as `INFO`) while keeping session/auth cookies `LOW`; discards cookie **values** completely (names only). |
| `cors` | `CorsPolicyAuditor` | `Access-Control-Allow-Origin`, `Access-Control-Allow-Credentials`, and `Vary: Origin` cache hygiene. | `CORS-WILDCARD-CREDENTIALS`, `CORS-NULL-CREDENTIALS`, `CORS-MISSING-VARY-ORIGIN`, `CORS-WILDCARD-PUBLIC` | `INFO`–`HIGH` | Standalone `ACAO: *` without credentials is classified strictly as `INFO` (`CORS-WILDCARD-PUBLIC`). |
| `info-leak` | `ServerInfoDisclosureAuditor` (+ `PassiveLeakScanner`) | Version/banner disclosures in `Server`, `X-Powered-By`, `X-AspNet-Version`, `X-AspNetMvc-Version`, `X-Generator`, `X-Runtime`, `Via`, `X-Redirect-By`; bounded body checks for PHP/Java/Python/Node.js/.NET stack traces, HTML comment secret markers, and RFC 1918 IPv4 candidates. | `INFO-SERVER-VERSION`, `INFO-TECH-BANNER`, `INFO-STACK-TRACE`, `INFO-HTML-COMMENT-SECRET`, `INFO-INTERNAL-IP` | `INFO`–`MEDIUM` | RFC 9110 `Via` protocol-prefix stripping (`1.1`, `2.0`, `HTTP/1.1` not mistaken for versions); multi-`Server` `hcdn` notes; SVG/CSS/version masking; HTML comment secrets always `[REDACTED]`. |
| `sqli-passive` | `SqlInjectionScanner` | **Passive database error-disclosure auditor only.** Zero SQLi payloads. Linear regex scan of bounded text responses for unhandled DB error signatures (`CWE-209`). | `SQLI-PASSIVE-JDBC_SQLEXCEPTION`, `SQLI-PASSIVE-ORACLE_ORA_ERROR`, `SQLI-PASSIVE-MYSQL_SYNTAX_ERROR`, `SQLI-PASSIVE-POSTGRES_*`, `SQLI-PASSIVE-SQLITE_EXCEPTION`, `SQLI-PASSIVE-PHP_PDO_EXCEPTION`, `SQLI-PASSIVE-SQLSTATE_CODE`, `SQLI-PASSIVE-MSSQL_*` | `MEDIUM` | Matches indicate error disclosure only — **never** claimed as proven SQLi exploitability; best-effort credential redaction around snippets. |
| `xss-defense` | `XssScanner` | **Passive XSS defense-in-depth auditor only.** Zero XSS payloads. Checks `text/html` and `application/xhtml+xml` for explicit `charset` and enforcing CSP Level 3 script directives (`<meta>` fallback if header absent). | `XSS-DEF-MISSING-CHARSET`, `XSS-DEF-CSP-LEGACY-UNSAFE-INLINE`, `XSS-DEF-CSP-UNSAFE-INLINE`, `XSS-DEF-CSP-UNSAFE-EVAL`, `XSS-DEF-CSP-WILDCARD-SCRIPT`, `XSS-DEF-CSP-BROAD-SCHEME`, `XSS-DEF-CSP-DATA-SCRIPT`, `XSS-DEF-CSP-HTTP-SCRIPT` | `INFO`–`MEDIUM` | HTML/XHTML-only charset check (JSON is UTF-8 per RFC 8259); nonce/hash/`'strict-dynamic'` false-positive prevention (`'unsafe-inline'` downgraded to `INFO` when paired with nonce/hash). |
| `tls` | `TlsPostureAuditor` | Inspects negotiated HTTPS handshake metadata (`protocol`, `cipherSuite`, leaf cert expiry & signature algorithm) and HSTS preload-directive readiness. Zero extra sockets. | `TLS-LEGACY-PROTOCOL`, `TLS-CERT-EXPIRED`, `TLS-CERT-EXPIRING-SOON`, `TLS-WEAK-CIPHER`, `TLS-WEAK-CERT-SIG`, `TLS-HSTS-PRELOAD-HINT` | `INFO`–`HIGH` | Skipped cleanly on plaintext `http://`; notes preload eligibility without making external preload-list calls. |
| `html-hygiene` | `HtmlHygieneAuditor` | Single-pass linear scan of non-truncated HTML for mixed content on HTTPS pages, missing SRI on cross-origin scripts/stylesheets, and `target="_blank"` missing `rel="noopener"`. | `HTML-MIXED-CONTENT-ACTIVE`, `HTML-MIXED-CONTENT-PASSIVE`, `HTML-SRI-MISSING-SCRIPT`, `HTML-SRI-MISSING-STYLE`, `HTML-TABNABBING-NOOPENER` | `INFO`–`MEDIUM` | Skips truncated/non-identity bodies; mutable script (`gtag/js`, `gtm.js`, `analytics.js`, `connect.facebook.net`) and UA-variant CSS (`fonts.googleapis.com`) SRI remediation notes; capped at 5 findings per rule. |

---

## Built-In Security & Privacy Invariants

- **Anti-SSRF & Fail-Closed Scope:** `ScopeValidator` enforces exact normalized `host[:port]` allowlists, rejects userinfo/backslashes/wildcards/IDN parser tricks, blocks non-public IPs by default (loopback, RFC 1918, link-local/cloud metadata, multicast, unspecified, CGNAT, IPv6 ULA, IPv4-mapped IPv6), follows redirects manually (`Redirect.NEVER`) with full hop re-validation and loop detection, and blocks `https -> http` downgrades.
- **Strict TLS 1.2/1.3:** Certificate and hostname verification are never disabled (no `--insecure` flag). Additive `--ca-cert` appends internal PKI roots without weakening system trust anchors.
- **Header & Secret Hygiene:** Sensitive request headers (`Authorization`, `Cookie`, `X-Api-Key`, etc.) are stripped on cross-origin/port redirects and never logged. `--header-env NAME=ENV_VAR` reads secrets at runtime without echoing values into logs, errors, or reports. Sensitive query params (`token`, `api_key`, `password`, `jwt`, `code`, `sig`, etc.) and labelled error-snippet credentials are redacted.
- **Zero-CDN Offline Output:** HTML, PDF, and the local Web UI load zero external scripts, stylesheets, fonts, or images.
- **XXE-Safe PDF & CSP-Locked HTML:** PDF rendering parses strict XML (`TemplateMode.XML`) with DTD/XXE/external entities disabled and a deny-all `FSUriResolver` blocking `http`/`https`/`file`/`ftp` callbacks. HTML reports use `th:text` exclusively under `default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none';`.
- **Linear, Bounded Processing:** Sends `Accept-Encoding: identity`, skips binary responses, caps body reads (`--max-body-kb`), enforces end-to-end per-hop timeouts, and uses bounded linear regex/tag parsers against ReDoS.
- **Atomic `0600` Report Writes:** Reports use fixed filenames (`wireprism-report.*`), reject symlinks, write atomically via temp file + move, and apply owner-only `0600` POSIX permissions. Non-writable output directories return a crisp actionable permission error (exit `1`) with no `.tmp` filename leak.
- **Hardened Loopback Web UI (`wireprism ui`):** Binds strictly to `127.0.0.1`, validates `Host` (anti-DNS-rebinding), authenticates `/api/*` via a 256-bit `SecureRandom` fragment token (`X-WirePrism-Token`, constant-time check), enforces `Origin`/`Sec-Fetch-Site`/`Content-Type` CSRF guards, uses strict CSP without `'unsafe-inline'` (`img-src 'self'`, no `data:`), has zero DOM XSS sinks (`textContent` only), caps request bodies (`16 KiB` scan / `73,728 B` YAML envelope) and report downloads (`32 MiB`), runs one scan at a time (`Semaphore(1)`), and validates UUID run paths.

---

## Installation Options

### 1. Local Build & Linux User Install (No `sudo`)

Requires **JDK 21+** and **Maven 3.9+**.

```bash
# Build, run Maven Enforcer, compile (-Xlint:all), execute unit tests, and shade JAR
mvn -B clean verify

# Install launcher, JAR, and man page under ~/.local (default prefix)
bash scripts/install.sh --java /path/to/jdk-21/bin/java

# Verify installation, manual page, and shell completion
wireprism --version
man wireprism                         # or: man -l ~/.local/share/man/man1/wireprism.1
source <(wireprism completion bash)   # or: source <(wireprism completion zsh)
```

To uninstall: `bash scripts/install.sh --uninstall` (pass `--prefix <dir>` if installed elsewhere).

### 2. Rootless Podman (Verified Hardened Flags)

The multi-stage `Dockerfile` pins both base images (`docker.io/library/maven:3.9-eclipse-temurin-21` and `docker.io/library/eclipse-temurin:21-jre-alpine`) to multi-arch OCI manifest-list `@sha256:` digests and runs as non-root UID/GID `10001:10001`.

```bash
# Build locally (zero short-name prompts)
podman build -t wireprism:1.2.1 .

# Run hardened, rootless, read-only scan (:Z relabels mount for SELinux hosts)
mkdir -p ./reports
podman run --rm \
  --userns=keep-id:uid=10001,gid=10001 \
  --read-only --tmpfs /tmp \
  --cap-drop=ALL --security-opt=no-new-privileges \
  -v "$(pwd)/reports:/out:Z" \
  wireprism:1.2.1 scan https://example.com -f html,pdf,json -o /out
```

> **Tip:** Without `--userns=keep-id:uid=10001,gid=10001` on rootless Podman, WirePrism exits cleanly with `1` and prints exact permission remediation guidance naming the target directory.

### 3. Docker & Pre-Built GHCR Image

```bash
# Build locally with Docker
docker build -t wireprism:1.2.1 .
mkdir -p ./reports
docker run --rm --read-only --tmpfs /tmp --cap-drop=ALL --security-opt=no-new-privileges \
  -v "$(pwd)/reports:/out" \
  wireprism:1.2.1 scan https://example.com -f html,pdf,json,sarif -o /out

# Pull pre-built multi-arch image from GHCR (replace m-s-aldhaifi with the GitHub owner/org)
podman run --rm \
  --userns=keep-id:uid=10001,gid=10001 \
  --read-only --tmpfs /tmp \
  --cap-drop=ALL --security-opt=no-new-privileges \
  -v "$(pwd)/reports:/out:Z" \
  ghcr.io/m-s-aldhaifi/wireprism:1.2.1 scan https://example.com -f html,pdf,json,sarif -o /out
```

> **GHCR Visibility Note:** GitHub creates newly published container packages as **Private** by default. After publishing a release tag (`v*`), toggle visibility once under **Packages -> wireprism -> Package settings -> Change visibility -> Public** to enable unauthenticated pulls.

### 4. Direct Single-JAR Execution

```bash
java -jar target/wireprism.jar scan https://example.com/ -f html,json -o ./reports
```

---

## Quickstart & Real-World Recipes

```bash
# Single target (auto-pins exact literal host[:port]; external redirects disabled)
wireprism scan https://example.com/

# Bounded strictly passive crawl (robots.txt, sitemap.xml, HTML links; 100 ms polite default)
wireprism scan https://example.com/ --crawl --max-pages 50 -f html,pdf,json,sarif -o ./reports

# Secret-safe authenticated scan (value never appears in shell history, logs, or reports)
read -rsp "Bearer token: " API_TOKEN && echo
export WIREPRISM_AUTH="Bearer ${API_TOKEN}"
unset API_TOKEN
wireprism scan https://app.example.com/ --header-env Authorization=WIREPRISM_AUTH -f json,sarif -o ./reports
unset WIREPRISM_AUTH

# CI/CD baseline regression gate (exit 0 if unchanged, exit 2 only on NEW findings >= medium)
wireprism scan https://example.com/ --baseline ./prev/wireprism-report.json -f json,sarif -o ./reports --fail-on medium

# Authorized local dev server (permits loopback/RFC 1918 IPs)
wireprism scan http://127.0.0.1:8080/ --local --crawl --verbose --fail-on none

# Internal corporate PKI / private CA certificate (TLS verification stays enabled)
wireprism scan https://internal.example.com/ --allow-host internal.example.com --ca-cert ./corp-ca.pem

# Target list file (ALWAYS fail-closed: requires explicit --allow-host or YAML allowHosts)
wireprism scan --targets-file ./targets.txt --allow-host app.example.com --allow-host api.example.com -f html,json
```

### Annotated `wireprism.yaml` (`wireprism init`)

Configuration files are **never** auto-loaded from the current directory — pass `-c / --config` explicitly (max `64 KiB`, strict SnakeYAML `LoaderOptions`, duplicate-key & unknown-property rejection). Precedence: **CLI flags > YAML config > defaults**.

```yaml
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
modules: all         # or: [headers, cookies, cors, info-leak, sqli-passive, xss-defense, tls, html-hygiene]
crawl:
  enabled: false
  maxPages: 25       # 1..200
  maxDepth: 2        # 0..5
  timeoutSec: 60     # 5..300
  respectRobots: true
threads: 4           # 1..64
virtualThreads: false
rateLimitMs: 0       # 0..60000 (100 ms polite default when crawl.enabled=true and omitted)
timeoutSec: 10       # 1..120
maxRedirects: 3      # 0..5
maxBodyKb: 2048      # 64..10240
formats: [html, json]
out: ./reports
baseline: null       # optional path to previous wireprism-report.json
failOn: high         # critical | high | medium | low | info | none
quiet: false
verbose: false
```

### Local Web UI (`wireprism ui --open`)

```bash
wireprism ui --open
# Optional custom port / report directory:
wireprism ui --port 8787 --out ./reports/ui --open
```

Open the printed `http://127.0.0.1:<port>/#token=<256-bit-token>` URL. Scans initiated in the UI save per-run artifacts to `reports/ui/<uuid>/` (`0600` files, `0700` dirs, max `10` recent runs retained in memory). **Note:** Report download buttons appear under **Scan Results** only **after** running a scan during the active UI session (pre-existing directories on disk are intentionally not served).

---

## Complete CLI Reference

### Subcommands

| Command | Description |
| :--- | :--- |
| `wireprism scan [URL...]` | Primary passive scan command. Auto-pins exact literal `host[:port]` when explicit positional/`-t` URLs are passed without `--targets-file`, `--allow-host`, or YAML `allowHosts`. |
| `wireprism init [PATH] [--force]` | Write commented starter `wireprism.yaml` (default `./wireprism.yaml`). Refuses overwrite without `--force` and always refuses symlinks. |
| `wireprism ui [--port N] [--open] [-o DIR]` | Launch hardened loopback-only Web UI (`127.0.0.1`, default port `8787`, range `1024..65535` or `0`; default `-o ./reports/ui`). |
| `wireprism modules` | List all 8 passive audit modules and their honest scope. |
| `wireprism completion [bash\|zsh]` | Generate Picocli `AutoComplete` shell tab-completion script. |

Legacy `v1.0.0` root-level flags (`java -jar wireprism.jar --target ... --allow-host ...`, `--list-modules`, `--help`, `--version`) remain supported and strictly fail-closed (requiring `--allow-host` or YAML `allowHosts`).

### Scan Options

| Flag | Default | Description |
| :--- | :--- | :--- |
| `-t, --target <url>` | — | Target HTTP/HTTPS URL (repeatable). |
| `--targets-file <path>` | — | File with one URL per line (`#` comments; max `1 MiB` / `1000` lines). Requires `--allow-host`. |
| `--allow-host <host[:port]>` | *(required on legacy / targets-file)* | Permitted exact host or `host:port` (repeatable or comma-separated). |
| `--include-www` | `false` | Opt-in: also permit exact `www.<host>` sibling for public DNS names (never IPs or `localhost`). |
| `--local`, `--allow-private-ips` | `false` | Permit loopback, RFC 1918, link-local, metadata, multicast, and IPv6 ULA/site-local IPs. |
| `--crawl` | `false` | Enable bounded passive BFS crawling (`robots.txt`, XXE-safe `sitemap.xml`, HTML links). Incompatible with `--method HEAD`. |
| `--max-pages <int>` | `25` | Maximum crawled pages (`1..200`). |
| `--max-depth <int>` | `2` | Maximum BFS link depth (`0..5`). |
| `--crawl-timeout-sec <int>` | `60` | Global monotonic crawl wall-clock deadline (`5..300`; returns partial results with `timedOut: true`). |
| `--ignore-robots` | `false` | Ignore `robots.txt` `Disallow:` rules (authorized owned sites only). |
| `-f, --format <list>` | `html,json` | Comma-separated output formats: `html`, `pdf`, `json`, `sarif`. |
| `-o, --out <dir>` | `./reports` | Output directory for fixed `wireprism-report.*` artifacts (`0600`). |
| `--open` | `false` | Best-effort open of generated `wireprism-report.html` (or UI launch URL) in non-headless mode. |
| `--method <GET\|HEAD>` | `GET` | Strictly passive HTTP method. |
| `-H, --header "Name: Value"` | — | Custom printable US-ASCII header (repeatable; rejects CR/LF, case-insensitive duplicates, restricted headers, and non-`identity` `Accept-Encoding`). |
| `--header-env NAME=ENV_VAR` | — | Load header value from POSIX env var at runtime (repeatable; never logged/echoed; fails closed if missing/empty/invalid). |
| `--ca-cert <path>` | — | Optional PEM/X.509 CA certificate appended to system trust anchors. |
| `--threads <int>` | `4` | Worker threads / max in-flight requests (`1..64`). |
| `--virtual-threads` | `false` | Use Java 21 virtual threads bounded by `--threads` semaphore. |
| `--rate-limit-ms <long>` | `0` (`100` w/ `--crawl`) | Minimum monotonic interval between request starts in ms (`0..60000`). |
| `--timeout-sec <int>` | `10` | Connect and per-hop end-to-end deadline in seconds (`1..120`). |
| `--max-redirects <int>` | `3` | Maximum manual scoped redirect hops (`0..5`). |
| `--max-body-kb <int>` | `2048` | Bounded text response body cap in KiB (`64..10240`). |
| `-c, --config <path>` | — | Explicit path to hardened `wireprism.yaml` (max `64 KiB`). |
| `-m, --modules <list\|all>` | `all` | Comma-separated module IDs or `all`. |
| `--baseline <path>` | — | Previous WirePrism JSON report (max `16 MiB`, symlinks rejected); `--fail-on` gates only `NEW` findings. |
| `--fail-on <level>` | `high` | Threshold for exit code `2`: `critical`, `high`, `medium`, `low`, `info`, or `none`. |
| `--quiet` / `--verbose` | `false` | Suppress non-error output or print sanitized progress & skip-scope samples (mutually exclusive). |
| `-h, --help` / `-V, --version` | — | Show help or JAR manifest version. |

### Exit Codes

| Code | Meaning |
| :---: | :--- |
| `0` | Scan succeeded with at least one reachable target and no findings meeting/exceeding `--fail-on` (or `--fail-on none`), or utility command succeeded. |
| `1` | Config, YAML, scope, allowlist, input, permission, or runtime error — **or all targets failed/were unreachable** (prevents false green builds). |
| `2` | Completed scan produced at least one finding (or `NEW` finding when `--baseline` is set) meeting/exceeding `--fail-on`. |

### Output Formats

| Format | Filename | Highlights |
| :--- | :--- | :--- |
| `html` | `wireprism-report.html` | Standalone offline dark-theme report with inline shield+prism SVG, strict CSP, `th:text` only, top-level `Detected Hosting Context`, grouped cards, collapsed uniform URL lists (`>15` targets), and crawl stats. |
| `pdf` | `wireprism-report.pdf` | XXE-hardened XHTML rendered offline with deny-all `FSUriResolver`; portrait findings/summary + A4 landscape (`271mm`) `Scanned Targets` table with compact `Passed Checks` tokens and legend. |
| `json` | `wireprism-report.json` | Compact deduplicated **`schemaVersion: "1.1"`**: single top-level `disclaimer` & `cvssDisclaimer`, `crawlStats` (incl. `skippedScopeSample`, `identicalBodyClusters`, `authGateDetected`, `jsShellDetected`), optional `baselineDiff`, `groupedFindings[]`, compact `targets[]` (incl. `tls` metadata on HTTPS), and flat `findings[]` for CI compatibility. |
| `sarif` | `wireprism-report.sarif` | **SARIF 2.1.0** for GitHub Code Scanning with generalized rule descriptors (no leaked instance values), `partialFingerprints.wireprismFingerprint/v1`, optional `baselineState` (`new`/`unchanged`), and `invocations[0].toolExecutionNotifications`. |

---

## CI/CD Integration Examples

### A. Scheduled / PR Passive Audit Uploading SARIF to GitHub Code Scanning

```yaml
name: WirePrism Passive Audit
on:
  schedule:
    - cron: '0 6 * * 1'
  workflow_dispatch:

permissions:
  contents: read
  security-events: write

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - name: Run WirePrism passive scan
        run: |
          mkdir -p reports
          docker run --rm \
            --read-only --tmpfs /tmp \
            --cap-drop=ALL --security-opt=no-new-privileges \
            -v "${{ github.workspace }}/reports:/out" \
            ghcr.io/m-s-aldhaifi/wireprism:1.2.1 \
            scan https://example.com/ --crawl --max-pages 25 \
            -f sarif,json -o /out --fail-on none

      - name: Upload SARIF to GitHub Code Scanning
        uses: github/codeql-action/upload-sarif@v3 # pin to 40-char SHA in production
        with:
          sarif_file: reports/wireprism-report.sarif
          category: wireprism-passive
```

### B. `--baseline` Regression Gate (Fail Only on New Findings)

```yaml
      - name: Gate on new Medium+ passive findings
        run: |
          mkdir -p reports
          docker run --rm \
            --read-only --tmpfs /tmp \
            --cap-drop=ALL --security-opt=no-new-privileges \
            -v "${{ github.workspace }}:/work:ro" \
            -v "${{ github.workspace }}/reports:/out" \
            ghcr.io/m-s-aldhaifi/wireprism:1.2.1 \
            scan https://example.com/ \
            --baseline /work/baseline/wireprism-report.json \
            -f json,sarif -o /out --fail-on medium
```

---

## Honest Methodology, Limitations & False-Positive Controls

- **No JavaScript Execution:** WirePrism never executes JS. When a single scanned HTML page exhibits JS app shell markers (with no auth gate or sitemap URLs and `<= 1` internal links), `crawlStats.jsShellDetected` is flagged with an honest notice.
- **Auth-Gate Stop:** When a narrow crawl lands on a login route, WirePrism stops honestly and sets `crawlStats.authGateDetected: true` with a sanitized `origin+path` (`authGateUrl`) — no brute-forcing or credential guessing.
- **Query-Variant vs. SPA Clustering:** When `>= 2` distinct URLs return an identical HTML body SHA-256 prefix, WirePrism distinguishes same-path query variants (likely client-side query handling) from distinct routes (possible SPA fallback) inside `identicalBodyClusters[]`.
- **Managed-Hosting Guidance:** Header checks automatically detect managed hosting/CDN platforms (`GitHub Pages`, `Vercel`, `Netlify`, `Cloudflare`, `AWS CloudFront`, `Fastly`, `Render`, `Fly.io`, and `Hostinger CDN (hcdn)` including multi-`Server` headers) and surface a single consolidated **Detected Hosting Context** box in HTML/PDF/UI (JSON/SARIF keep full self-contained remediation text).
- **Mutable Third-Party SRI Notes:** Missing-SRI findings on auto-updating scripts (`googletagmanager.com/gtag/js`, `googletagmanager.com/gtm.js`, `google-analytics.com/analytics.js`, `connect.facebook.net`) and User-Agent-variant CSS (`fonts.googleapis.com`) explain why static integrity hashes break and recommend CSP/self-hosting alternatives.
- **CVSS v3.1 Disclaimer:** Every score uses the official FIRST CVSS v3.1 calculator and exact decimal `Roundup`, labeled transparently as **Baseline Posture Estimate (reference indicator, not an exploitability verdict)**.
- **PDF Font Scope:** PDF reports use PDFBox Standard 14 fonts (`Helvetica`/`Courier`), covering Basic Latin/WinAnsi text only; non-Latin Unicode and emoji glyphs render as `#` unless a Unicode TTF font is bundled.
- **Residual DNS-Rebinding Window:** JDK `HttpClient` performs its own internal DNS lookup after WirePrism's pre-flight resolution (theoretical TOCTOU window).
- **Heuristic Body Redaction:** `SqlInjectionScanner` performs best-effort redaction of labelled credentials, URI userinfo, and `Bearer`/`Basic` tokens, and cannot catch arbitrary unlabelled secret strings.

---

## Authorized Use, Branding & Governance

- **Authorized Use Only:** Run WirePrism **only** against systems you own or have explicit written authorization to assess.
- **Branding Assets (`assets/`):**
  - `assets/wireprism-icon.svg` — unified shield + optical prism vector mark (also bundled at `src/main/resources/ui/favicon.svg` and inlined in the Web UI and HTML report).
  - `assets/wireprism-logo.png` — optimized `512×512` transparent RGBA emblem for README and GitHub avatars.
  - `assets/wireprism-social-preview.png` — `1280×640` banner ready to upload once under **Settings -> General -> Social preview**.
- **Passive-Domain Roadmap:** Planned `v1.2.2`–`v1.3` refinements include tighter landscape PDF vertical spacing, compacted same-host `Redirects` paths, non-breaking spaces in `TLS 1.3`/`TLS 1.2`, per-host total `Skip Scope` counts in PDF, richer `TLS` metadata (`cipherSuite`, `daysUntilExpiry`, `sigAlgName`) in HTML/PDF tables, proxy/edge notes on per-finding `Via` entries in JSON/SARIF, Maven CycloneDX SBOM generation, keyless `cosign` signing, and release `SHA256SUMS`.
- **Contributing:** See [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).
- **Security Reporting:** See [`SECURITY.md`](SECURITY.md) (GitHub Private Vulnerability Reporting).
- **Changelog:** See [`CHANGELOG.md`](CHANGELOG.md).
- **License:** WirePrism is released under the [**Apache License 2.0**](LICENSE).
- **Third-Party Notices:** See [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) — notably `target/wireprism.jar` bundles `io.github.openhtmltopdf:openhtmltopdf-core:1.2.8` and `openhtmltopdf-pdfbox:1.2.8` under **LGPL-2.1-or-later**, along with full source/relinking instructions.
