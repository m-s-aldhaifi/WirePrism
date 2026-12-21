# Changelog

All notable changes to WirePrism are documented here based strictly on verified code, tests, and
documentation in this repository. Dates are omitted where no prior git tag/commit history exists.

## [1.2.1] — Public-Release Readiness & Maintenance

### Added
- Supply-chain pinning: multi-arch OCI manifest-list `@sha256:` digests in `Dockerfile` (eliminating registry short-name prompts and enabling reproducible builds) and 40-char commit SHA pinning with `persist-credentials: false` across `.github/workflows/ci.yml` and `.github/workflows/ghcr.yml`.
- Automated dependency updates via `.github/dependabot.yml` (weekly Maven minor/patch grouped, Docker, GitHub Actions).
- Trivy `CRITICAL,HIGH` vulnerability gate (`ignore-unfixed: true`, `exit-code: '1'`) prior to multi-arch GHCR publishing with `provenance: mode=max` and `sbom: true`.
- Friendly `AccessDeniedException` error handling when report output directories are non-writable (including rootless Podman `--userns=keep-id:uid=10001,gid=10001` and SELinux `:Z` guidance), preserving exit code `1` and atomic `0600` writes.
- Legal, governance, and community standards: `LICENSE` (`Apache-2.0`), `THIRD_PARTY_NOTICES.md` (exact bundled runtime dependency inventory including `openhtmltopdf` `LGPL-2.1-or-later`), `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `.gitattributes`, and `.github/` issue & PR templates.
- Unified shield + optical prism brand identity: `assets/wireprism-icon.svg`, `assets/wireprism-logo.png`, `assets/wireprism-social-preview.png`, bundled `/favicon.svg` served by the hardened loopback Web UI (`WebUiSecurityTest` verified), and inline SVG emblems in the Web UI and CSP-locked HTML report.
- Hardened `.gitignore` (explicitly ignoring `reports/`, `reports-*/`, `targets.txt`, `ANTIGRAVITY.md`, `.env*`, and local keys/certs while keeping `assets/` tracked) and `.dockerignore` parity.
- Flagship engineering-grade `README.md` with accurate CLI reference, architecture flow, 8-module matrix, security invariants, Podman/Docker examples, CI/CD snippets, and honest limitations.

### Note
- Core `v1.2.1` detection behavior, module IDs, CLI flags, JSON schema (`schemaVersion: "1.1"`), exit codes (`0`/`1`/`2`), passive-only mode, and landscape PDF layout remain unchanged.

## [1.2.0] — Signal Accuracy, Secret-Safe Headers & Baseline Diffing

*(Verified from CI smoke checks, templates, and source code.)*

- Multi-`Server` header managed-hosting detection including `Hostinger CDN (hcdn)`.
- Double-submit CSRF cookie awareness (`CK-NO-HTTPONLY-CSRF` as `INFO`) while keeping session/auth cookies `LOW`.
- Broad CSP scheme/wildcard detection (`XSS-DEF-CSP-BROAD-SCHEME`).
- RFC 9110 `Via` protocol prefix stripping so HTTP protocol versions (`1.1`, `2.0`, `HTTP/1.1`) are not misclassified as software versions.
- Mutable third-party script (`gtag/js`, `gtm.js`, `analytics.js`, `connect.facebook.net`) and UA-variant stylesheet (`fonts.googleapis.com`) SRI remediation notes.
- Secret-safe `--header-env NAME=ENV_VAR` and YAML `headerEnv` runtime lookup (never echoed or logged).
- CI/CD regression diffing via `--baseline <path>` (`newCount`, `existingCount`, `resolvedCount`, `targetSetChanged`, SARIF `baselineState`, and gating `--fail-on` on `NEW` findings only).
- Auth-gate detection (`authGateDetected`, `authGateUrl`) and single-page JS app shell detection (`jsShellDetected`).
- Web UI refinements: collapsible `Advanced Options` (`threads` `1–64`), `4×2` modules grid, server-derived `hostingContexts`, YAML `ignoredFields` warning notice, bounded `32 MiB` downloads, and shell-safe POSIX-quoted `Equivalent CLI Command` preview.

## [1.1.1] — Report Readability & Hosting Context

*(Verified from `README.md`, `ReportContextSupport.java`, and PDF/HTML templates.)*

- Single top-level `Detected Hosting Context` callout box in HTML and PDF reports (JSON and SARIF retain full self-contained remediation text).
- Deduplicated affected URL lists in PDF (`All N scanned targets` or first 8 URLs) and collapsed uniform lists in HTML.
- 2-row crawl statistics grid and landscape A4 `Scanned Targets` table (`271mm`) with compact `Passed Checks` tokens and legend.

## [1.1.0] — Subcommands, Bounded Passive Crawl, JSON v1.1 & Local Web UI

*(Verified from `README.md`, `WirePrismCli.java`, `SiteCrawler.java`, `JsonReportGenerator.java`, and `WirePrismWebUiServer.java`.)*

- Ergonomic subcommands (`scan`, `init`, `ui`, `modules`, `completion`) with auto-pinned literal scope on explicit CLI `scan` URLs while preserving fail-closed legacy root flags.
- Hardened YAML config loader (`wireprism.yaml`, SnakeYAML `LoaderOptions`, `64 KiB` cap).
- Bounded strictly passive BFS crawler (`--crawl`: `robots.txt`, XXE-proof `sitemap.xml`, linear HTML link extraction, safety/asset/query-cap/scope guards, `identicalBodyClusters`).
- Compact deduplicated JSON report schema (`schemaVersion: "1.1"`, `groupedFindings[]`, `crawlStats`, top-level disclaimers).
- Hardened loopback-only local Web UI (`127.0.0.1:8787`, strict `Host`, 256-bit fragment token, CSRF guards, strict CSP without `'unsafe-inline'`, zero DOM XSS sinks).
- Passive TLS handshake auditor (`tls`) and passive HTML hygiene auditor (`html-hygiene`), bringing total passive modules to 8.
- Linux no-sudo installer (`scripts/install.sh`), portable launcher (`bin/wireprism`), and manual page (`man/wireprism.1`).

## [1.0.0] — Initial Passive CLI Foundation

*(Referenced via backward-compatibility notes in `README.md`, `WirePrismCli.java`, and `man/wireprism.1`.)*

- Root-level CLI flags (`--target`, `--allow-host`, `--list-modules`, `--help`, `--version`) requiring explicit `--allow-host`.
- Single-request passive HTTP auditing with `HTML`, `PDF`, `JSON`, and `SARIF 2.1.0` reports and deterministic `0`/`1`/`2` exit codes.
