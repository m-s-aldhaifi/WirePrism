# Contributing to WirePrism

Thank you for helping improve WirePrism! Contributions should keep the tool strictly passive,
offline-capable, lightweight, and safe for CI/CD and production DevSecOps teams.

## Prerequisites

- **JDK 21+**
- **Maven 3.9+**
- Optional: **Podman** or **Docker** (for container smoke checks), **groff** (for `man/wireprism.1` linting)

## Build & Verify Locally

```bash
# Build, run Maven Enforcer, compile with -Xlint:all, run unit tests, and package shaded JAR
mvn -B clean verify

# Offline rebuild once dependencies are cached
mvn -B -o clean verify

# Shell & man page checks
bash -n bin/wireprism scripts/install.sh
groff -man -Tutf8 -ww -z man/wireprism.1
```

## Non-Negotiable Security & Quality Invariants

Every pull request **must** uphold these rules:

1. **Strictly passive-only:** Only `GET` and `HEAD` baseline requests. Never add active payloads, attack strings, fuzzing, dirbusting, form submissions, or state-changing requests.
2. **No new bloat, external CDNs, or telemetry:** Do not add unnecessary Maven dependencies, bundled fonts, JavaScript frameworks, remote font/CDN URLs, or outbound telemetry.
3. **ReDoS-safe parsing:** Avoid nested quantifiers and backtracking regexes; bound input lengths passed to scanners and prefer linear single-pass parsers.
4. **Sanitization & redaction:** Route untrusted headers, URLs, query parameters, error messages, and evidence through `Sanitizer` (`stripControlAndAnsi`, `sanitizeUrl`, `sanitizeEvidence`, `redactSecretsInText`). Never log or print raw secrets.
5. **Safe file I/O:** Keep report writes atomic with owner-only `0600` permissions (`ReportContextSupport.writeAtomically`), reject symlinks (`Sanitizer.safeReportFile` / `NOFOLLOW_LINKS`), and preserve `AccessDeniedException` error UX.
6. **Report & UI hardening:** HTML templates use `th:text` only (never `th:utext`) under strict CSP; PDF templates remain well-formed XHTML with XXE disabled and deny-all `FSUriResolver`; Web UI stays loopback-only with zero DOM XSS sinks and no `'unsafe-inline'`.
7. **No local leaks:** Never commit `/home/` paths, personal emails, usernames, tokens, `targets.txt`, `reports/`, `reports-*/`, or local config files.
8. **Real unit tests required:** New checks and fixes must include focused JUnit 5 tests covering edge cases, false-positive boundaries, and security invariants.

## Adding a Passive Audit Module

1. Implement `VulnerabilityModule` under `src/main/java/com/wireprism/modules/` operating strictly offline against the shared immutable `HttpResponse`.
2. Assign a clear kebab-case module ID, honest passive description, accurate FIRST CVSS v3.1 vector (`CvssV31Calculator`), and relevant CWE/reference URLs.
3. Register the module in `ModuleRegistry` and add generalized rule metadata in `SarifReportGenerator` (`CORE_RULE_DESCRIPTORS`) so SARIF rule descriptors never leak instance-specific data (e.g., cookie names or header values).
4. Add unit tests covering positive matches, negative/clean responses, and false-positive edge cases.
5. Update `README.md` and `man/wireprism.1` when flags, modules, or output fields change.

## Reporting False Positives

False-positive reports help tighten WirePrism's passive heuristics without sacrificing signal.
Use the **False Positive Report** issue template and include:

- Rule ID (e.g., `CK-NO-HTTPONLY-CSRF`, `XSS-DEF-CSP-BROAD-SCHEME`, `INFO-TECH-BANNER`)
- Sanitized response header or minimal HTML snippet (never paste cookies, tokens, `Authorization` headers, or sensitive private reports)
- Expected vs. actual severity/classification
- Hosting/CDN/framework context (e.g., GitHub Pages, Vercel, Cloudflare, Hostinger CDN `hcdn`)

## Pull Request Process

- Keep PRs focused on a single fix or feature; avoid unrelated refactors.
- Run `mvn -B clean verify` and confirm `0` compiler `-Xlint:all` warnings.
- Complete the checklist in `.github/PULL_REQUEST_TEMPLATE.md`.
- Note licensing compatibility (WirePrism is `Apache-2.0`; see [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)).
