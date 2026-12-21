## Summary

Describe the change and the motivation briefly.

## Verification Checklist

- [ ] `mvn -B clean verify` passes locally with `0` `-Xlint:all` compiler warnings (and shell/man checks if applicable).
- [ ] Strictly passive-only behavior preserved (`GET`/`HEAD` baseline only; zero active payloads or state-changing requests).
- [ ] No unnecessary new dependencies, external CDNs, bundled fonts, or telemetry added.
- [ ] No hardcoded `/home/` paths, usernames, email addresses, tokens, private targets, or raw secrets in tracked files.
- [ ] Sanitization, secret redaction, CSP/XXE guards, symlink refusal, and `0600` atomic writes remain intact.
- [ ] Documentation (`README.md`, `man/wireprism.1`, `CHANGELOG.md`) updated if flags, modules, or output formats changed.
- [ ] False-positive impact checked and covered by focused unit tests.
