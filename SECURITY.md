# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| `1.0.x` | Yes       |
| `< 1.0` | No        |

## Security Architecture & Trust Boundaries

RepoForge executes untrusted repository code inside ephemeral sandboxes. Its defense-in-depth boundaries are:

1. **Signed Manifest Supply Chain:** Every manifest in `registry/manifests/*.toml` requires a valid detached Ed25519 signature (`.toml.sig`) verified against `registry/signing-key.pub` and a 40-character pinned `commit_sha`.
2. **Egress & Spend Proxy (`EgressBudgetProxy`):** All sandboxed network traffic routes through a loopback HTTP/HTTPS `CONNECT` proxy enforcing `declared_egress_domains` and hard USD spend caps.
3. **Localhost UI Middleware:** The Axum server binds strictly to `127.0.0.1`, blocks DNS rebinding via `Host` validation, enforces CSRF checks (`Origin`/`Sec-Fetch-Site`) on mutating routes, and sets `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer`.
4. **Process & Filesystem Isolation:** Sandboxes run with `env_clear()`, isolated `HOME`/`XDG_*`/language caches, bounded timeouts with process-group `SIGKILL`, and graceful `Ctrl-C`/`SIGTERM` teardown.

## Reporting a Vulnerability

Do not open public issues for security vulnerabilities. Report privately via GitHub Security Advisories (`Security -> Advisories -> Report a vulnerability`) with:

- Affected crate and `file:line` coordinates.
- Minimal reproduction steps or proof-of-concept test.
- Observed impact and suggested remediation, if known.
