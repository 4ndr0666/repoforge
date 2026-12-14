# RepoForge

[![CI](https://github.com/4ndr0666/repoforge/actions/workflows/ci.yml/badge.svg)](https://github.com/4ndr0666/repoforge/actions/workflows/ci.yml)
[![CodeQL](https://github.com/4ndr0666/repoforge/actions/workflows/codeql.yml/badge.svg)](https://github.com/4ndr0666/repoforge/actions/workflows/codeql.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-00e5ff.svg)](LICENSE)

Ephemeral, egress-governed repository verification harness and local try-workbench for curated, Ed25519-signed manifest drops.

## Quickstart

```sh
# 1. Build and run the full workspace test suite
cargo test --workspace

# 2. Verify a signed manifest from the CLI
cargo run -p repoforge-cli -- verify \
  --manifest registry/manifests/alibaba__page-agent.toml \
  --yes-accept-preflight

# 3. Launch the localhost workbench UI (127.0.0.1)
cargo run -p repoforge-cli -- serve
```

## Architecture

RepoForge is a 4-crate Rust workspace:

- `crates/core` — Ed25519 manifest signature verification (`registry/signing-key.pub`), fail-closed OS gating, `EgressBudgetProxy` (HTTP/HTTPS `CONNECT` domain allowlist + USD spend cap + lock-free byte telemetry), ephemeral `SandboxRun` (`env_clear()`, write-ahead journal, process-group `SIGKILL` timeouts, orphan GC), and deterministic 5-dimension `Scorecard` rubric.
- `crates/adapters` — 6 runtime adapters (`NodeEphemeral`, `UvPython`, `NativeGuarded`, `Container`, `AgentSkill`, `ReferenceOnly`), isolated toolchain environments (Cargo, Go, Python/uv, Node/pnpm/yarn, Zig), managed zero-pollution auto-bootstrappers (`uv`, `zig`, `go`, `yt-dlp`, `whisper`), shared bare Git object cache, and cross-OS native terminal launcher.
- `crates/ui` — Localhost-only Axum workbench (`crates/ui/src/web/index.html`) with DNS-rebinding & CSRF middleware, NDJSON streaming command execution, file manager, dependency guard, and HTML/JSON scorecard export.
- `crates/cli` — CLI entrypoint (`verify`, `brief`, `deps`, `serve`, `gc`).

## Curated Manifest Registry

`registry/manifests/` ships **23** pinned, Ed25519-signed manifests (`*.toml` + `*.toml.sig`) verified fail-closed against `registry/signing-key.pub` on every load. Arbitrary unverified repositories are intentionally locked out by design (`D11`).

## Security Model

- **Localhost isolation:** `localhost_security_middleware` rejects non-loopback `Host` headers and cross-site mutating requests (`Origin` / `Sec-Fetch-Site`) with `403 Forbidden`.
- **Egress & budget enforcement:** Every sandboxed command routes through `EgressBudgetProxy`; undeclared hosts return `403 Forbidden` and trigger `EGRESS_VIOLATION` (`Grade F`).
- **Clean teardown:** Tracked child and detached terminal PIDs are reaped on `DESTROY SESSION`, `Ctrl-C`/`SIGTERM`, or `gc`.

See [SECURITY.md](SECURITY.md) for reporting guidelines and [CONTRIBUTING.md](CONTRIBUTING.md) for development standards.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
