# RepoForge

[![CI](https://github.com/4ndr0666/repoforge/actions/workflows/ci.yml/badge.svg)](https://github.com/4ndr0666/repoforge/actions/workflows/ci.yml)
[![CodeQL](https://github.com/4ndr0666/repoforge/actions/workflows/codeql.yml/badge.svg)](https://github.com/4ndr0666/repoforge/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/4ndr0666/repoforge/badge)](https://scorecard.dev/viewer/?uri=github.com/4ndr0666/repoforge)
[![Release](https://img.shields.io/github/v/release/4ndr0666/repoforge?color=00e5ff)](https://github.com/4ndr0666/repoforge/releases/tag/v1.0.4)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-00e5ff.svg)](LICENSE)

> I built RepoForge as a solution to a problem that [*The Next New Thing*](https://youtu.be/-6SHbxdXMRU) on YouTube doesn't know it has. The entire purpose of the show is to remove the feudality of knowledge that alienates so many novices. Whether from ignorance or intimidation, everyone deserves the empowerment of running open source. AI companies have capitalized on this fact and bridged the gap for regular people through harnesses. So too does *The Next New Thing* — this is that harness.

RepoForge is a **proxied, air-gapped, platform-agnostic Safety Layer** and local try-workbench for running curated, Ed25519-signed open-source repositories without risking host API keys, polluting system toolchains, or allowing silent network egress.

## 30-Second Quickstart (No Rust Required)

Pre-built native binaries ship on [GitHub Releases (`v1.0.4`)](https://github.com/4ndr0666/repoforge/releases/tag/v1.0.4) with `SHA256SUMS.txt`:

| Platform | Binary Archive |
| --- | --- |
| **macOS (Apple Silicon)** | [`repoforge-macos-aarch64.tar.gz`](https://github.com/4ndr0666/repoforge/releases/download/v1.0.4/repoforge-macos-aarch64.tar.gz) |
| **Linux (`x86_64`)** | [`repoforge-linux-x86_64.tar.gz`](https://github.com/4ndr0666/repoforge/releases/download/v1.0.4/repoforge-linux-x86_64.tar.gz) |
| **Windows (`x86_64`)** | [`repoforge-windows-x86_64.zip`](https://github.com/4ndr0666/repoforge/releases/download/v1.0.4/repoforge-windows-x86_64.zip) |

Clone the manifest registry and launch the local workbench UI (binds `127.0.0.1:7878`):

```sh
git clone https://github.com/4ndr0666/repoforge.git
cd repoforge

# Launch the localhost workbench UI at http://127.0.0.1:7878
repoforge serve

# Or verify a single Ed25519-signed manifest directly from the CLI
repoforge verify \
  --manifest registry/manifests/alibaba__page-agent.toml \
  --yes-accept-preflight
```

## The Safety Layer

Every run executes inside an isolated, fail-closed boundary:

- **Proxied (`EgressBudgetProxy`):** Every sandboxed command routes through a local HTTP/HTTPS `CONNECT` allowlist proxy with hard USD spend caps and lock-free byte telemetry. Undeclared outbound domains return `403 Forbidden` and trigger an immediate `EGRESS_VIOLATION`.
- **Air-gapped (`SandboxRun`):** Ephemeral temporary workspace with `env_clear()` (zero host environment or API-key leakage), write-ahead session journal, process-group `SIGKILL` timeouts, and orphan garbage collection (`repoforge gc`).
- **Platform-agnostic:** Single native binary across Linux (`x86_64`), macOS (`aarch64`), and Windows (`x86_64`) with isolated toolchain provisioning (`uv`, `zig`, `go`, `yt-dlp`, `whisper`) that never mutates system packages.

## Deterministic 5-Dimension Scorecard (`0–100`)

Every verified repository receives an auditable numeric grade (`crates/core/src/scorecard.rs`) exportable as Markdown, JSON, or HTML — replacing subjective vibes with reproducible receipts:

| Dimension | Weight | Rule |
| --- | --- | --- |
| **Setup Friction** | `25` | `25` if cold setup `< 30s`, `20` if `>= 30s`, penalized on missing prerequisites |
| **Cross-Platform Parity** | `20` | `20` (3 OSes), `12` (2 OSes), `5` (1 OS) |
| **Egress Hygiene** | `25` | `25` if zero undeclared hosts; **auto-Grade `F`** on any `EGRESS_VIOLATION` |
| **Cost Transparency** | `15` | `15` within declared USD budget cap; `0` on `BUDGET_EXCEEDED` |
| **Clean Teardown** | `15` | `15` if zero residual files or orphan processes; **auto-Grade `F`** on dirty teardown |

Grades: `A` (`90–100`), `B` (`80–89`), `C` (`70–79`), `D` (`60–69`), `F` (`< 60` or auto-fail), `N/A` (`UNSUPPORTED_OS` / `FAIL_PREFLIGHT`).

## Curated Manifest Registry

`registry/manifests/` ships **23** pinned, Ed25519-signed manifests (`*.toml` + `*.toml.sig`) verified fail-closed against `registry/signing-key.pub` on every load. Arbitrary unverified repositories are intentionally locked out by design (`D11`).

## Architecture

RepoForge is a 4-crate Rust workspace:

- `crates/core` — Ed25519 manifest signature verification (`registry/signing-key.pub`), fail-closed OS gating, `EgressBudgetProxy`, ephemeral `SandboxRun`, and deterministic 5-dimension `Scorecard` rubric.
- `crates/adapters` — 6 runtime adapters (`NodeEphemeral`, `UvPython`, `NativeGuarded`, `Container`, `AgentSkill`, `ReferenceOnly`), isolated toolchain environments (Cargo, Go, Python/uv, Node/pnpm/yarn, Zig), managed zero-pollution auto-bootstrappers, shared bare Git object cache, and cross-OS native terminal launcher.
- `crates/ui` — Localhost-only Axum workbench (`crates/ui/src/web/index.html`) with DNS-rebinding & CSRF middleware, NDJSON streaming command execution, file manager, dependency guard, and HTML/JSON scorecard export.
- `crates/cli` — CLI entrypoint (`verify`, `try`, `brief`, `deps`, `serve`, `gc`).

## Build From Source (Contributors)

```sh
# 1. Build and run the full workspace test suite
cargo test --workspace --locked

# 2. Verify a signed manifest from source
cargo run -p repoforge-cli -- verify \
  --manifest registry/manifests/alibaba__page-agent.toml \
  --yes-accept-preflight

# 3. Launch the localhost workbench UI (127.0.0.1:7878)
cargo run -p repoforge-cli -- serve
```

## Security Model

- **Localhost isolation:** `localhost_security_middleware` rejects non-loopback `Host` headers and cross-site mutating requests (`Origin` / `Sec-Fetch-Site`) with `403 Forbidden`.
- **Egress & budget enforcement:** Every sandboxed command routes through `EgressBudgetProxy`; undeclared hosts return `403 Forbidden` and trigger `EGRESS_VIOLATION` (`Grade F`).
- **Clean teardown:** Tracked child and detached terminal PIDs are reaped on `DESTROY SESSION`, `Ctrl-C`/`SIGTERM`, or `gc`.

See [SECURITY.md](SECURITY.md) for reporting guidelines and [CONTRIBUTING.md](CONTRIBUTING.md) for development standards.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
