# Contributing to RepoForge

RepoForge follows strict **Suckless engineering** and **Red/Green TDD** discipline:

## Local Verification Gate

Before opening a PR, all checks must pass cleanly with zero warnings and zero production `unwrap()`/`expect()`/`panic!()` calls:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## Standards

- **Write the failing test first:** Every bug fix or adapter change requires a unit or integration test that fails before the fix and passes after.
- **Fail closed at trust boundaries:** Never silently skip manifest signature checks, OS gates, egress checks, or pre-flight acknowledgements.
- **No external CDN leaks in UI:** `crates/ui/src/web/index.html` must remain 100% self-contained with zero external JavaScript CDN dependencies.
- **Signed manifests:** Any new or updated manifest under `registry/manifests/` must include a 40-character `commit_sha` and a matching Ed25519 `.toml.sig` signature.
