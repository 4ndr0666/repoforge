//! Per-language isolated environment recipes and interactive TrySession lifecycle
//! with navigable File Manager, auto-detected language INSTALL DEPS, in-sandbox exec,
//! and optional native desktop terminal launch.

use chrono::{DateTime, Local, Utc};
use repoforge_core::manifest::RepoManifest;
use repoforge_core::proxy::{EgressBudgetProxy, ProxyPolicy};
use repoforge_core::sandbox::{SandboxError, SandboxPaths, SandboxRun};
use repoforge_core::verdict::{AdapterKind, HostOs};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Parse the default/installed Rust toolchain name from a host `RUSTUP_HOME` directory
/// so sandboxes reuse the already-installed host compiler instead of triggering network
/// toolchain downloads from `static.rust-lang.org` into an empty sandbox `$HOME/.rustup`.
pub fn resolve_rustup_toolchain_from_dir(rustup_home: &Path) -> Option<String> {
    let settings = rustup_home.join("settings.toml");
    if let Ok(raw) = fs::read_to_string(&settings) {
        for line in raw.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("default_toolchain") {
                if let Some(val) = rest.trim().strip_prefix('=') {
                    let tc = val.trim().trim_matches('"').trim_matches('\'').trim();
                    if !tc.is_empty() {
                        return Some(tc.to_string());
                    }
                }
            }
        }
    }
    let tc_dir = rustup_home.join("toolchains");
    if let Ok(entries) = fs::read_dir(&tc_dir) {
        let mut names: Vec<String> = entries
            .filter_map(|e| e.ok())
            .filter(|e| e.path().is_dir())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        if let Some(first) = names.into_iter().next() {
            return Some(first);
        }
    }
    None
}

fn resolve_host_rustup_home() -> Option<PathBuf> {
    if let Ok(val) = std::env::var("RUSTUP_HOME") {
        let p = PathBuf::from(val);
        if p.is_dir() {
            return Some(p);
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let p = PathBuf::from(home).join(".rustup");
        if p.is_dir() {
            return Some(p);
        }
    }
    for sys in ["/usr/local/rustup", "/opt/rustup"] {
        let p = PathBuf::from(sys);
        if p.is_dir() {
            return Some(p);
        }
    }
    None
}

/// Build universal per-language isolated environment variables so Python/Node/Rust/Go/Agent
/// toolchains never pollute host caches, global packages, or ~/.claude configs — while
/// reusing the host's pre-installed read-only Rustup toolchain (`RUSTUP_HOME` + `RUSTUP_TOOLCHAIN`)
/// so `cargo` never attempts unapproved toolchain downloads from `static.rust-lang.org`.
pub fn build_language_env(
    adapter: AdapterKind,
    paths: &SandboxPaths,
    proxy_url: &str,
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    env.insert("HTTP_PROXY".to_string(), proxy_url.to_string());
    env.insert("HTTPS_PROXY".to_string(), proxy_url.to_string());
    env.insert("http_proxy".to_string(), proxy_url.to_string());
    env.insert("https_proxy".to_string(), proxy_url.to_string());
    env.insert(
        "NO_PROXY".to_string(),
        "127.0.0.1,localhost,::1".to_string(),
    );
    env.insert(
        "no_proxy".to_string(),
        "127.0.0.1,localhost,::1".to_string(),
    );
    env.insert("REPOFORGE_ADAPTER".to_string(), format!("{adapter:?}"));

    // Python (uv / pip) isolated inside sandbox
    env.insert(
        "UV_CACHE_DIR".to_string(),
        paths.xdg_cache.join("uv").display().to_string(),
    );
    env.insert(
        "UV_PYTHON_INSTALL_DIR".to_string(),
        paths.xdg_data.join("uv-python").display().to_string(),
    );
    env.insert("UV_PYTHON_DOWNLOADS".to_string(), "never".to_string());
    env.insert(
        "VIRTUAL_ENV".to_string(),
        paths.root.join("venv").display().to_string(),
    );
    env.insert(
        "PIP_CACHE_DIR".to_string(),
        paths.xdg_cache.join("pip").display().to_string(),
    );
    env.insert("PYTHONNOUSERSITE".to_string(), "1".to_string());

    // Node.js / npm / pnpm isolated inside sandbox
    env.insert(
        "NPM_CONFIG_CACHE".to_string(),
        paths.xdg_cache.join("npm").display().to_string(),
    );
    env.insert(
        "NPM_CONFIG_PREFIX".to_string(),
        paths.xdg_data.join("npm-global").display().to_string(),
    );
    env.insert(
        "PNPM_HOME".to_string(),
        paths.xdg_data.join("pnpm").display().to_string(),
    );
    env.insert(
        "COREPACK_HOME".to_string(),
        paths.xdg_cache.join("corepack").display().to_string(),
    );

    // Zig cache isolated inside sandbox (prevents host ~/.cache/zig writes during build.rs)
    env.insert(
        "ZIG_GLOBAL_CACHE_DIR".to_string(),
        paths.xdg_cache.join("zig-global").display().to_string(),
    );
    env.insert(
        "ZIG_LOCAL_CACHE_DIR".to_string(),
        paths.xdg_cache.join("zig-local").display().to_string(),
    );

    // Rust (Cargo isolated inside sandbox; Rustup reuses host installed toolchain)
    env.insert(
        "CARGO_HOME".to_string(),
        paths.root.join("cargo").display().to_string(),
    );
    env.insert(
        "CARGO_TARGET_DIR".to_string(),
        paths.root.join("target").display().to_string(),
    );
    if let Some(rustup_home) = resolve_host_rustup_home() {
        if let Some(tc) = std::env::var("RUSTUP_TOOLCHAIN")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .or_else(|| resolve_rustup_toolchain_from_dir(&rustup_home))
        {
            env.insert("RUSTUP_TOOLCHAIN".to_string(), tc);
        }
        env.insert("RUSTUP_HOME".to_string(), rustup_home.display().to_string());
    }

    // Go & Agent configs isolated inside sandbox
    env.insert(
        "GOPATH".to_string(),
        paths.root.join("go").display().to_string(),
    );
    env.insert(
        "GOMODCACHE".to_string(),
        paths.xdg_cache.join("gomod").display().to_string(),
    );
    env.insert(
        "GOCACHE".to_string(),
        paths.xdg_cache.join("go-build").display().to_string(),
    );
    env.insert("GOTOOLCHAIN".to_string(), "local".to_string());
    env.insert(
        "CLAUDE_CONFIG_DIR".to_string(),
        paths.xdg_config.join("claude").display().to_string(),
    );

    env
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileEntry {
    pub name: String,
    pub rel_path: String,
    pub is_dir: bool,
    pub permissions: String,
    pub size_bytes: u64,
    pub size_human: String,
    pub modified: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirListing {
    pub cwd_rel: String,
    pub parent_rel: Option<String>,
    pub entries: Vec<FileEntry>,
    pub detected_recipe: Option<String>,
    #[serde(default)]
    pub deps_installed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrySessionInfo {
    pub session_id: String,
    pub manifest_id: String,
    pub commit_sha: String,
    pub adapter: AdapterKind,
    pub budget_cap_usd: f64,
    pub work_dir: PathBuf,
    pub proxy_url: String,
    pub isolated_shell_cmd: String,
    pub top_level_files: Vec<String>,
    pub detected_recipe: Option<String>,
    #[serde(default)]
    pub deps_installed: bool,
    pub observed_egress_domains: Vec<String>,
    pub egress_violations: Vec<String>,
    pub measured_token_spend_usd: f64,
    pub started_at: DateTime<Utc>,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecOutput {
    pub session_id: String,
    pub command: String,
    pub cwd_rel: String,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    #[serde(default)]
    pub duration_ms: u64,
    #[serde(default)]
    pub timed_out: bool,
    pub observed_egress_domains: Vec<String>,
    pub egress_violations: Vec<String>,
    pub measured_token_spend_usd: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DestroyReport {
    pub session_id: String,
    pub manifest_id: String,
    pub teardown_diff_clean: bool,
    pub observed_egress_domains: Vec<String>,
    pub egress_violations: Vec<String>,
    pub measured_token_spend_usd: f64,
}

pub struct LiveTrySession {
    pub info: TrySessionInfo,
    sandbox: SandboxRun,
    proxy: EgressBudgetProxy,
    extra_env: BTreeMap<String, String>,
    state_dir: PathBuf,
    host_os: HostOs,
}

/// Truncate long command output while preserving the head (~1 KB) and the full tail
/// so compiler/test errors at the end of verbose build logs are never clipped off.
pub fn truncate_preserve_tail(text: &str, max_chars: usize) -> String {
    let total = text.chars().count();
    if total <= max_chars || max_chars < 256 {
        return text.chars().take(max_chars).collect();
    }
    let head_len = (max_chars / 8).clamp(512, 1024);
    let marker_reserve = 64;
    let tail_len = max_chars.saturating_sub(head_len + marker_reserve);
    let omitted = total.saturating_sub(head_len + tail_len);
    let head: String = text.chars().take(head_len).collect();
    let tail: String = text.chars().skip(total - tail_len).collect();
    format!("{head}\n... [truncated {omitted} chars] ...\n{tail}")
}

fn format_size(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1}M", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1}K", bytes as f64 / 1024.0)
    } else {
        format!("{bytes}B")
    }
}

fn format_permissions(meta: &fs::Metadata) -> String {
    let kind = if meta.is_dir() { 'd' } else { '-' };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode();
        let bits = [
            (0o400, 'r'),
            (0o200, 'w'),
            (0o100, 'x'),
            (0o040, 'r'),
            (0o020, 'w'),
            (0o010, 'x'),
            (0o004, 'r'),
            (0o002, 'w'),
            (0o001, 'x'),
        ];
        let mut s = String::with_capacity(10);
        s.push(kind);
        for (mask, ch) in bits {
            s.push(if mode & mask != 0 { ch } else { '-' });
        }
        s
    }
    #[cfg(not(unix))]
    {
        if meta.permissions().readonly() {
            format!("{kind}r--r--r--")
        } else {
            format!("{kind}rw-r--r--")
        }
    }
}

fn format_modified(meta: &fs::Metadata) -> String {
    meta.modified()
        .ok()
        .map(|st| {
            let dt: DateTime<Local> = st.into();
            dt.format("%b %e %H:%M").to_string()
        })
        .unwrap_or_else(|| "—".to_string())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecipeKind {
    Python,
    Node,
    Rust,
    Go,
    Container,
}

/// Inspect `pyproject.toml` for common dev/test optional dependency groups (`[project.optional-dependencies]`),
/// PEP 735 `[dependency-groups]`, and Poetry dev/test pytest-asyncio references so sandboxed
/// test runs get repo-declared test dependencies inside `$VIRTUAL_ENV` without escaping to host Python.
fn detect_pyproject_test_meta(
    pyproject_path: &Path,
) -> (Vec<&'static str>, Vec<&'static str>, bool) {
    let Ok(raw) = fs::read_to_string(pyproject_path) else {
        return (vec![], vec![], false);
    };
    let mut section = String::new();
    let mut extras = Vec::new();
    let mut dep_groups = Vec::new();
    let mut needs_pytest_asyncio = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            section = trimmed.to_string();
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("pytest-asyncio") || lower.contains("pytest_asyncio") {
            needs_pytest_asyncio = true;
        }
        if section == "[project.optional-dependencies]" {
            if let Some((k, _)) = trimmed.split_once('=') {
                let key = k.trim().trim_matches('"').trim_matches('\'');
                if key == "dev" && !extras.contains(&"dev") {
                    extras.push("dev");
                } else if key == "test" && !extras.contains(&"test") {
                    extras.push("test");
                }
            }
        } else if section == "[dependency-groups]" {
            if let Some((k, _)) = trimmed.split_once('=') {
                let key = k.trim().trim_matches('"').trim_matches('\'');
                if key == "dev" && !dep_groups.contains(&"dev") {
                    dep_groups.push("dev");
                } else if key == "test" && !dep_groups.contains(&"test") {
                    dep_groups.push("test");
                }
            }
        }
    }
    (extras, dep_groups, needs_pytest_asyncio)
}

fn detect_python_recipe(work_dir: &Path) -> Option<(RecipeKind, &'static str, String)> {
    let venv_var = if cfg!(windows) {
        "%VIRTUAL_ENV%"
    } else {
        "$VIRTUAL_ENV"
    };
    let pyproject = work_dir.join("pyproject.toml");
    if pyproject.is_file() {
        let (extras, dep_groups, needs_asyncio) = detect_pyproject_test_meta(&pyproject);
        let target = if extras.is_empty() {
            ".".to_string()
        } else {
            format!("\".[{}]\"", extras.join(","))
        };
        let mut group_flags = String::new();
        for g in dep_groups {
            group_flags.push_str(&format!(" --group {g}"));
        }
        let extra_pkgs = if needs_asyncio {
            "pytest pytest-asyncio"
        } else {
            "pytest"
        };
        Some((
            RecipeKind::Python,
            "uv pip install (Python)",
            format!(
                "uv venv --clear \"{venv_var}\" && uv pip install -e {target}{group_flags} {extra_pkgs}"
            ),
        ))
    } else if work_dir.join("requirements.txt").is_file() {
        Some((
            RecipeKind::Python,
            "uv pip install (requirements.txt)",
            format!("uv venv --clear \"{venv_var}\" && uv pip install -r requirements.txt pytest"),
        ))
    } else {
        None
    }
}

const MAX_PACKAGE_JSON_BYTES: usize = 256 * 1024;

fn node_has_dependencies(work_dir: &Path) -> bool {
    if work_dir.join("pnpm-workspace.yaml").is_file() {
        return true;
    }
    let pkg_path = work_dir.join("package.json");
    let Ok(meta) = fs::metadata(&pkg_path) else {
        return true;
    };
    if meta.len() > MAX_PACKAGE_JSON_BYTES as u64 {
        return true;
    }
    let Ok(raw) = fs::read_to_string(&pkg_path) else {
        return true;
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return true;
    };
    let has_non_empty = |key: &str| {
        val.get(key)
            .and_then(|v| v.as_object())
            .is_some_and(|obj| !obj.is_empty())
    };
    let has_workspaces = val.get("workspaces").is_some_and(|ws| {
        ws.as_array().is_some_and(|arr| !arr.is_empty())
            || ws
                .get("packages")
                .and_then(|p| p.as_array())
                .is_some_and(|arr| !arr.is_empty())
    });
    has_workspaces
        || has_non_empty("dependencies")
        || has_non_empty("devDependencies")
        || has_non_empty("optionalDependencies")
        || has_non_empty("peerDependencies")
}

fn detect_node_recipe(work_dir: &Path) -> Option<(RecipeKind, &'static str, String)> {
    if work_dir.join("package.json").is_file() && !node_has_dependencies(work_dir) {
        return None;
    }
    if work_dir.join("pnpm-lock.yaml").is_file() {
        let cmd = if cfg!(windows) {
            "where pnpm >nul 2>nul & if not errorlevel 1 (call pnpm install --frozen-lockfile) else (where npx >nul 2>nul & if not errorlevel 1 (call npx --yes pnpm@9 install --frozen-lockfile) else (call npm install --no-audit --no-fund))"
        } else {
            "if command -v pnpm >/dev/null 2>&1; then pnpm install --frozen-lockfile; elif command -v npx >/dev/null 2>&1; then npx --yes pnpm@9 install --frozen-lockfile; else npm install --no-audit --no-fund; fi"
        };
        Some((
            RecipeKind::Node,
            "pnpm/npm install (Node.js)",
            cmd.to_string(),
        ))
    } else if work_dir.join("yarn.lock").is_file() {
        let cmd = if cfg!(windows) {
            "where yarn >nul 2>nul & if not errorlevel 1 (call yarn install --frozen-lockfile) else (where npx >nul 2>nul & if not errorlevel 1 (call npx --yes yarn@1 install --frozen-lockfile) else (call npm install --no-audit --no-fund))"
        } else {
            "if command -v yarn >/dev/null 2>&1; then yarn install --frozen-lockfile; elif command -v npx >/dev/null 2>&1; then npx --yes yarn@1 install --frozen-lockfile; else npm install --no-audit --no-fund; fi"
        };
        Some((
            RecipeKind::Node,
            "yarn/npm install (Node.js)",
            cmd.to_string(),
        ))
    } else if work_dir.join("package-lock.json").is_file() {
        Some((
            RecipeKind::Node,
            "npm ci (Node.js)",
            "npm ci --no-audit --no-fund".to_string(),
        ))
    } else if work_dir.join("package.json").is_file() {
        Some((
            RecipeKind::Node,
            "npm install (Node.js)",
            "npm install --no-audit --no-fund".to_string(),
        ))
    } else {
        None
    }
}

fn detect_rust_recipe(work_dir: &Path) -> Option<(RecipeKind, &'static str, String)> {
    if work_dir.join("Cargo.toml").is_file() {
        Some((
            RecipeKind::Rust,
            "cargo check (Rust)",
            "cargo check".to_string(),
        ))
    } else {
        None
    }
}

fn detect_go_recipe(work_dir: &Path) -> Option<(RecipeKind, &'static str, String)> {
    if work_dir.join("go.mod").is_file() {
        Some((
            RecipeKind::Go,
            "go mod download (Go)",
            "go mod download".to_string(),
        ))
    } else {
        None
    }
}

fn detect_container_recipe(work_dir: &Path) -> Option<(RecipeKind, &'static str, String)> {
    if work_dir.join("Dockerfile").is_file()
        || work_dir.join("docker-compose.yml").is_file()
        || work_dir.join("docker-compose.yaml").is_file()
        || work_dir.join("compose.yaml").is_file()
    {
        let cmd = if cfg!(windows) {
            "dir /b Dockerfile* *compose* 2>nul & echo Container files ready; run podman/docker build in sandbox terminal."
        } else {
            "ls -la Dockerfile* *compose* 2>/dev/null; echo 'Container files ready; run podman/docker build in sandbox terminal.'"
        };
        Some((
            RecipeKind::Container,
            "container inspect (Podman/Docker)",
            cmd.to_string(),
        ))
    } else {
        None
    }
}

fn detect_recipe_spec_for_adapter(
    adapter: AdapterKind,
    work_dir: &Path,
) -> Option<(RecipeKind, &'static str, String)> {
    match adapter {
        AdapterKind::ReferenceOnly => None,
        AdapterKind::UvPython => detect_python_recipe(work_dir)
            .or_else(|| detect_node_recipe(work_dir))
            .or_else(|| detect_rust_recipe(work_dir))
            .or_else(|| detect_go_recipe(work_dir))
            .or_else(|| detect_container_recipe(work_dir)),
        AdapterKind::NodeEphemeral => detect_node_recipe(work_dir)
            .or_else(|| detect_python_recipe(work_dir))
            .or_else(|| detect_rust_recipe(work_dir))
            .or_else(|| detect_go_recipe(work_dir))
            .or_else(|| detect_container_recipe(work_dir)),
        AdapterKind::Container => detect_container_recipe(work_dir)
            .or_else(|| detect_python_recipe(work_dir))
            .or_else(|| detect_node_recipe(work_dir))
            .or_else(|| detect_rust_recipe(work_dir))
            .or_else(|| detect_go_recipe(work_dir)),
        AdapterKind::NativeGuarded | AdapterKind::AgentSkill => detect_rust_recipe(work_dir)
            .or_else(|| detect_go_recipe(work_dir))
            .or_else(|| detect_python_recipe(work_dir))
            .or_else(|| detect_node_recipe(work_dir))
            .or_else(|| detect_container_recipe(work_dir)),
    }
}

fn recipe_kind_is_installed(kind: RecipeKind, work_dir: &Path, sandbox_root: &Path) -> bool {
    match kind {
        RecipeKind::Container => true,
        RecipeKind::Python => sandbox_root.join("venv").is_dir(),
        RecipeKind::Node => work_dir.join("node_modules").is_dir(),
        RecipeKind::Rust => sandbox_root.join("target").is_dir(),
        RecipeKind::Go => sandbox_root.join("xdg_cache/gomod").is_dir(),
    }
}

/// Single-source-of-truth adapter-aware dependency check: derives its answer directly from the
/// exact recipe selected by `detect_recipe_spec_for_adapter` so `detected_recipe` and
/// `deps_installed` can never disagree (including `container` repos like `usestrix/strix` that
/// fall through to a Python `pyproject.toml` recipe when no top-level `Dockerfile` exists).
pub fn check_deps_installed_for_adapter(
    adapter: AdapterKind,
    work_dir: &Path,
    sandbox_root: &Path,
) -> bool {
    match detect_recipe_spec_for_adapter(adapter, work_dir) {
        None => true,
        Some((kind, _, _)) => recipe_kind_is_installed(kind, work_dir, sandbox_root),
    }
}

/// Check whether detected language dependencies are already installed inside this sandbox.
/// Returns `true` when no local dependency recipe is required (e.g., reference-only or container).
pub fn check_deps_installed(work_dir: &Path, sandbox_root: &Path) -> bool {
    let spec = detect_node_recipe(work_dir)
        .or_else(|| detect_python_recipe(work_dir))
        .or_else(|| detect_rust_recipe(work_dir))
        .or_else(|| detect_go_recipe(work_dir))
        .or_else(|| detect_container_recipe(work_dir));
    match spec {
        None => true,
        Some((kind, _, _)) => recipe_kind_is_installed(kind, work_dir, sandbox_root),
    }
}

/// Adapter-aware install recipe selector: prioritizes the manifest's declared `AdapterKind`
/// before falling back to generic file inspection, preventing hybrid repos like `PixelRAG`
/// (`adapter = "uv_python"` with a helper `package-lock.json`) from invoking `npm ci` against
/// a Python-only egress allowlist.
pub fn detect_install_recipe_for_adapter(
    adapter: AdapterKind,
    work_dir: &Path,
) -> Option<(&'static str, String)> {
    detect_recipe_spec_for_adapter(adapter, work_dir).map(|(_, label, cmd)| (label, cmd))
}

pub fn detect_install_recipe_for_dir(work_dir: &Path) -> Option<(&'static str, String)> {
    detect_node_recipe(work_dir)
        .or_else(|| detect_python_recipe(work_dir))
        .or_else(|| detect_rust_recipe(work_dir))
        .or_else(|| detect_go_recipe(work_dir))
        .or_else(|| detect_container_recipe(work_dir))
        .map(|(_, label, cmd)| (label, cmd))
}

fn list_top_level(dir: &Path) -> Vec<String> {
    let Ok(entries) = fs::read_dir(dir) else {
        return vec![];
    };
    let mut names: Vec<String> = entries
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            if name == ".git" {
                return None;
            }
            let suffix = if e.path().is_dir() { "/" } else { "" };
            Some(format!("{name}{suffix}"))
        })
        .collect();
    names.sort();
    names
}

impl LiveTrySession {
    pub async fn start(
        manifest: &RepoManifest,
        state_dir: &Path,
        host_os: HostOs,
    ) -> Result<Self, String> {
        Self::start_with_active(
            manifest,
            state_dir,
            host_os,
            &std::collections::BTreeSet::new(),
        )
        .await
    }

    pub async fn start_with_active(
        manifest: &RepoManifest,
        state_dir: &Path,
        host_os: HostOs,
        active_session_ids: &std::collections::BTreeSet<String>,
    ) -> Result<Self, String> {
        if let Err(v) = manifest.check_platform_gate(host_os) {
            return Err(format!(
                "{v}: host OS {host_os:?} is not supported by {}",
                manifest.id
            ));
        }

        let mut missing = Vec::new();
        let mut extra_path_dirs: Vec<PathBuf> = Vec::new();
        let mut resolved_zig_bin: Option<PathBuf> = None;
        for bin in &manifest.preflight_binaries {
            match crate::ensure_preflight_binary(bin, state_dir, host_os).await {
                Ok(Some(dir)) => {
                    if bin == "zig" {
                        let zname = if cfg!(windows) { "zig.exe" } else { "zig" };
                        resolved_zig_bin = Some(dir.join(zname));
                    }
                    extra_path_dirs.push(dir);
                }
                Ok(None) => {}
                Err(reason) => {
                    if crate::provisioner::is_auto_bootstrap_bin(bin) {
                        missing.push(format!("{bin} (auto-bootstrap failed: {reason})"));
                    } else {
                        missing.push(bin.clone());
                    }
                }
            }
        }
        if manifest.adapter == AdapterKind::Container
            && crate::detect_container_runtime(host_os).is_none()
            && !missing.iter().any(|b| b == "podman|docker")
        {
            missing.push("podman|docker".to_string());
        }
        if !missing.is_empty() {
            return Err(format!(
                "FAIL_PREFLIGHT: missing required binaries: {}",
                missing.join(", ")
            ));
        }

        let _ = SandboxRun::gc_orphans_excluding(state_dir, active_session_ids);
        let mut sandbox = SandboxRun::create(state_dir, &manifest.id)
            .map_err(|e| format!("sandbox init failed: {e}"))?;

        let proxy = match EgressBudgetProxy::start(ProxyPolicy {
            allowed_domains: manifest.declared_egress_domains.clone(),
            budget_cap_usd: manifest.budget_cap_usd,
            default_request_cost_usd: 0.0,
        })
        .await
        {
            Ok(p) => p,
            Err(e) => {
                let _ = sandbox.teardown();
                return Err(format!("proxy start failed: {e}"));
            }
        };

        let proxy_url = format!("http://{}", proxy.addr);
        let mut extra_env = build_language_env(manifest.adapter, &sandbox.paths, &proxy_url);
        let venv_bin =
            sandbox
                .paths
                .root
                .join("venv")
                .join(if cfg!(windows) { "Scripts" } else { "bin" });
        extra_path_dirs.insert(0, venv_bin);
        crate::prepend_dirs_to_path(&mut extra_env, &extra_path_dirs);
        if let Some(zig_bin) = resolved_zig_bin {
            extra_env.insert("ZIG".to_string(), zig_bin.display().to_string());
        }

        if manifest.adapter == AdapterKind::ReferenceOnly {
            let cached = crate::try_provision_from_git_cache(
                &manifest.repo_url,
                &manifest.commit_sha,
                state_dir,
                &sandbox.paths.work_dir,
            );
            if !cached {
                let repo_git = format!("{}.git", manifest.repo_url.trim_end_matches(".git"));
                let git_steps: [Vec<String>; 3] = [
                    vec!["init".to_string(), "-q".to_string()],
                    vec![
                        "fetch".to_string(),
                        "--depth".to_string(),
                        "1".to_string(),
                        repo_git,
                        manifest.commit_sha.clone(),
                    ],
                    vec![
                        "checkout".to_string(),
                        "-q".to_string(),
                        "FETCH_HEAD".to_string(),
                    ],
                ];
                for args in &git_steps {
                    let out = match sandbox.run_command_async("git", args, &extra_env).await {
                        Ok(o) => o,
                        Err(e) => {
                            proxy.shutdown();
                            let _ = sandbox.teardown();
                            return Err(format!("reference checkout error: {e}"));
                        }
                    };
                    if !out.status.success() {
                        proxy.shutdown();
                        let _ = sandbox.teardown();
                        return Err(format!(
                            "FAIL_INSTALL: reference checkout exited {:?}: {}",
                            out.status.code(),
                            String::from_utf8_lossy(&out.stderr).trim()
                        ));
                    }
                }
                crate::seed_git_object_cache_from_workdir(
                    &manifest.repo_url,
                    &manifest.commit_sha,
                    state_dir,
                    &sandbox.paths.work_dir,
                );
            }
        } else if let Some(cmd) = &manifest.provision_cmd {
            let is_git_fetch_cmd = cmd
                .last()
                .map(|s| s.contains("git fetch --depth 1"))
                .unwrap_or(false);
            let cached = is_git_fetch_cmd
                && crate::try_provision_from_git_cache(
                    &manifest.repo_url,
                    &manifest.commit_sha,
                    state_dir,
                    &sandbox.paths.work_dir,
                );
            if !cached {
                if let Some((prog, args)) = cmd.split_first() {
                    let out = match sandbox.run_command_async(prog, args, &extra_env).await {
                        Ok(o) => o,
                        Err(e) => {
                            proxy.shutdown();
                            let _ = sandbox.teardown();
                            return Err(format!("provision spawn error: {e}"));
                        }
                    };
                    if !out.status.success() {
                        proxy.shutdown();
                        let _ = sandbox.teardown();
                        return Err(format!(
                            "FAIL_INSTALL: provision exited {:?}: {}",
                            out.status.code(),
                            String::from_utf8_lossy(&out.stderr).trim()
                        ));
                    }
                    crate::seed_git_object_cache_from_workdir(
                        &manifest.repo_url,
                        &manifest.commit_sha,
                        state_dir,
                        &sandbox.paths.work_dir,
                    );
                }
            }
        }

        #[cfg(windows)]
        let isolated_shell_cmd = {
            let mut parts = vec![
                format!(
                    "set \"HOME={}\"",
                    sanitize_cmd_value(&sandbox.paths.home.display().to_string())
                ),
                format!(
                    "set \"USERPROFILE={}\"",
                    sanitize_cmd_value(&sandbox.paths.home.display().to_string())
                ),
                format!(
                    "set \"XDG_CONFIG_HOME={}\"",
                    sanitize_cmd_value(&sandbox.paths.xdg_config.display().to_string())
                ),
                format!(
                    "set \"XDG_DATA_HOME={}\"",
                    sanitize_cmd_value(&sandbox.paths.xdg_data.display().to_string())
                ),
                format!(
                    "set \"XDG_CACHE_HOME={}\"",
                    sanitize_cmd_value(&sandbox.paths.xdg_cache.display().to_string())
                ),
                format!(
                    "set \"TMP={}\"",
                    sanitize_cmd_value(&sandbox.paths.tmp_dir.display().to_string())
                ),
                format!(
                    "set \"TEMP={}\"",
                    sanitize_cmd_value(&sandbox.paths.tmp_dir.display().to_string())
                ),
                format!("set \"HTTP_PROXY={}\"", sanitize_cmd_value(&proxy_url)),
                format!("set \"HTTPS_PROXY={}\"", sanitize_cmd_value(&proxy_url)),
                "set \"NO_PROXY=127.0.0.1,localhost,::1\"".to_string(),
                "set \"no_proxy=127.0.0.1,localhost,::1\"".to_string(),
            ];
            if let Some(path_val) = extra_env.get("PATH") {
                parts.push(format!("set \"PATH={}\"", sanitize_cmd_value(path_val)));
            }
            parts.push(format!(
                "cd /d \"{}\"",
                sanitize_cmd_value(&sandbox.paths.work_dir.display().to_string())
            ));
            format!("cmd.exe /S /K \"{}\"", parts.join(" && "))
        };
        #[cfg(not(windows))]
        let isolated_shell_cmd = {
            let path_export = extra_env
                .get("PATH")
                .cloned()
                .unwrap_or_else(|| "$PATH".to_string());
            format!(
                "env -i TERM=\"${{TERM:-xterm-256color}}\" HOME='{}' XDG_CONFIG_HOME='{}' XDG_DATA_HOME='{}' XDG_CACHE_HOME='{}' TMPDIR='{}' HTTP_PROXY='{}' HTTPS_PROXY='{}' NO_PROXY='127.0.0.1,localhost,::1' no_proxy='127.0.0.1,localhost,::1' PATH='{}' bash -c 'cd \"{}\" && exec bash --noprofile --norc -i'",
                sandbox.paths.home.display(),
                sandbox.paths.xdg_config.display(),
                sandbox.paths.xdg_data.display(),
                sandbox.paths.xdg_cache.display(),
                sandbox.paths.tmp_dir.display(),
                proxy_url,
                proxy_url,
                path_export.replace('\'', "'\"'\"'"),
                sandbox.paths.work_dir.display(),
            )
        };

        let top_level_files = list_top_level(&sandbox.paths.work_dir);
        let detected_recipe =
            detect_install_recipe_for_adapter(manifest.adapter, &sandbox.paths.work_dir)
                .map(|(label, _)| label.to_string());
        let deps_installed = check_deps_installed_for_adapter(
            manifest.adapter,
            &sandbox.paths.work_dir,
            &sandbox.paths.root,
        );
        let snap = proxy.snapshot();

        let info = TrySessionInfo {
            session_id: sandbox.run_id.clone(),
            manifest_id: manifest.id.clone(),
            commit_sha: manifest.commit_sha.clone(),
            adapter: manifest.adapter,
            budget_cap_usd: manifest.budget_cap_usd,
            work_dir: sandbox.paths.work_dir.clone(),
            proxy_url,
            isolated_shell_cmd,
            top_level_files,
            detected_recipe,
            deps_installed,
            observed_egress_domains: snap.observed_domains.into_iter().collect(),
            egress_violations: snap.egress_violations,
            measured_token_spend_usd: snap.measured_spend_usd,
            started_at: Utc::now(),
            status: "RUNNING".to_string(),
        };

        Ok(Self {
            info,
            sandbox,
            proxy,
            extra_env,
            state_dir: state_dir.to_path_buf(),
            host_os,
        })
    }

    fn resolve_inside_work_dir(&self, rel_path: &str) -> Result<(PathBuf, PathBuf), String> {
        let base = repoforge_core::sandbox::normalize_host_path(
            fs::canonicalize(&self.sandbox.paths.work_dir)
                .map_err(|e| format!("work_dir canonicalize: {e}"))?,
        );
        let clean = rel_path.trim().trim_start_matches('/');
        let target = if clean.is_empty() || clean == "." {
            base.clone()
        } else {
            repoforge_core::sandbox::normalize_host_path(
                fs::canonicalize(base.join(clean))
                    .map_err(|e| format!("path not found '{clean}': {e}"))?,
            )
        };
        if !target.starts_with(&base) {
            return Err("path traversal outside sandbox work_dir is forbidden".to_string());
        }
        Ok((base, target))
    }

    /// Structured directory listing for the HUD File Manager (PERMISSIONS | SIZE | MODIFIED | NAME).
    pub fn list_sandbox_dir(&self, rel_path: &str) -> Result<DirListing, String> {
        let (base, target) = self.resolve_inside_work_dir(rel_path)?;
        if !target.is_dir() {
            return Err(format!("'{}' is not a directory", rel_path));
        }
        let rel_current = target
            .strip_prefix(&base)
            .unwrap_or(Path::new(""))
            .to_string_lossy()
            .replace('\\', "/");
        let parent_rel = if rel_current.is_empty() {
            None
        } else {
            let p = Path::new(&rel_current)
                .parent()
                .map(|x| x.to_string_lossy().replace('\\', "/"))
                .unwrap_or_default();
            Some(p)
        };

        let mut entries = Vec::new();
        for entry in fs::read_dir(&target).map_err(|e| format!("read_dir: {e}"))? {
            let Ok(entry) = entry else { continue };
            let name = entry.file_name().to_string_lossy().to_string();
            if name == ".git" {
                continue;
            }
            let Ok(meta) = entry.metadata() else { continue };
            let is_dir = meta.is_dir();
            let size_bytes = meta.len();
            let rel_child = if rel_current.is_empty() {
                name.clone()
            } else {
                format!("{rel_current}/{name}")
            };
            entries.push(FileEntry {
                name: if is_dir { format!("{name}/") } else { name },
                rel_path: rel_child,
                is_dir,
                permissions: format_permissions(&meta),
                size_bytes,
                size_human: format_size(size_bytes),
                modified: format_modified(&meta),
            });
        }
        entries.sort_by(|a, b| {
            b.is_dir
                .cmp(&a.is_dir)
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });

        let detected_recipe = detect_install_recipe_for_adapter(self.info.adapter, &base)
            .map(|(label, _)| label.to_string());
        let deps_installed =
            check_deps_installed_for_adapter(self.info.adapter, &base, &self.sandbox.paths.root);

        Ok(DirListing {
            cwd_rel: rel_current,
            parent_rel,
            entries,
            detected_recipe,
            deps_installed,
        })
    }

    fn shell_command_invocation(
        command: &str,
        target_dir: Option<&Path>,
    ) -> (&'static str, Vec<String>) {
        if cfg!(windows) {
            let full_cmd = match target_dir {
                Some(dir) => {
                    let norm = repoforge_core::sandbox::normalize_host_path(dir.to_path_buf());
                    format!("cd /d \"{}\" && {}", norm.display(), command)
                }
                None => command.to_string(),
            };
            ("cmd", vec!["/C".to_string(), full_cmd])
        } else {
            let full_cmd = match target_dir {
                Some(dir) => {
                    let escaped = dir.display().to_string().replace('\'', "'\"'\"'");
                    format!("cd '{escaped}' && {command}")
                }
                None => command.to_string(),
            };
            ("sh", vec!["-c".to_string(), full_cmd])
        }
    }

    /// Execute an arbitrary shell command inside this isolated sandbox + proxy with an explicit
    /// timeout so long-running dev servers never deadlock the workbench UI.
    async fn exec_command_with_timeout(
        &mut self,
        command: &str,
        rel_cwd: Option<&str>,
        timeout: std::time::Duration,
    ) -> Result<ExecOutput, String> {
        let cwd_rel = rel_cwd.unwrap_or("").trim().trim_start_matches('/');
        let target_dir = if cwd_rel.is_empty() || cwd_rel == "." {
            None
        } else {
            let (_base, target) = self.resolve_inside_work_dir(cwd_rel)?;
            Some(target)
        };
        let (shell_prog, shell_args) =
            Self::shell_command_invocation(command, target_dir.as_deref());

        let mut run_env = self.extra_env.clone();
        let venv_python = self.sandbox.paths.root.join("venv").join(if cfg!(windows) {
            "Scripts/python.exe"
        } else {
            "bin/python"
        });
        if !venv_python.is_file() {
            // Prevent broken host-global pytest11 plugins (e.g. /usr/lib/python*/site-packages)
            // from crashing pytest before the sandbox venv is created.
            run_env.insert(
                "PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_string(),
                "1".to_string(),
            );
        }
        let started = std::time::Instant::now();
        let res = self
            .sandbox
            .run_command_async_timeout(shell_prog, &shell_args, &run_env, timeout)
            .await;
        let duration_ms = started.elapsed().as_millis() as u64;
        let snap = self.proxy.snapshot();
        self.info.observed_egress_domains = snap.observed_domains.iter().cloned().collect();
        self.info.egress_violations = snap.egress_violations.clone();
        self.info.measured_token_spend_usd = snap.measured_spend_usd;
        self.info.deps_installed = check_deps_installed_for_adapter(
            self.info.adapter,
            &self.sandbox.paths.work_dir,
            &self.sandbox.paths.root,
        );

        match res {
            Ok(out) => Ok(ExecOutput {
                session_id: self.info.session_id.clone(),
                command: command.to_string(),
                cwd_rel: cwd_rel.to_string(),
                exit_code: out.status.code().unwrap_or(-1),
                stdout: truncate_preserve_tail(&String::from_utf8_lossy(&out.stdout), 16384),
                stderr: truncate_preserve_tail(&String::from_utf8_lossy(&out.stderr), 12288),
                duration_ms,
                timed_out: false,
                observed_egress_domains: snap.observed_domains.into_iter().collect(),
                egress_violations: snap.egress_violations,
                measured_token_spend_usd: snap.measured_spend_usd,
            }),
            Err(SandboxError::CommandTimeout(secs)) => Ok(ExecOutput {
                session_id: self.info.session_id.clone(),
                command: command.to_string(),
                cwd_rel: cwd_rel.to_string(),
                exit_code: 124,
                stdout: String::new(),
                stderr: format!(
                    "[TIMEOUT after {secs}s] Process group terminated so the workbench stays responsive.\nTip: Long-running servers (e.g. npm run dev, vite, next dev) should be launched via OPEN TERMINAL instead of one-shot RUN."
                ),
                duration_ms,
                timed_out: true,
                observed_egress_domains: snap.observed_domains.into_iter().collect(),
                egress_violations: snap.egress_violations,
                measured_token_spend_usd: snap.measured_spend_usd,
            }),
            Err(e) => Err(format!("exec error: {e}")),
        }
    }

    /// Execute a shell command inside this isolated sandbox + proxy while streaming each stdout/stderr
    /// line via `on_line(is_stderr, line)` in real time.
    pub async fn exec_command_streaming<F>(
        &mut self,
        command: &str,
        rel_cwd: Option<&str>,
        timeout: std::time::Duration,
        on_line: F,
    ) -> Result<ExecOutput, String>
    where
        F: Fn(bool, String) + Send + Sync + 'static,
    {
        let cwd_rel = rel_cwd.unwrap_or("").trim().trim_start_matches('/');
        let target_dir = if cwd_rel.is_empty() || cwd_rel == "." {
            None
        } else {
            let (_base, target) = self.resolve_inside_work_dir(cwd_rel)?;
            Some(target)
        };
        let (shell_prog, shell_args) =
            Self::shell_command_invocation(command, target_dir.as_deref());
        let mut run_env = self.extra_env.clone();
        let venv_python = self.sandbox.paths.root.join("venv").join(if cfg!(windows) {
            "Scripts/python.exe"
        } else {
            "bin/python"
        });
        if !venv_python.is_file() {
            run_env.insert(
                "PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_string(),
                "1".to_string(),
            );
        }
        let started = std::time::Instant::now();
        let res = self
            .sandbox
            .run_command_streaming_timeout(shell_prog, &shell_args, &run_env, timeout, on_line)
            .await;
        let duration_ms = started.elapsed().as_millis() as u64;
        let snap = self.proxy.snapshot();
        self.info.observed_egress_domains = snap.observed_domains.iter().cloned().collect();
        self.info.egress_violations = snap.egress_violations.clone();
        self.info.measured_token_spend_usd = snap.measured_spend_usd;
        self.info.deps_installed = check_deps_installed_for_adapter(
            self.info.adapter,
            &self.sandbox.paths.work_dir,
            &self.sandbox.paths.root,
        );

        match res {
            Ok(out) => Ok(ExecOutput {
                session_id: self.info.session_id.clone(),
                command: command.to_string(),
                cwd_rel: cwd_rel.to_string(),
                exit_code: out.status.code().unwrap_or(-1),
                stdout: truncate_preserve_tail(&String::from_utf8_lossy(&out.stdout), 16384),
                stderr: truncate_preserve_tail(&String::from_utf8_lossy(&out.stderr), 12288),
                duration_ms,
                timed_out: false,
                observed_egress_domains: snap.observed_domains.into_iter().collect(),
                egress_violations: snap.egress_violations,
                measured_token_spend_usd: snap.measured_spend_usd,
            }),
            Err(SandboxError::CommandTimeout(secs)) => Ok(ExecOutput {
                session_id: self.info.session_id.clone(),
                command: command.to_string(),
                cwd_rel: cwd_rel.to_string(),
                exit_code: 124,
                stdout: String::new(),
                stderr: format!(
                    "[TIMEOUT after {secs}s] Process group terminated so the workbench stays responsive.\nTip: Long-running servers (e.g. npm run dev, vite, next dev) should be launched via OPEN TERMINAL instead of one-shot RUN."
                ),
                duration_ms,
                timed_out: true,
                observed_egress_domains: snap.observed_domains.into_iter().collect(),
                egress_violations: snap.egress_violations,
                measured_token_spend_usd: snap.measured_spend_usd,
            }),
            Err(e) => Err(format!("exec error: {e}")),
        }
    }

    /// Execute an arbitrary shell command inside this isolated sandbox + proxy (120s timeout),
    /// optionally anchored to a subdirectory.
    pub async fn exec_command_in(
        &mut self,
        command: &str,
        rel_cwd: Option<&str>,
    ) -> Result<ExecOutput, String> {
        self.exec_command_with_timeout(command, rel_cwd, std::time::Duration::from_secs(120))
            .await
    }

    pub async fn exec_command(&mut self, command: &str) -> Result<ExecOutput, String> {
        self.exec_command_in(command, None).await
    }

    /// Run auto-detected per-language dependency install inside the isolated sandbox (180s timeout).
    pub async fn install_deps(&mut self) -> Result<ExecOutput, String> {
        let Some((_label, cmd)) =
            detect_install_recipe_for_adapter(self.info.adapter, &self.sandbox.paths.work_dir)
        else {
            if self.sandbox.paths.work_dir.join("package.json").is_file()
                && !node_has_dependencies(&self.sandbox.paths.work_dir)
            {
                let snap = self.proxy.snapshot();
                self.info.deps_installed = true;
                return Ok(ExecOutput {
                    session_id: self.info.session_id.clone(),
                    command: "npm install (skipped: zero dependencies)".to_string(),
                    cwd_rel: String::new(),
                    exit_code: 0,
                    stdout: "package.json declares no external dependencies; skipping npm install.
"
                    .to_string(),
                    stderr: String::new(),
                    duration_ms: 0,
                    timed_out: false,
                    observed_egress_domains: snap.observed_domains.into_iter().collect(),
                    egress_violations: snap.egress_violations,
                    measured_token_spend_usd: snap.measured_spend_usd,
                });
            }
            return Err("No automated language recipe detected (no package.json, pyproject.toml, requirements.txt, Cargo.toml, go.mod, or Dockerfile found).".to_string());
        };
        if cmd.starts_with("uv ") {
            match crate::ensure_uv_available(&self.state_dir, self.host_os).await {
                Ok(Some(uv_dir)) => {
                    let venv_bin = self.sandbox.paths.root.join("venv").join(if cfg!(windows) {
                        "Scripts"
                    } else {
                        "bin"
                    });
                    crate::prepend_dirs_to_path(&mut self.extra_env, &[venv_bin, uv_dir]);
                }
                Ok(None) => {}
                Err(reason) => {
                    return Err(format!(
                        "FAIL_PREFLIGHT: uv is required for Python dependency install and auto-bootstrap failed: {reason}"
                    ));
                }
            }
        }
        self.exec_command_with_timeout(&cmd, None, std::time::Duration::from_secs(180))
            .await
    }

    /// Read a text file safely inside work_dir (prevents path traversal).
    pub fn read_sandbox_file(&self, rel_path: &str) -> Result<String, String> {
        let (_base, target) = self.resolve_inside_work_dir(rel_path)?;
        if target.is_dir() {
            let entries = list_top_level(&target);
            return Ok(entries.join("\n"));
        }
        let bytes = fs::read(&target).map_err(|e| format!("read error: {e}"))?;
        Ok(String::from_utf8_lossy(&bytes)
            .chars()
            .take(32768)
            .collect())
    }

    #[cfg(windows)]
    pub fn write_terminal_launcher(&self, initial_cmd: Option<&str>) -> Result<PathBuf, String> {
        let script_path = self.sandbox.paths.tmp_dir.join("repoforge-terminal.cmd");
        let mut body = String::new();
        body.push_str("@echo off\r\n");
        body.push_str(&format!(
            "set \"HOME={}\"\r\n",
            escape_cmd_batch(&self.sandbox.paths.home.display().to_string())
        ));
        body.push_str(&format!(
            "set \"USERPROFILE={}\"\r\n",
            escape_cmd_batch(&self.sandbox.paths.home.display().to_string())
        ));
        body.push_str(&format!(
            "set \"XDG_CONFIG_HOME={}\"\r\n",
            escape_cmd_batch(&self.sandbox.paths.xdg_config.display().to_string())
        ));
        body.push_str(&format!(
            "set \"XDG_DATA_HOME={}\"\r\n",
            escape_cmd_batch(&self.sandbox.paths.xdg_data.display().to_string())
        ));
        body.push_str(&format!(
            "set \"XDG_CACHE_HOME={}\"\r\n",
            escape_cmd_batch(&self.sandbox.paths.xdg_cache.display().to_string())
        ));
        body.push_str(&format!(
            "set \"TMP={}\"\r\n",
            escape_cmd_batch(&self.sandbox.paths.tmp_dir.display().to_string())
        ));
        body.push_str(&format!(
            "set \"TEMP={}\"\r\n",
            escape_cmd_batch(&self.sandbox.paths.tmp_dir.display().to_string())
        ));
        body.push_str(&format!(
            "set \"HTTP_PROXY={}\"\r\n",
            escape_cmd_batch(&self.info.proxy_url)
        ));
        body.push_str(&format!(
            "set \"HTTPS_PROXY={}\"\r\n",
            escape_cmd_batch(&self.info.proxy_url)
        ));
        body.push_str("set \"NO_PROXY=127.0.0.1,localhost,::1\"\r\n");
        body.push_str("set \"no_proxy=127.0.0.1,localhost,::1\"\r\n");
        for (k, v) in &self.extra_env {
            body.push_str(&format!(
                "set \"{}={}\"\r\n",
                escape_cmd_batch(k),
                escape_cmd_batch(v)
            ));
        }
        body.push_str(&format!(
            "cd /d \"{}\"\r\n",
            escape_cmd_batch(&self.sandbox.paths.work_dir.display().to_string())
        ));
        body.push_str("echo === REPOFORGE ISOLATED SANDBOX ===\r\n");
        body.push_str(&format!(
            "echo REPO   : {}\r\n",
            escape_cmd_batch_echo(&self.info.manifest_id)
        ));
        body.push_str(&format!(
            "echo PROXY  : {}\r\n",
            escape_cmd_batch_echo(&self.info.proxy_url)
        ));
        body.push_str(&format!(
            "echo WORK   : {}\r\n",
            escape_cmd_batch_echo(&self.sandbox.paths.work_dir.display().to_string())
        ));
        body.push_str("echo.\r\n");
        body.push_str("echo HOW TO USE:\r\n");
        body.push_str("echo   1. If a server starts below, open its Local URL (e.g. http://localhost:5173) in your browser.\r\n");
        body.push_str("echo   2. A running server stays open in this window while you test -- this is normal.\r\n");
        body.push_str("echo   3. When finished: press Ctrl+C here OR click DESTROY SESSION in RepoForge UI.\r\n");
        body.push_str("echo.\r\n");
        if let Some(cmd) = initial_cmd.map(str::trim).filter(|c| !c.is_empty()) {
            body.push_str(&format!(
                "echo ^>^>^> Running: {}\r\n",
                escape_cmd_batch_echo(cmd)
            ));
            body.push_str("echo.\r\n");
            body.push_str(&format!("call {cmd}\r\n"));
            body.push_str(
                "echo.\r\necho [REPOFORGE] Command finished (exit %ERRORLEVEL%). Interactive sandbox shell is ready -- run more commands, type exit, or close this window to return to RepoForge.\r\n",
            );
        }

        fs::write(&script_path, body)
            .map_err(|e| format!("failed to write terminal launcher: {e}"))?;
        Ok(script_path)
    }

    /// Write a self-contained novice-friendly launcher script inside the sandbox tmp dir
    /// that prints the sandbox banner, optionally executes an initial command, and keeps an
    /// isolated interactive bash shell open (`--noprofile --norc -i`) so host Zsh/Bash dotfiles
    /// can never crash, hijack, or prematurely close the sandbox window.
    #[cfg(not(windows))]
    pub fn write_terminal_launcher(&self, initial_cmd: Option<&str>) -> Result<PathBuf, String> {
        let ext = if cfg!(target_os = "macos") {
            "command"
        } else {
            "sh"
        };
        let script_path = self
            .sandbox
            .paths
            .tmp_dir
            .join(format!("repoforge-terminal.{ext}"));
        let pid_file = self.sandbox.paths.root.join("terminal_pids.txt");
        let short_repo = self
            .info
            .manifest_id
            .rsplit('/')
            .next()
            .unwrap_or(&self.info.manifest_id)
            .replace('\'', "");
        let mut body = String::new();
        body.push_str("#!/usr/bin/env bash\n");
        body.push_str("set +e\n");
        body.push_str(&format!("echo $$ >> '{}'\n", pid_file.display()));
        body.push_str("unset ZDOTDIR ENV BASH_ENV PROMPT_COMMAND\n");
        body.push_str(&format!(
            "export HOME='{}' XDG_CONFIG_HOME='{}' XDG_DATA_HOME='{}' XDG_CACHE_HOME='{}' TMPDIR='{}'\n",
            self.sandbox.paths.home.display(),
            self.sandbox.paths.xdg_config.display(),
            self.sandbox.paths.xdg_data.display(),
            self.sandbox.paths.xdg_cache.display(),
            self.sandbox.paths.tmp_dir.display(),
        ));
        for (k, v) in &self.extra_env {
            let safe_v = v.replace('\'', "'\"'\"'");
            body.push_str(&format!("export {k}='{safe_v}'\n"));
        }
        body.push_str(&format!(
            "export PS1='\\[\\033[1;36m\\][repoforge:{short_repo}:\\W]\\$\\[\\033[0m\\] '\n"
        ));
        body.push_str(&format!(
            "cd '{}' || true\n",
            self.sandbox.paths.work_dir.display()
        ));
        body.push_str("printf '\\033[1;36m=== REPOFORGE ISOLATED SANDBOX ===\\033[0m\\n'\n");
        body.push_str(&format!(
            "printf 'REPO   : %s\\nPROXY  : %s\\nWORK   : %s\\n' '{}' '{}' '{}'\n",
            self.info.manifest_id,
            self.info.proxy_url,
            self.sandbox.paths.work_dir.display(),
        ));
        body.push_str("printf '\\033[1;32mHOW TO USE:\\033[0m\\n'\n");
        body.push_str("printf '  1. If a server starts below, open its Local URL (e.g. http://localhost:5173) in your browser.\\n'\n");
        body.push_str("printf '  2. A running server stays open in this window while you test -- this is normal.\\n'\n");
        body.push_str("printf '  3. When finished: press Ctrl+C here OR click DESTROY SESSION in RepoForge UI\\n'\n");
        body.push_str("printf '     (DESTROY SESSION automatically stops this server, closes this window, and wipes the sandbox).\\n\\n'\n");
        if let Some(cmd) = initial_cmd.map(str::trim).filter(|c| !c.is_empty()) {
            let safe_cmd = cmd.replace('\'', "'\"'\"'");
            body.push_str(&format!(
                "printf '\\033[1;33m>>> Running: %s\\033[0m\\n\\n' '{safe_cmd}'\n"
            ));
            body.push_str(&format!("{cmd}\n"));
            body.push_str(
                "printf '\\n\\033[1;36m[REPOFORGE] Command finished (exit %d). Interactive sandbox shell is ready -- run more commands, type exit, or close this window to return to RepoForge.\\033[0m\\n' \"$?\"\n",
            );
        }
        body.push_str(
            "if command -v bash >/dev/null 2>&1; then exec bash --noprofile --norc -i; else exec sh -i; fi\n",
        );

        fs::write(&script_path, body)
            .map_err(|e| format!("failed to write terminal launcher: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&script_path, fs::Permissions::from_mode(0o700));
        }
        Ok(script_path)
    }

    async fn spawn_and_verify_terminal(
        &mut self,
        bin: &str,
        args: &[&str],
        launcher_str: &str,
        label: &str,
    ) -> Result<String, String> {
        let before_pids = count_terminal_pids(&self.sandbox.paths.root);
        let log_path = self.sandbox.paths.tmp_dir.join("terminal-launch.log");
        let log_file = fs::File::create(&log_path)
            .map_err(|e| format!("failed to create terminal log file: {e}"))?;
        let log_err = log_file
            .try_clone()
            .map_err(|e| format!("failed to clone terminal log handle: {e}"))?;

        let mut cmd = Command::new(bin);
        cmd.args(args);
        if !launcher_str.is_empty() {
            cmd.arg(launcher_str);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::from(log_file))
            .stderr(Stdio::from(log_err))
            .env_remove("KITTY_WINDOW_ID")
            .env_remove("KITTY_PID")
            .env_remove("KITTY_LISTEN_ON")
            .env_remove("KITTY_PUBLIC_KEY");
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("failed to spawn {label}: {e}"))?;
        let _ = self.sandbox.track_pid(child.id());

        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        match child.try_wait() {
            Ok(Some(status)) => {
                let log_excerpt = read_terminal_launch_log(&log_path);
                if !status.success() {
                    let detail = if log_excerpt.is_empty() {
                        String::new()
                    } else {
                        format!(": {log_excerpt}")
                    };
                    return Err(format!(
                        "{label} exited immediately ({status}){detail}. Fallback: use COPY SHELL CMD."
                    ));
                }
                // Some terminals (e.g. gnome-terminal, wezterm, macOS open) hand off to a
                // window server and exit 0. Give the inner launcher script a brief window
                // to record its shell PID before concluding whether launch succeeded.
                if count_terminal_pids(&self.sandbox.paths.root) <= before_pids {
                    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                }
                if count_terminal_pids(&self.sandbox.paths.root) <= before_pids
                    && !log_excerpt.is_empty()
                {
                    return Err(format!(
                        "{label} exited without starting sandbox shell: {log_excerpt}. Fallback: use COPY SHELL CMD."
                    ));
                }
                Ok(format!(
                    "Launched {label} inside isolated sandbox (tracked for clean DESTROY SESSION)."
                ))
            }
            Ok(None) => {
                // Reap the terminal process asynchronously when the user closes it so we
                // never leave <defunct> zombie processes behind.
                tokio::task::spawn_blocking(move || {
                    let _ = child.wait();
                });
                Ok(format!(
                    "Launched {label} inside isolated sandbox (tracked for clean DESTROY SESSION)."
                ))
            }
            Err(e) => Err(format!("failed to verify {label} liveness: {e}")),
        }
    }

    /// Best-effort cross-OS launch of a native host terminal emulator directly inside the isolated sandbox.
    /// Detaches into its own process group, strips parent Kitty session vars, executes via explicit `bash`,
    /// verifies the process stays alive (capturing stderr on immediate exit), and tracks both the terminal
    /// and inner shell PIDs so DESTROY SESSION and GC ORPHANS cleanly close the window with zero residue.
    pub async fn launch_desktop_terminal(
        &mut self,
        initial_cmd: Option<&str>,
    ) -> Result<String, String> {
        let launcher = self.write_terminal_launcher(initial_cmd)?;
        let launcher_str = launcher.display().to_string();

        if let Ok(custom) = std::env::var("REPOFORGE_TERMINAL") {
            let bin = custom.trim();
            if !bin.is_empty() && crate::binary_exists_on_path(bin) {
                let args = terminal_launch_args(bin);
                return self
                    .spawn_and_verify_terminal(
                        bin,
                        args,
                        &launcher_str,
                        &format!("{bin} (REPOFORGE_TERMINAL)"),
                    )
                    .await;
            }
        }

        #[cfg(target_os = "macos")]
        {
            let app = if Path::new("/Applications/iTerm.app").exists() {
                "iTerm"
            } else {
                "Terminal"
            };
            self.spawn_and_verify_terminal(
                "open",
                &["-a", app],
                &launcher_str,
                &format!("macOS {app}"),
            )
            .await
        }

        #[cfg(target_os = "windows")]
        {
            let work = self.sandbox.paths.work_dir.display().to_string();
            if crate::binary_exists_on_path("wt.exe") {
                return self
                    .spawn_and_verify_terminal(
                        "wt.exe",
                        &["-d", &work, "cmd.exe", "/K", &launcher_str],
                        "",
                        "Windows Terminal (wt.exe)",
                    )
                    .await;
            }
            self.spawn_and_verify_terminal(
                "cmd.exe",
                &[
                    "/C",
                    "start",
                    "RepoForge Sandbox",
                    "cmd.exe",
                    "/K",
                    &launcher_str,
                ],
                "",
                "Windows Command Prompt",
            )
            .await
        }

        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            let candidates: &[&str] = &[
                "kitty",
                "alacritty",
                "foot",
                "wezterm",
                "ghostty",
                "gnome-terminal",
                "konsole",
                "xfce4-terminal",
                "xterm",
            ];
            for bin in candidates {
                if crate::binary_exists_on_path(bin) {
                    let args = terminal_launch_args(bin);
                    return self
                        .spawn_and_verify_terminal(bin, args, &launcher_str, bin)
                        .await;
                }
            }
            Err("No supported desktop terminal found on PATH (set REPOFORGE_TERMINAL or use Copy Shell Cmd).".to_string())
        }
    }

    pub fn telemetry(&self) -> repoforge_core::proxy::ProxyTelemetry {
        self.proxy.snapshot()
    }

    pub fn telemetry_handle(
        &self,
    ) -> std::sync::Arc<std::sync::Mutex<repoforge_core::proxy::ProxyTelemetry>> {
        self.proxy.telemetry_handle()
    }

    pub fn bytes_handle(&self) -> std::sync::Arc<std::sync::atomic::AtomicU64> {
        self.proxy.bytes_handle()
    }

    pub fn destroy(self) -> DestroyReport {
        let snap = self.proxy.snapshot();
        self.proxy.shutdown();
        let clean = self.sandbox.teardown().unwrap_or(false);
        DestroyReport {
            session_id: self.info.session_id,
            manifest_id: self.info.manifest_id,
            teardown_diff_clean: clean,
            observed_egress_domains: snap.observed_domains.into_iter().collect(),
            egress_violations: snap.egress_violations,
            measured_token_spend_usd: snap.measured_spend_usd,
        }
    }
}

pub fn terminal_launch_args(bin: &str) -> &'static [&'static str] {
    let base = Path::new(bin)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(bin);
    match base {
        "kitty" => &["--single-instance=no", "--", "bash"],
        "alacritty" => &["-e", "bash"],
        "foot" => &["--", "bash"],
        "wezterm" => &["start", "--", "bash"],
        "ghostty" => &["-e", "bash"],
        "gnome-terminal" => &["--", "bash"],
        "konsole" => &["-e", "bash"],
        "xfce4-terminal" => &["-x", "bash"],
        "xterm" => &["-e", "bash"],
        _ => &["-e", "bash"],
    }
}

fn count_terminal_pids(sandbox_root: &Path) -> usize {
    fs::read_to_string(sandbox_root.join("terminal_pids.txt"))
        .map(|s| s.lines().filter(|l| !l.trim().is_empty()).count())
        .unwrap_or(0)
}

fn read_terminal_launch_log(log_path: &Path) -> String {
    let raw = fs::read_to_string(log_path).unwrap_or_default();
    let trimmed = raw.trim();
    if trimmed.len() <= 600 {
        trimmed.to_string()
    } else {
        let mut start = trimmed.len() - 600;
        while !trimmed.is_char_boundary(start) {
            start += 1;
        }
        trimmed[start..].to_string()
    }
}

#[cfg(windows)]
fn sanitize_cmd_value(value: &str) -> String {
    value.replace(['"', '\r', '\n'], "")
}

#[cfg(windows)]
fn escape_cmd_batch(value: &str) -> String {
    value.replace('%', "%%").replace(['"', '\r', '\n'], "")
}

#[cfg(windows)]
fn escape_cmd_batch_echo(value: &str) -> String {
    value
        .replace('%', "%%")
        .replace('^', "^^")
        .replace('&', "^&")
        .replace('|', "^|")
        .replace('<', "^<")
        .replace('>', "^>")
        .replace(['\r', '\n'], " ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_rustup_toolchain_reads_settings_and_falls_back_to_dir() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(
            tmp.path().join("settings.toml"),
            r#"default_toolchain = "stable-x86_64-unknown-linux-gnu""#,
        )
        .unwrap();
        assert_eq!(
            resolve_rustup_toolchain_from_dir(tmp.path()).as_deref(),
            Some("stable-x86_64-unknown-linux-gnu")
        );

        let tmp2 = tempfile::tempdir().unwrap();
        fs::create_dir_all(
            tmp2.path()
                .join("toolchains/1.100.1-x86_64-unknown-linux-gnu"),
        )
        .unwrap();
        assert_eq!(
            resolve_rustup_toolchain_from_dir(tmp2.path()).as_deref(),
            Some("1.100.1-x86_64-unknown-linux-gnu")
        );
    }

    #[test]
    fn build_language_env_isolates_all_toolchains_for_native_guarded() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = SandboxPaths {
            root: tmp.path().to_path_buf(),
            home: tmp.path().join("home"),
            work_dir: tmp.path().join("work"),
            xdg_config: tmp.path().join("xdg_config"),
            xdg_data: tmp.path().join("xdg_data"),
            xdg_cache: tmp.path().join("xdg_cache"),
            tmp_dir: tmp.path().join("tmp"),
        };
        let env = build_language_env(AdapterKind::NativeGuarded, &paths, "http://127.0.0.1:9999");
        assert!(env.get("CARGO_HOME").unwrap().ends_with("cargo"));
        assert!(env.get("CARGO_TARGET_DIR").unwrap().ends_with("target"));
        assert_eq!(
            env.get("UV_PYTHON_DOWNLOADS").map(String::as_str),
            Some("never")
        );
        assert!(env.contains_key("NPM_CONFIG_CACHE"));
        assert!(env.contains_key("CLAUDE_CONFIG_DIR"));
    }

    #[test]
    fn detect_install_recipe_is_idempotent_for_python_and_rust() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join("pyproject.toml"), "[project]\nname='x'\n").unwrap();
        let (_, cmd) = detect_install_recipe_for_dir(tmp.path()).unwrap();
        assert!(cmd.contains("uv venv --clear"));

        let tmp2 = tempfile::tempdir().unwrap();
        fs::write(tmp2.path().join("Cargo.toml"), "[package]\nname='x'\n").unwrap();
        let (label, cmd2) = detect_install_recipe_for_dir(tmp2.path()).unwrap();
        assert_eq!(label, "cargo check (Rust)");
        assert_eq!(cmd2, "cargo check");
    }

    #[test]
    fn check_deps_installed_guards_node_python_rust_and_allows_reference() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("sandbox");
        let work = root.join("work");
        fs::create_dir_all(&work).unwrap();

        // Reference-only repo (no recipe) -> true
        assert!(check_deps_installed(&work, &root));

        // Zero-dependency Node repo (empty/absent dependencies & devDependencies) -> true without node_modules
        fs::write(work.join("package.json"), r#"{"name":"4ndr0mpv"}"#).unwrap();
        assert!(check_deps_installed(&work, &root));
        assert!(detect_install_recipe_for_adapter(AdapterKind::NodeEphemeral, &work).is_none());

        fs::write(
            work.join("package.json"),
            r#"{"name":"4ndr0mpv","dependencies":{},"devDependencies":{}}"#,
        )
        .unwrap();
        assert!(check_deps_installed(&work, &root));
        assert!(detect_install_recipe_for_adapter(AdapterKind::NodeEphemeral, &work).is_none());

        // Node repo with dependencies and without node_modules -> false; with node_modules -> true
        fs::write(
            work.join("package.json"),
            r#"{"name":"demo","dependencies":{"vite":"^5.0.0"}}"#,
        )
        .unwrap();
        assert!(!check_deps_installed(&work, &root));
        assert!(detect_install_recipe_for_adapter(AdapterKind::NodeEphemeral, &work).is_some());
        fs::create_dir_all(work.join("node_modules")).unwrap();
        assert!(check_deps_installed(&work, &root));
    }

    #[test]
    fn hybrid_uv_python_repo_prioritizes_uv_over_package_lock() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("run");
        let work = root.join("work");
        fs::create_dir_all(&work).unwrap();
        fs::write(work.join("package-lock.json"), "{}").unwrap();
        fs::write(
            work.join("pyproject.toml"),
            "[project]\nname = 'pixelrag'\n",
        )
        .unwrap();

        let (label, cmd) = detect_install_recipe_for_adapter(AdapterKind::UvPython, &work).unwrap();
        assert_eq!(label, "uv pip install (Python)");
        assert!(cmd.contains("uv venv --clear"));

        // Even if node_modules exists, UvPython must still require venv/.
        fs::create_dir_all(work.join("node_modules")).unwrap();
        assert!(!check_deps_installed_for_adapter(
            AdapterKind::UvPython,
            &work,
            &root
        ));
        fs::create_dir_all(root.join("venv")).unwrap();
        assert!(check_deps_installed_for_adapter(
            AdapterKind::UvPython,
            &work,
            &root
        ));
    }

    #[test]
    fn python_recipe_includes_pytest_and_dev_test_extras() {
        let tmp = tempfile::tempdir().unwrap();
        let work = tmp.path();
        fs::write(
            work.join("pyproject.toml"),
            "[project]\nname = 'demo'\n[project.optional-dependencies]\ndev = ['pytest', 'httpx']\ntest = ['pillow']\n",
        )
        .unwrap();

        let (_, cmd) = detect_install_recipe_for_adapter(AdapterKind::UvPython, work).unwrap();
        assert!(cmd.contains("uv venv --clear"));
        assert!(cmd.contains("\".[dev,test]\""));
        assert!(cmd.contains("pytest"));
    }

    #[test]
    fn truncate_preserve_tail_keeps_compiler_error_at_end() {
        let mut big = "Downloading crate v1.0.0\n".repeat(600);
        big.push_str("error[E0425]: cannot find value `zig` in this scope\n");
        let out = truncate_preserve_tail(&big, 2048);
        assert!(out.contains("... [truncated "));
        assert!(out.contains("Downloading crate v1.0.0"));
        assert!(out.contains("error[E0425]: cannot find value `zig` in this scope"));
        assert!(out.chars().count() <= 2048);
    }

    #[test]
    fn container_adapter_with_pyproject_requires_venv_until_installed() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("run");
        let work = root.join("work");
        fs::create_dir_all(&work).unwrap();
        fs::write(
            work.join("pyproject.toml"),
            "[project]
name = 'strix'
[dependency-groups]
dev = ['pytest', 'pytest-asyncio']
",
        )
        .unwrap();

        let (label, cmd) =
            detect_install_recipe_for_adapter(AdapterKind::Container, &work).unwrap();
        assert_eq!(label, "uv pip install (Python)");
        assert!(cmd.contains("--group dev"));
        assert!(cmd.contains("pytest-asyncio"));

        // Must NOT claim deps are ready before venv/ exists!
        assert!(!check_deps_installed_for_adapter(
            AdapterKind::Container,
            &work,
            &root
        ));
        fs::create_dir_all(root.join("venv")).unwrap();
        assert!(check_deps_installed_for_adapter(
            AdapterKind::Container,
            &work,
            &root
        ));
    }

    #[test]
    fn container_adapter_with_dockerfile_remains_ready_without_venv() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("run");
        let work = root.join("work");
        fs::create_dir_all(&work).unwrap();
        fs::write(
            work.join("Dockerfile"),
            "FROM alpine:3.20
",
        )
        .unwrap();
        fs::write(
            work.join("pyproject.toml"),
            "[project]
name = 'x'
",
        )
        .unwrap();

        let (label, _) = detect_install_recipe_for_adapter(AdapterKind::Container, &work).unwrap();
        assert_eq!(label, "container inspect (Podman/Docker)");
        assert!(check_deps_installed_for_adapter(
            AdapterKind::Container,
            &work,
            &root
        ));
    }

    #[test]
    fn build_language_env_sets_pythonnousersite() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = SandboxPaths {
            root: tmp.path().to_path_buf(),
            home: tmp.path().join("home"),
            work_dir: tmp.path().join("work"),
            xdg_config: tmp.path().join("xdg_config"),
            xdg_data: tmp.path().join("xdg_data"),
            xdg_cache: tmp.path().join("xdg_cache"),
            tmp_dir: tmp.path().join("tmp"),
        };
        let env = build_language_env(AdapterKind::Container, &paths, "http://127.0.0.1:9999");
        assert_eq!(env.get("PYTHONNOUSERSITE").map(String::as_str), Some("1"));
    }

    #[test]
    fn terminal_launch_args_uses_single_instance_no_for_kitty_and_explicit_bash() {
        assert_eq!(
            terminal_launch_args("kitty"),
            &["--single-instance=no", "--", "bash"]
        );
        assert_eq!(
            terminal_launch_args("/usr/bin/kitty"),
            &["--single-instance=no", "--", "bash"]
        );
        assert_eq!(terminal_launch_args("alacritty"), &["-e", "bash"]);
        assert_eq!(terminal_launch_args("foot"), &["--", "bash"]);
        assert_eq!(terminal_launch_args("wezterm"), &["start", "--", "bash"]);
        assert_eq!(terminal_launch_args("custom-term"), &["-e", "bash"]);
    }

    #[tokio::test]
    async fn terminal_launcher_script_is_valid_bash_and_detects_immediate_exit() {
        let tmp = tempfile::tempdir().unwrap();
        let raw_toml = r#"
schema_version = "1.0"
id = "test/terminal-probe"
name = "terminal-probe"
category = "test"
subcategory = "agent_skill"
episode = "2026-12-11"
repo_url = "https://github.com/test/terminal-probe"
commit_sha = "1111111111111111111111111111111111111111"
adapter = "agent_skill"
os_matrix = ["linux", "macos", "windows"]
"#;
        let mut manifest = RepoManifest::parse_and_validate(raw_toml).unwrap();
        manifest.provision_cmd = Some(if cfg!(windows) {
            vec!["cmd".into(), "/C".into(), "echo ready > ready.txt".into()]
        } else {
            vec!["sh".into(), "-c".into(), "printf ready > ready.txt".into()]
        });
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut session = LiveTrySession::start(&manifest, tmp.path(), HostOs::current())
            .await
            .expect("start offline session");

        let script = session
            .write_terminal_launcher(Some("echo sandbox-ok"))
            .expect("write terminal launcher");
        let body = fs::read_to_string(&script).unwrap();

        #[cfg(windows)]
        {
            assert_eq!(script.extension().and_then(|s| s.to_str()), Some("cmd"));
            assert!(body.contains("@echo off"));
            assert!(body.contains("REPOFORGE ISOLATED SANDBOX"));
            assert!(body.contains("call echo sandbox-ok"));
        }

        #[cfg(unix)]
        {
            assert!(body.contains("unset ZDOTDIR ENV BASH_ENV PROMPT_COMMAND"));
            assert!(body.contains("exec bash --noprofile --norc -i"));
            assert!(body.contains("terminal_pids.txt"));

            let syntax = Command::new("bash")
                .args(["-n", &script.display().to_string()])
                .status()
                .expect("run bash -n");
            assert!(
                syntax.success(),
                "generated terminal launcher must pass bash -n"
            );

            let fail_res = session
                .spawn_and_verify_terminal(
                    "sh",
                    &["-c", "echo simulated-kitty-crash >&2; exit 1"],
                    "",
                    "fake-kitty",
                )
                .await;
            let err = fail_res.expect_err("immediate non-zero exit must return Err");
            assert!(
                err.contains("exited immediately") && err.contains("simulated-kitty-crash"),
                "unexpected error message: {err}"
            );

            let live_res = session
                .spawn_and_verify_terminal("sh", &["-c", "sleep 2"], "", "fake-live-kitty")
                .await;
            assert!(live_res.is_ok(), "live terminal must succeed: {live_res:?}");
        }

        let report = session.destroy();
        assert!(report.teardown_diff_clean);
    }

    #[test]
    fn detect_install_recipe_supports_go_pnpm_and_yarn() {
        let tmp_go = tempfile::tempdir().unwrap();
        let root_go = tmp_go.path();
        let work_go = root_go.join("work");
        fs::create_dir_all(&work_go).unwrap();
        fs::write(
            work_go.join("go.mod"),
            "module example.com/fzf\n\ngo 1.22\n",
        )
        .unwrap();
        let (label, cmd) =
            detect_install_recipe_for_adapter(AdapterKind::NativeGuarded, &work_go).unwrap();
        assert_eq!(label, "go mod download (Go)");
        assert_eq!(cmd, "go mod download");
        assert!(!check_deps_installed_for_adapter(
            AdapterKind::NativeGuarded,
            &work_go,
            root_go
        ));
        fs::create_dir_all(root_go.join("xdg_cache/gomod")).unwrap();
        assert!(check_deps_installed_for_adapter(
            AdapterKind::NativeGuarded,
            &work_go,
            root_go
        ));

        let tmp_pnpm = tempfile::tempdir().unwrap();
        fs::write(
            tmp_pnpm.path().join("pnpm-lock.yaml"),
            "lockfileVersion: 9\n",
        )
        .unwrap();
        fs::write(
            tmp_pnpm.path().join("package.json"),
            r#"{"dependencies":{"zod":"^3.0.0"}}"#,
        )
        .unwrap();
        let (plabel, pcmd) =
            detect_install_recipe_for_adapter(AdapterKind::NodeEphemeral, tmp_pnpm.path()).unwrap();
        assert_eq!(plabel, "pnpm/npm install (Node.js)");
        assert!(pcmd.contains("pnpm install --frozen-lockfile"));

        let tmp_yarn = tempfile::tempdir().unwrap();
        fs::write(tmp_yarn.path().join("yarn.lock"), "# yarn\n").unwrap();
        fs::write(
            tmp_yarn.path().join("package.json"),
            r#"{"devDependencies":{"vitest":"^1.0.0"}}"#,
        )
        .unwrap();
        let (ylabel, ycmd) =
            detect_install_recipe_for_adapter(AdapterKind::NodeEphemeral, tmp_yarn.path()).unwrap();
        assert_eq!(ylabel, "yarn/npm install (Node.js)");
        assert!(ycmd.contains("yarn install --frozen-lockfile"));
        assert!(pcmd.contains("npx --yes pnpm@9 install --frozen-lockfile"));
        assert!(ycmd.contains("npx --yes yarn@1 install --frozen-lockfile"));
    }

    #[test]
    fn build_language_env_isolates_gocache_and_pins_gotoolchain_local() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = SandboxPaths {
            root: tmp.path().to_path_buf(),
            home: tmp.path().join("home"),
            work_dir: tmp.path().join("work"),
            xdg_config: tmp.path().join("xdg_config"),
            xdg_data: tmp.path().join("xdg_data"),
            xdg_cache: tmp.path().join("xdg_cache"),
            tmp_dir: tmp.path().join("tmp"),
        };
        let env = build_language_env(AdapterKind::NativeGuarded, &paths, "http://127.0.0.1:9999");
        assert_eq!(env.get("GOTOOLCHAIN").map(String::as_str), Some("local"));
        assert_eq!(
            env.get("GOCACHE").map(String::as_str),
            Some(paths.xdg_cache.join("go-build").to_string_lossy().as_ref())
        );
    }

    #[test]
    fn monorepo_workspaces_require_node_install_even_with_empty_root_deps() {
        // Array form: "workspaces": ["packages/*"]
        let tmp_arr = tempfile::tempdir().unwrap();
        let root_arr = tmp_arr.path();
        let work_arr = root_arr.join("work");
        fs::create_dir_all(&work_arr).unwrap();
        fs::write(
            work_arr.join("package.json"),
            r#"{"name":"mono-arr","private":true,"workspaces":["packages/*"],"dependencies":{},"devDependencies":{}}"#,
        )
        .unwrap();
        assert!(detect_install_recipe_for_adapter(AdapterKind::NodeEphemeral, &work_arr).is_some());
        assert!(!check_deps_installed_for_adapter(
            AdapterKind::NodeEphemeral,
            &work_arr,
            root_arr
        ));

        // Object form: "workspaces": { "packages": ["apps/*"] }
        let tmp_obj = tempfile::tempdir().unwrap();
        fs::write(
            tmp_obj.path().join("package.json"),
            r#"{"name":"mono-obj","private":true,"workspaces":{"packages":["apps/*"]}}"#,
        )
        .unwrap();
        assert!(
            detect_install_recipe_for_adapter(AdapterKind::NodeEphemeral, tmp_obj.path()).is_some()
        );

        // pnpm-workspace.yaml with empty root package.json
        let tmp_pnpm = tempfile::tempdir().unwrap();
        fs::write(
            tmp_pnpm.path().join("pnpm-workspace.yaml"),
            "packages:
  - 'packages/*'
",
        )
        .unwrap();
        fs::write(
            tmp_pnpm.path().join("package.json"),
            r#"{"name":"mono-pnpm"}"#,
        )
        .unwrap();
        assert!(
            detect_install_recipe_for_adapter(AdapterKind::NodeEphemeral, tmp_pnpm.path())
                .is_some()
        );
    }

    #[test]
    fn oversized_package_json_fails_safe_to_requiring_install() {
        let tmp = tempfile::tempdir().unwrap();
        let padding = " ".repeat(MAX_PACKAGE_JSON_BYTES + 128);
        fs::write(
            tmp.path().join("package.json"),
            format!(r#"{{"name":"oversized"{padding}}}"#),
        )
        .unwrap();
        assert!(node_has_dependencies(tmp.path()));
    }
}
