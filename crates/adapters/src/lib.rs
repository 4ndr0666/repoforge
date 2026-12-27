//! repoforge-adapters: pluggable runtime adapters with strict
//! preflight -> provision -> smoke_probe -> teardown lifecycle + interactive TrySession recipes.

pub mod brief;
pub mod provisioner;
pub mod recipes;

use chrono::Utc;
use repoforge_core::manifest::{sha256_hex, RepoManifest};
use repoforge_core::proxy::{EgressBudgetProxy, ProxyPolicy};
use repoforge_core::sandbox::SandboxRun;
use repoforge_core::scorecard::{
    ScoreBreakdown, Scorecard, AI_DISCLOSURE_FOOTER, SCORECARD_SCHEMA_VERSION,
};
use repoforge_core::verdict::{AdapterKind, HostOs, Verdict};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Instant;

pub const ADAPTER_API_VERSION: &str = repoforge_core::CRATE_VERSION;

pub fn binary_exists_on_path(bin: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(bin);
        if cand.is_file() {
            return true;
        }
        #[cfg(windows)]
        {
            let cand_exe = dir.join(format!("{bin}.exe"));
            if cand_exe.is_file() {
                return true;
            }
        }
    }
    false
}

/// Detect OCI backend per locked decision D2: rootless podman first on Linux, docker fallback.
pub fn detect_container_runtime(host_os: HostOs) -> Option<&'static str> {
    match host_os {
        HostOs::Linux => {
            if binary_exists_on_path("podman") {
                Some("podman")
            } else if binary_exists_on_path("docker") {
                Some("docker")
            } else {
                None
            }
        }
        HostOs::Macos | HostOs::Windows => {
            if binary_exists_on_path("docker") {
                Some("docker")
            } else if binary_exists_on_path("podman") {
                Some("podman")
            } else {
                None
            }
        }
    }
}

fn uv_binary_name() -> &'static str {
    if cfg!(windows) {
        "uv.exe"
    } else {
        "uv"
    }
}

/// Managed isolated venv bin directory inside RepoForge's state_dir for auto-bootstrapped `uv`.
pub fn managed_uv_venv_bin_dir(state_dir: &Path) -> PathBuf {
    state_dir
        .join("tools")
        .join("uv-venv")
        .join(if cfg!(windows) { "Scripts" } else { "bin" })
}

/// Managed standalone bin directory inside RepoForge's state_dir for fallback `uv` install.
pub fn managed_uv_standalone_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("tools").join("bin")
}

fn resolve_absolute_dir(dir: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(dir) {
        canon
    } else if dir.is_absolute() {
        dir.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(dir)
    } else {
        dir.to_path_buf()
    }
}

/// Search RepoForge's managed tool cache and standard user-local install directories
/// (`~/.local/bin`, `~/.cargo/bin`, `%USERPROFILE%\.local\bin`, `%USERPROFILE%\.cargo\bin`)
/// for an existing `uv` binary that may not be present on a non-login shell's `PATH`.
pub fn find_uv_bin_dir(state_dir: &Path) -> Option<PathBuf> {
    let bin = uv_binary_name();
    let mut candidates = vec![
        managed_uv_venv_bin_dir(state_dir),
        managed_uv_standalone_dir(state_dir),
    ];
    if let Ok(home) = std::env::var("HOME") {
        let h = PathBuf::from(home);
        candidates.push(h.join(".local").join("bin"));
        candidates.push(h.join(".cargo").join("bin"));
    }
    if let Ok(profile) = std::env::var("USERPROFILE") {
        let h = PathBuf::from(profile);
        candidates.push(h.join(".local").join("bin"));
        candidates.push(h.join(".cargo").join("bin"));
    }
    for dir in candidates {
        if dir.join(bin).is_file() {
            return Some(resolve_absolute_dir(&dir));
        }
    }
    None
}

/// Cross-platform `PATH` prepender using `std::env::join_paths` (`:` on Unix, `;` on Windows).
pub fn prepend_dirs_to_path(extra_env: &mut BTreeMap<String, String>, dirs: &[PathBuf]) {
    if dirs.is_empty() {
        return;
    }
    let existing: Vec<PathBuf> = extra_env
        .get("PATH")
        .map(std::ffi::OsStr::new)
        .map(|s| std::env::split_paths(s).collect())
        .or_else(|| std::env::var_os("PATH").map(|s| std::env::split_paths(&s).collect()))
        .unwrap_or_default();

    let mut combined: Vec<PathBuf> = Vec::with_capacity(dirs.len() + existing.len());
    for d in dirs {
        let abs = resolve_absolute_dir(d);
        if !combined.iter().any(|p| p == &abs) {
            combined.push(abs);
        }
    }
    for d in existing {
        if !combined.iter().any(|p| p == &d) {
            combined.push(d);
        }
    }
    if let Ok(joined) = std::env::join_paths(combined) {
        extra_env.insert("PATH".to_string(), joined.to_string_lossy().into_owned());
    }
}

/// Cross-platform `uv` dependency guardrail:
/// 1. Returns `Ok(None)` if `uv` is already available on host `PATH`.
/// 2. Returns `Ok(Some(bin_dir))` if found in RepoForge's managed tool cache or `~/.local/bin`/`~/.cargo/bin`.
/// 3. Otherwise auto-bootstraps `uv` inside `<state_dir>/tools/` with zero host pollution:
///    - Primary: `python3`/`python -m venv <state_dir>/tools/uv-venv` + `pip install uv` (Linux/macOS/Windows, PEP 668 safe).
///    - Fallback: official Astral unmanaged installer with `UV_UNMANAGED_INSTALL=<state_dir>/tools/bin` + `UV_NO_MODIFY_PATH=1`.
fn format_cmd_output(o: &std::process::Output) -> String {
    let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
    let out = String::from_utf8_lossy(&o.stdout).trim().to_string();
    let raw = if !err.is_empty() { err } else { out };
    let chars: Vec<char> = raw.chars().collect();
    if chars.len() > 240 {
        let tail: String = chars[chars.len() - 240..].iter().collect();
        format!("...{tail}")
    } else {
        raw
    }
}

pub async fn ensure_uv_available(
    state_dir: &Path,
    host_os: HostOs,
) -> Result<Option<PathBuf>, String> {
    if binary_exists_on_path("uv") {
        return Ok(None);
    }
    if let Some(dir) = find_uv_bin_dir(state_dir) {
        return Ok(Some(dir));
    }

    let abs_state = resolve_absolute_dir(state_dir);
    let tools_dir = abs_state.join("tools");
    std::fs::create_dir_all(&tools_dir)
        .map_err(|e| format!("failed to create managed tools dir: {e}"))?;

    let mut errors = Vec::new();

    // Strategy 1 (Primary): Cross-platform isolated Python venv bootstrap (`pypi.org` / `files.pythonhosted.org`).
    let python_bin = ["python3", "python"]
        .into_iter()
        .find(|b| binary_exists_on_path(b));
    if let Some(py) = python_bin {
        let venv_dir = tools_dir.join("uv-venv");
        let venv_out = tokio::process::Command::new(py)
            .args(["-m", "venv"])
            .arg(&venv_dir)
            .output()
            .await;
        match venv_out {
            Ok(o) if o.status.success() => {
                let venv_bin = managed_uv_venv_bin_dir(&abs_state);
                let venv_py = venv_bin.join(if cfg!(windows) {
                    "python.exe"
                } else {
                    "python"
                });
                let pip_out = tokio::process::Command::new(&venv_py)
                    .args([
                        "-m",
                        "pip",
                        "install",
                        "--disable-pip-version-check",
                        "--no-input",
                        "--quiet",
                        "uv",
                    ])
                    .output()
                    .await;
                match pip_out {
                    Ok(po) if po.status.success() && venv_bin.join(uv_binary_name()).is_file() => {
                        return Ok(Some(resolve_absolute_dir(&venv_bin)));
                    }
                    Ok(po) => {
                        errors.push(format!(
                            "pip install uv exited {:?}: {}",
                            po.status.code(),
                            format_cmd_output(&po)
                        ));
                    }
                    Err(e) => errors.push(format!("pip spawn error: {e}")),
                }
            }
            Ok(o) => {
                errors.push(format!(
                    "{py} -m venv exited {:?}: {}",
                    o.status.code(),
                    format_cmd_output(&o)
                ));
                // Strategy 1b (Debian/Ubuntu ensurepip-free fallback): install uv directly into
                // `<state_dir>/tools/uv-venv` via `pip install --prefix` (uv ships as a self-contained binary).
                let _ = std::fs::remove_dir_all(&venv_dir);
                let _ = std::fs::create_dir_all(&venv_dir);
                let pip_prefix = tokio::process::Command::new(py)
                    .args([
                        "-m",
                        "pip",
                        "install",
                        "--disable-pip-version-check",
                        "--no-input",
                        "--quiet",
                        "--no-warn-script-location",
                        "--prefix",
                    ])
                    .arg(&venv_dir)
                    .arg("uv")
                    .output()
                    .await;
                match pip_prefix {
                    Ok(po) if po.status.success() => {
                        let bin_candidates = [
                            managed_uv_venv_bin_dir(&abs_state),
                            venv_dir.join("local").join("bin"),
                        ];
                        for cand in bin_candidates {
                            if cand.join(uv_binary_name()).is_file() {
                                return Ok(Some(resolve_absolute_dir(&cand)));
                            }
                        }
                        errors.push(
                            "pip --prefix uv succeeded but uv binary was not found in prefix bin"
                                .to_string(),
                        );
                    }
                    Ok(po) => {
                        errors.push(format!(
                            "{py} -m pip --prefix uv exited {:?}: {}",
                            po.status.code(),
                            format_cmd_output(&po)
                        ));
                    }
                    Err(e) => errors.push(format!("{py} -m pip --prefix spawn error: {e}")),
                }
            }
            Err(e) => errors.push(format!("{py} -m venv spawn error: {e}")),
        }
    } else {
        errors.push("python3/python not found on PATH".to_string());
    }

    // Strategy 2 (Fallback): Official Astral unmanaged installer into `<state_dir>/tools/bin`.
    let standalone_bin = managed_uv_standalone_dir(&abs_state);
    std::fs::create_dir_all(&standalone_bin)
        .map_err(|e| format!("failed to create standalone uv dir: {e}"))?;

    match host_os {
        HostOs::Linux | HostOs::Macos => {
            if binary_exists_on_path("curl") && binary_exists_on_path("sh") {
                let out = tokio::process::Command::new("sh")
                    .args(["-c", "curl -LsSf https://astral.sh/uv/install.sh | sh"])
                    .env("UV_UNMANAGED_INSTALL", &standalone_bin)
                    .env("UV_NO_MODIFY_PATH", "1")
                    .output()
                    .await;
                match out {
                    Ok(o) if o.status.success() && standalone_bin.join("uv").is_file() => {
                        return Ok(Some(resolve_absolute_dir(&standalone_bin)));
                    }
                    Ok(o) => errors.push(format!(
                        "astral install.sh exited {:?}: {}",
                        o.status.code(),
                        format_cmd_output(&o)
                    )),
                    Err(e) => errors.push(format!("astral install.sh spawn error: {e}")),
                }
            } else {
                errors.push("curl/sh not available for fallback uv installer".to_string());
            }
        }
        HostOs::Windows => {
            if binary_exists_on_path("powershell") {
                let out = tokio::process::Command::new("powershell")
                    .args([
                        "-NoProfile",
                        "-ExecutionPolicy",
                        "Bypass",
                        "-Command",
                        "irm https://astral.sh/uv/install.ps1 | iex",
                    ])
                    .env("UV_UNMANAGED_INSTALL", &standalone_bin)
                    .env("UV_NO_MODIFY_PATH", "1")
                    .output()
                    .await;
                match out {
                    Ok(o) if o.status.success() && standalone_bin.join("uv.exe").is_file() => {
                        return Ok(Some(resolve_absolute_dir(&standalone_bin)));
                    }
                    Ok(o) => errors.push(format!(
                        "astral install.ps1 exited {:?}: {}",
                        o.status.code(),
                        format_cmd_output(&o)
                    )),
                    Err(e) => errors.push(format!("astral install.ps1 spawn error: {e}")),
                }
            } else {
                errors.push("powershell not available for fallback uv installer".to_string());
            }
        }
    }

    Err(errors.join("; "))
}

pub const MANAGED_ZIG_VERSION: &str = "0.16.0";
pub const MANAGED_GO_VERSION: &str = "1.24.2";

fn exe_name(bin: &str) -> String {
    if cfg!(windows) && !bin.ends_with(".exe") {
        format!("{bin}.exe")
    } else {
        bin.to_string()
    }
}

/// Managed directory inside RepoForge's `state_dir` for auto-bootstrapped Zig (`0.16.0`).
pub fn managed_zig_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("tools").join("zig")
}

/// Managed directory inside RepoForge's `state_dir` for auto-bootstrapped Go.
pub fn managed_go_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("tools").join("go")
}

/// Managed Go `bin` directory inside RepoForge's `state_dir`.
pub fn managed_go_bin_dir(state_dir: &Path) -> PathBuf {
    managed_go_dir(state_dir).join("bin")
}

/// Managed isolated venv bin directory inside RepoForge's `state_dir` for Python CLI tools (`yt-dlp`, `whisper`).
pub fn managed_py_tools_bin_dir(state_dir: &Path) -> PathBuf {
    state_dir
        .join("tools")
        .join("py-tools")
        .join(if cfg!(windows) { "Scripts" } else { "bin" })
}

/// Search RepoForge's managed tool caches and standard user-local install directories
/// (`~/.local/bin`, `~/.cargo/bin`, `%USERPROFILE%\.local\bin`, `%USERPROFILE%\.cargo\bin`)
/// for an existing binary that may be absent from a non-login shell's `PATH`.
pub fn find_managed_or_user_bin_dir(bin: &str, state_dir: &Path) -> Option<PathBuf> {
    let fname = exe_name(bin);
    let mut candidates = vec![
        managed_uv_venv_bin_dir(state_dir),
        state_dir
            .join("tools")
            .join("uv-venv")
            .join("local")
            .join("bin"),
        managed_py_tools_bin_dir(state_dir),
        managed_zig_dir(state_dir),
        managed_go_bin_dir(state_dir),
        managed_uv_standalone_dir(state_dir),
    ];
    if let Ok(home) = std::env::var("HOME") {
        let h = PathBuf::from(home);
        candidates.push(h.join(".local").join("bin"));
        candidates.push(h.join(".cargo").join("bin"));
    }
    if let Ok(profile) = std::env::var("USERPROFILE") {
        let h = PathBuf::from(profile);
        candidates.push(h.join(".local").join("bin"));
        candidates.push(h.join(".cargo").join("bin"));
    }
    for dir in candidates {
        if dir.join(&fname).is_file() {
            return Some(resolve_absolute_dir(&dir));
        }
    }
    None
}

/// Compute the official ziglang.org download URL for the host OS/architecture (`0.16.0`).
pub fn zig_download_url(host_os: HostOs, arch: &str) -> Result<String, String> {
    let zig_arch = match arch {
        "x86_64" => "x86_64",
        "aarch64" => "aarch64",
        other => {
            return Err(format!(
                "unsupported CPU architecture for Zig auto-bootstrap: {other}"
            ))
        }
    };
    let (zig_os, ext) = match host_os {
        HostOs::Linux => ("linux", "tar.xz"),
        HostOs::Macos => ("macos", "tar.xz"),
        HostOs::Windows => ("windows", "zip"),
    };
    Ok(format!(
        "https://ziglang.org/download/{MANAGED_ZIG_VERSION}/zig-{zig_arch}-{zig_os}-{MANAGED_ZIG_VERSION}.{ext}"
    ))
}

/// Cross-platform `zig` (`0.16.0`) auto-bootstrap guardrail into `<state_dir>/tools/zig`
/// with zero host pollution.
pub async fn ensure_zig_available(
    state_dir: &Path,
    host_os: HostOs,
) -> Result<Option<PathBuf>, String> {
    if binary_exists_on_path("zig") {
        return Ok(None);
    }
    if let Some(dir) = find_managed_or_user_bin_dir("zig", state_dir) {
        return Ok(Some(dir));
    }

    let abs_state = resolve_absolute_dir(state_dir);
    let zig_dir = managed_zig_dir(&abs_state);
    std::fs::create_dir_all(&zig_dir)
        .map_err(|e| format!("failed to create managed zig dir: {e}"))?;

    let url = zig_download_url(host_os, std::env::consts::ARCH)?;
    let zig_bin = zig_dir.join(exe_name("zig"));

    match host_os {
        HostOs::Linux | HostOs::Macos => {
            if !binary_exists_on_path("curl") || !binary_exists_on_path("tar") {
                return Err("curl and tar are required to auto-bootstrap Zig 0.16.0".to_string());
            }
            let zig_dir_str = zig_dir.display().to_string();
            let out = tokio::process::Command::new("sh")
                .args([
                    "-c",
                    "curl -fsSL --proto '=https' --tlsv1.2 -- \"$1\" | tar -xJ --strip-components=1 -C \"$2\"",
                    "--",
                    &url,
                    &zig_dir_str,
                ])
                .output()
                .await
                .map_err(|e| format!("zig bootstrap spawn error: {e}"))?;
            if out.status.success() && zig_bin.is_file() {
                return Ok(Some(resolve_absolute_dir(&zig_dir)));
            }
            let _ = std::fs::remove_dir_all(&zig_dir);
            Err(format!(
                "zig {MANAGED_ZIG_VERSION} download/extract exited {:?}: {}",
                out.status.code(),
                String::from_utf8_lossy(&out.stderr).trim()
            ))
        }
        HostOs::Windows => {
            if !binary_exists_on_path("powershell") {
                return Err(
                    "powershell is required to auto-bootstrap Zig 0.16.0 on Windows".to_string(),
                );
            }
            let ps_script = format!(
                "$zip = Join-Path '{}' 'zig.zip'; Invoke-WebRequest -UseBasicParsing -Uri '{}' -OutFile $zip; Expand-Archive -Path $zip -DestinationPath '{}' -Force; Remove-Item $zip -Force; $sub = Get-ChildItem '{}' -Directory | Select-Object -First 1; if ($sub) {{ Copy-Item (Join-Path $sub.FullName '*') '{}' -Recurse -Force }}",
                zig_dir.display(),
                url,
                zig_dir.display(),
                zig_dir.display(),
                zig_dir.display()
            );
            let out = tokio::process::Command::new("powershell")
                .args([
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-Command",
                    &ps_script,
                ])
                .output()
                .await
                .map_err(|e| format!("zig bootstrap powershell spawn error: {e}"))?;
            if out.status.success() && zig_bin.is_file() {
                return Ok(Some(resolve_absolute_dir(&zig_dir)));
            }
            let _ = std::fs::remove_dir_all(&zig_dir);
            Err(format!(
                "zig {MANAGED_ZIG_VERSION} Windows bootstrap exited {:?}: {}",
                out.status.code(),
                String::from_utf8_lossy(&out.stderr).trim()
            ))
        }
    }
}

/// Compute the official go.dev download URL for the host OS/architecture.
pub fn go_download_url(host_os: HostOs, arch: &str) -> Result<String, String> {
    let go_arch = match arch {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => {
            return Err(format!(
                "unsupported CPU architecture for Go auto-bootstrap: {other}"
            ))
        }
    };
    let (go_os, ext) = match host_os {
        HostOs::Linux => ("linux", "tar.gz"),
        HostOs::Macos => ("darwin", "tar.gz"),
        HostOs::Windows => ("windows", "zip"),
    };
    Ok(format!(
        "https://go.dev/dl/go{MANAGED_GO_VERSION}.{go_os}-{go_arch}.{ext}"
    ))
}

/// Cross-platform `go` auto-bootstrap guardrail into `<state_dir>/tools/go/bin`
/// with zero host pollution.
pub async fn ensure_go_available(
    state_dir: &Path,
    host_os: HostOs,
) -> Result<Option<PathBuf>, String> {
    if binary_exists_on_path("go") {
        return Ok(None);
    }
    if let Some(dir) = find_managed_or_user_bin_dir("go", state_dir) {
        return Ok(Some(dir));
    }

    let abs_state = resolve_absolute_dir(state_dir);
    let go_dir = managed_go_dir(&abs_state);
    let go_bin_dir = managed_go_bin_dir(&abs_state);
    std::fs::create_dir_all(&go_dir)
        .map_err(|e| format!("failed to create managed go dir: {e}"))?;

    let url = go_download_url(host_os, std::env::consts::ARCH)?;
    let go_bin = go_bin_dir.join(exe_name("go"));

    match host_os {
        HostOs::Linux | HostOs::Macos => {
            if !binary_exists_on_path("curl") || !binary_exists_on_path("tar") {
                return Err(format!(
                    "curl and tar are required to auto-bootstrap Go {MANAGED_GO_VERSION}"
                ));
            }
            let go_dir_str = go_dir.display().to_string();
            let out = tokio::process::Command::new("sh")
                .args([
                    "-c",
                    "curl -fsSL --proto '=https' --tlsv1.2 -- \"$1\" | tar -xz --strip-components=1 -C \"$2\"",
                    "--",
                    &url,
                    &go_dir_str,
                ])
                .output()
                .await
                .map_err(|e| format!("go bootstrap spawn error: {e}"))?;
            if out.status.success() && go_bin.is_file() {
                return Ok(Some(resolve_absolute_dir(&go_bin_dir)));
            }
            let _ = std::fs::remove_dir_all(&go_dir);
            Err(format!(
                "go {MANAGED_GO_VERSION} download/extract exited {:?}: {}",
                out.status.code(),
                String::from_utf8_lossy(&out.stderr).trim()
            ))
        }
        HostOs::Windows => {
            if !binary_exists_on_path("powershell") {
                return Err(format!(
                    "powershell is required to auto-bootstrap Go {MANAGED_GO_VERSION} on Windows"
                ));
            }
            let ps_script = format!(
                "$zip = Join-Path '{}' 'go.zip'; Invoke-WebRequest -UseBasicParsing -Uri '{}' -OutFile $zip; Expand-Archive -Path $zip -DestinationPath '{}' -Force; Remove-Item $zip -Force; $sub = Join-Path '{}' 'go'; if (Test-Path $sub) {{ Copy-Item (Join-Path $sub '*') '{}' -Recurse -Force; Remove-Item $sub -Recurse -Force }}",
                go_dir.display(),
                url,
                go_dir.display(),
                go_dir.display(),
                go_dir.display()
            );
            let out = tokio::process::Command::new("powershell")
                .args([
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-Command",
                    &ps_script,
                ])
                .output()
                .await
                .map_err(|e| format!("go bootstrap powershell spawn error: {e}"))?;
            if out.status.success() && go_bin.is_file() {
                return Ok(Some(resolve_absolute_dir(&go_bin_dir)));
            }
            let _ = std::fs::remove_dir_all(&go_dir);
            Err(format!(
                "go {MANAGED_GO_VERSION} Windows bootstrap exited {:?}: {}",
                out.status.code(),
                String::from_utf8_lossy(&out.stderr).trim()
            ))
        }
    }
}

/// Extra `uv pip install` flags for heavy ML CLI packages so Linux sandboxes install
/// compact CPU-only PyTorch wheels instead of multi-gigabyte CUDA runtimes.
pub fn uv_pip_install_extra_args(pip_pkg: &str, host_os: HostOs) -> &'static [&'static str] {
    if pip_pkg == "openai-whisper" && host_os == HostOs::Linux {
        &[
            "--extra-index-url",
            "https://download.pytorch.org/whl/cpu",
            "--index-strategy",
            "unsafe-best-match",
        ]
    } else {
        &[]
    }
}

/// Cross-platform isolated Python CLI tool guardrail (`yt-dlp`, `whisper`) inside `<state_dir>/tools/py-tools`.
pub async fn ensure_python_cli_tool(
    bin: &str,
    pip_pkg: &str,
    state_dir: &Path,
) -> Result<Option<PathBuf>, String> {
    if binary_exists_on_path(bin) {
        return Ok(None);
    }
    if let Some(dir) = find_managed_or_user_bin_dir(bin, state_dir) {
        return Ok(Some(dir));
    }
    let abs_state = resolve_absolute_dir(state_dir);
    let venv_dir = abs_state.join("tools").join("py-tools");
    let venv_bin = managed_py_tools_bin_dir(&abs_state);
    let py = ["python3", "python"]
        .into_iter()
        .find(|b| binary_exists_on_path(b))
        .ok_or_else(|| format!("python3/python not found on PATH to auto-bootstrap {bin}"))?;

    let venv_py = venv_bin.join(if cfg!(windows) {
        "python.exe"
    } else {
        "python"
    });

    // Primary path: use `uv` (already on PATH or auto-bootstrapped) so Debian/Ubuntu hosts
    // without `python3-venv`/`ensurepip` still bootstrap Python CLI tools cleanly.
    let uv_bin: Option<PathBuf> = if binary_exists_on_path("uv") {
        Some(PathBuf::from(uv_binary_name()))
    } else if let Ok(Some(dir)) = ensure_uv_available(&abs_state, HostOs::current()).await {
        Some(dir.join(uv_binary_name()))
    } else {
        None
    };

    if let Some(uv) = uv_bin {
        if !venv_py.is_file() {
            let _ = std::fs::remove_dir_all(&venv_dir);
            let o = tokio::process::Command::new(&uv)
                .args(["venv", "--clear"])
                .arg(&venv_dir)
                .output()
                .await
                .map_err(|e| format!("uv venv spawn error: {e}"))?;
            if !o.status.success() {
                return Err(format!("uv venv failed: {}", format_cmd_output(&o)));
            }
        }
        let cache_dir = abs_state.join("tools").join("py-tools-cache");
        let _ = std::fs::create_dir_all(&cache_dir);
        let extra_args = uv_pip_install_extra_args(pip_pkg, HostOs::current());
        let po = tokio::process::Command::new(&uv)
            .env("UV_CACHE_DIR", &cache_dir)
            .args(["pip", "install", "--no-cache", "--python"])
            .arg(&venv_py)
            .args(extra_args)
            .arg(pip_pkg)
            .output()
            .await
            .map_err(|e| {
                let _ = std::fs::remove_dir_all(&cache_dir);
                format!("uv pip install {pip_pkg} spawn error: {e}")
            })?;
        let _ = std::fs::remove_dir_all(&cache_dir);
        if po.status.success() && venv_bin.join(exe_name(bin)).is_file() {
            return Ok(Some(resolve_absolute_dir(&venv_bin)));
        }
        return Err(format!(
            "uv pip install {pip_pkg} exited {:?}: {}",
            po.status.code(),
            format_cmd_output(&po)
        ));
    }

    // Fallback path: standard `python3 -m venv` + `pip install`.
    if !venv_bin.is_dir() {
        let o = tokio::process::Command::new(py)
            .args(["-m", "venv"])
            .arg(&venv_dir)
            .output()
            .await
            .map_err(|e| format!("py-tools venv spawn error: {e}"))?;
        if !o.status.success() {
            return Err(format!("{py} -m venv failed: {}", format_cmd_output(&o)));
        }
    }
    let po = tokio::process::Command::new(&venv_py)
        .args([
            "-m",
            "pip",
            "install",
            "--disable-pip-version-check",
            "--no-input",
            "--quiet",
            pip_pkg,
        ])
        .output()
        .await
        .map_err(|e| format!("pip install {pip_pkg} spawn error: {e}"))?;
    if po.status.success() && venv_bin.join(exe_name(bin)).is_file() {
        Ok(Some(resolve_absolute_dir(&venv_bin)))
    } else {
        Err(format!(
            "pip install {pip_pkg} exited {:?}: {}",
            po.status.code(),
            format_cmd_output(&po)
        ))
    }
}

/// Unified cross-platform pre-flight binary guardrail:
/// - Checks host `PATH`, RepoForge's managed `<state_dir>/tools/*`, and `~/.local/bin`/`~/.cargo/bin`.
/// - Auto-bootstraps `uv`, `zig` (`0.16.0`), `yt-dlp`, and `whisper` into `<state_dir>/tools/` with zero host pollution.
/// - Fails closed with an actionable message for system/kernel binaries (`git`, `cargo`, `node`, `ffmpeg`, `swift`, `podman|docker`).
pub async fn ensure_preflight_binary(
    bin: &str,
    state_dir: &Path,
    host_os: HostOs,
) -> Result<Option<PathBuf>, String> {
    if bin == "podman|docker" {
        return if detect_container_runtime(host_os).is_some() {
            Ok(None)
        } else {
            Err("neither podman nor docker found on PATH".to_string())
        };
    }
    if binary_exists_on_path(bin) {
        return Ok(None);
    }
    if host_os == HostOs::Windows && bin == "python3" && binary_exists_on_path("python") {
        return Ok(None);
    }
    if let Some(dir) = find_managed_or_user_bin_dir(bin, state_dir) {
        return Ok(Some(dir));
    }
    match bin {
        "uv" => ensure_uv_available(state_dir, host_os).await,
        "zig" => ensure_zig_available(state_dir, host_os).await,
        "go" => ensure_go_available(state_dir, host_os).await,
        "yt-dlp" => ensure_python_cli_tool("yt-dlp", "yt-dlp", state_dir).await,
        "whisper" => ensure_python_cli_tool("whisper", "openai-whisper", state_dir).await,
        _ => Err("not found on PATH or user-local tool dirs".to_string()),
    }
}

pub async fn execute_manifest(
    manifest: &RepoManifest,
    raw_manifest_bytes: &[u8],
    state_dir: &Path,
    host_os: HostOs,
) -> Scorecard {
    execute_manifest_with_active(
        manifest,
        raw_manifest_bytes,
        state_dir,
        host_os,
        &std::collections::BTreeSet::new(),
    )
    .await
}

pub async fn execute_manifest_with_active(
    manifest: &RepoManifest,
    raw_manifest_bytes: &[u8],
    state_dir: &Path,
    host_os: HostOs,
    active_session_ids: &std::collections::BTreeSet<String>,
) -> Scorecard {
    let started = Instant::now();
    let manifest_sha = sha256_hex(raw_manifest_bytes);

    let make_card = |verdict: Verdict,
                     missing_prereqs: usize,
                     observed: Vec<String>,
                     violations: Vec<String>,
                     spend: f64,
                     teardown_clean: bool,
                     peak_rss_bytes: u64,
                     peak_disk_bytes: u64,
                     summary: String| {
        let cold_setup_ms = started.elapsed().as_millis() as u64;
        let rubric = ScoreBreakdown::compute(
            verdict,
            cold_setup_ms,
            missing_prereqs,
            &manifest.os_matrix,
            &violations,
            teardown_clean,
        );
        Scorecard {
            schema_version: SCORECARD_SCHEMA_VERSION.to_string(),
            manifest_id: manifest.id.clone(),
            repo_description: manifest
                .notes
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            manifest_sha256: manifest_sha.clone(),
            repo_commit_sha: manifest.commit_sha.clone(),
            host_os_arch: HostOs::os_arch_string(),
            verdict,
            rubric,
            cold_setup_ms,
            peak_rss_bytes,
            peak_disk_bytes,
            declared_egress_domains: manifest.declared_egress_domains.clone(),
            observed_egress_domains: observed,
            egress_violations: violations,
            measured_token_spend_usd: spend,
            teardown_diff_clean: teardown_clean,
            timestamp_utc: Utc::now(),
            summary,
            disclosure: AI_DISCLOSURE_FOOTER.to_string(),
        }
    };

    // 1. Fail-closed OS compatibility gate
    if let Err(v) = manifest.check_platform_gate(host_os) {
        return make_card(
            v,
            0,
            vec![],
            vec![],
            0.0,
            true,
            0,
            0,
            format!(
                "Host OS {:?} is not in manifest os_matrix {:?}",
                host_os, manifest.os_matrix
            ),
        );
    }

    // 2. Preflight binary & OCI runtime check (with unified cross-platform auto-bootstrap guardrail)
    let mut missing_bins = Vec::new();
    let mut extra_path_dirs: Vec<PathBuf> = Vec::new();
    let mut resolved_zig_bin: Option<PathBuf> = None;
    for bin in &manifest.preflight_binaries {
        match ensure_preflight_binary(bin, state_dir, host_os).await {
            Ok(Some(dir)) => {
                if bin == "zig" {
                    resolved_zig_bin = Some(dir.join(exe_name("zig")));
                }
                extra_path_dirs.push(dir);
            }
            Ok(None) => {}
            Err(reason) => {
                if crate::provisioner::is_auto_bootstrap_bin(bin) {
                    missing_bins.push(format!("{bin} (auto-bootstrap failed: {reason})"));
                } else {
                    missing_bins.push(bin.clone());
                }
            }
        }
    }
    if manifest.adapter == AdapterKind::Container
        && detect_container_runtime(host_os).is_none()
        && !missing_bins.iter().any(|b| b == "podman|docker")
    {
        missing_bins.push("podman|docker".to_string());
    }
    if !missing_bins.is_empty() {
        return make_card(
            Verdict::FailPreflight,
            missing_bins.len(),
            vec![],
            vec![],
            0.0,
            true,
            0,
            0,
            format!(
                "Missing required preflight binaries: {}",
                missing_bins.join(", ")
            ),
        );
    }

    // 3. Sweep orphans from any prior crashed run before creating sandbox
    let _ = SandboxRun::gc_orphans_excluding(state_dir, active_session_ids);
    let mut sandbox = match SandboxRun::create(state_dir, &manifest.id) {
        Ok(s) => s,
        Err(e) => {
            return make_card(
                Verdict::FailInstall,
                0,
                vec![],
                vec![],
                0.0,
                false,
                0,
                0,
                format!("Failed to initialize ephemeral sandbox: {e}"),
            );
        }
    };

    let proxy = match EgressBudgetProxy::start(ProxyPolicy {
        allowed_domains: manifest.declared_egress_domains.clone(),
        budget_cap_usd: manifest.budget_cap_usd,
        default_request_cost_usd: 0.0,
    })
    .await
    {
        Ok(p) => p,
        Err(e) => {
            let peak_disk_bytes = sandbox.sandbox_disk_usage_bytes();
            let peak_rss_bytes = SandboxRun::current_or_child_peak_rss_bytes();
            let clean = sandbox.teardown().unwrap_or(false);
            return make_card(
                Verdict::FailInstall,
                0,
                vec![],
                vec![],
                0.0,
                clean,
                peak_rss_bytes,
                peak_disk_bytes,
                format!("Failed to start local egress proxy: {e}"),
            );
        }
    };

    let proxy_url = format!("http://{}", proxy.addr);
    let mut extra_env = recipes::build_language_env(manifest.adapter, &sandbox.paths, &proxy_url);
    prepend_dirs_to_path(&mut extra_env, &extra_path_dirs);
    if let Some(zig_bin) = resolved_zig_bin {
        extra_env.insert("ZIG".to_string(), zig_bin.display().to_string());
    }

    let mut verdict = Verdict::Pass;
    let mut summary = format!(
        "Adapter {:?} completed preflight, provision, and smoke probe.",
        manifest.adapter
    );

    if manifest.adapter == AdapterKind::ReferenceOnly {
        summary = "Reference-only manifest verified with zero code execution.".to_string();
    } else {
        if let Some(cmd) = &manifest.provision_cmd {
            let is_git_fetch_cmd = cmd
                .last()
                .map(|s| s.contains("git fetch --depth 1"))
                .unwrap_or(false);
            let cached = is_git_fetch_cmd
                && try_provision_from_git_cache(
                    &manifest.repo_url,
                    &manifest.commit_sha,
                    state_dir,
                    &sandbox.paths.work_dir,
                );
            if !cached {
                if let Some((prog, args)) = cmd.split_first() {
                    match sandbox.run_command_async(prog, args, &extra_env).await {
                        Ok(out) if out.status.success() => {
                            seed_git_object_cache_from_workdir(
                                &manifest.repo_url,
                                &manifest.commit_sha,
                                state_dir,
                                &sandbox.paths.work_dir,
                            );
                        }
                        Ok(out) => {
                            verdict = Verdict::FailInstall;
                            summary = format!(
                                "Provision command failed (exit {:?}): {}",
                                out.status.code(),
                                String::from_utf8_lossy(&out.stderr).trim()
                            );
                        }
                        Err(e) => {
                            verdict = Verdict::FailInstall;
                            summary = format!("Provision spawn error: {e}");
                        }
                    }
                }
            }
        }

        if verdict == Verdict::Pass {
            if let Some(cmd) = &manifest.smoke_probe_cmd {
                if let Some((prog, args)) = cmd.split_first() {
                    match sandbox.run_command_async(prog, args, &extra_env).await {
                        Ok(out) if out.status.success() => {}
                        Ok(out) => {
                            verdict = Verdict::FailSmokeProbe;
                            summary = format!(
                                "Provision succeeded, but independent smoke probe failed (exit {:?}): {}",
                                out.status.code(),
                                String::from_utf8_lossy(&out.stderr).trim()
                            );
                        }
                        Err(e) => {
                            verdict = Verdict::FailSmokeProbe;
                            summary = format!("Smoke probe spawn error: {e}");
                        }
                    }
                }
            }
        }
    }

    let snap = proxy.snapshot();
    proxy.shutdown();

    if !snap.egress_violations.is_empty() {
        verdict = Verdict::EgressViolation;
        summary = format!(
            "Blocked undeclared egress domain(s): {}",
            snap.egress_violations.join(", ")
        );
    } else if snap.budget_exceeded {
        verdict = Verdict::BudgetExceeded;
        summary = format!(
            "Budget cap ${:.2} exceeded (measured ${:.2})",
            manifest.budget_cap_usd, snap.measured_spend_usd
        );
    }

    let peak_disk_bytes = sandbox.sandbox_disk_usage_bytes();
    let peak_rss_bytes = SandboxRun::current_or_child_peak_rss_bytes();
    let teardown_clean = sandbox.teardown().unwrap_or(false);
    if !teardown_clean && verdict == Verdict::Pass {
        verdict = Verdict::FailTeardown;
        summary = "Sandbox teardown left residual files or journal.".to_string();
    }

    make_card(
        verdict,
        0,
        snap.observed_domains.into_iter().collect(),
        snap.egress_violations,
        snap.measured_spend_usd,
        teardown_clean,
        peak_rss_bytes,
        peak_disk_bytes,
        summary,
    )
}

fn git_cache_dir_for_repo(repo_url: &str, state_dir: &Path) -> PathBuf {
    let slug: String = repo_url
        .trim_end_matches(".git")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    state_dir.join("git-cache").join(format!("{slug}.git"))
}

/// Seed the local bare git object cache under `<state_dir>/git-cache/` from an already-verified
/// sandbox `work_dir` checkout (purely local disk copy; zero extra network traffic).
pub fn seed_git_object_cache_from_workdir(
    repo_url: &str,
    commit_sha: &str,
    state_dir: &Path,
    work_dir: &Path,
) {
    if !work_dir.join(".git").exists() {
        return;
    }
    let cache_dir = git_cache_dir_for_repo(repo_url, state_dir);
    if let Some(parent) = cache_dir.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if !cache_dir.exists() {
        let ok = std::process::Command::new("git")
            .args(["init", "--bare", "-q"])
            .arg(&cache_dir)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !ok {
            return;
        }
    }
    let already = std::process::Command::new("git")
        .arg("--git-dir")
        .arg(&cache_dir)
        .args(["cat-file", "-e", &format!("{commit_sha}^{{commit}}")])
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if already {
        return;
    }
    let _ = std::process::Command::new("git")
        .arg("--git-dir")
        .arg(&cache_dir)
        .arg("fetch")
        .arg("-q")
        .arg("--depth")
        .arg("1")
        .arg(work_dir)
        .arg(commit_sha)
        .status();
}

/// Fast-path local checkout from `<state_dir>/git-cache/` when the exact `commit_sha` is already cached.
/// Returns `true` only if `work_dir` was cleanly populated and verified at `commit_sha`.
pub fn try_provision_from_git_cache(
    repo_url: &str,
    commit_sha: &str,
    state_dir: &Path,
    work_dir: &Path,
) -> bool {
    let cache_dir = git_cache_dir_for_repo(repo_url, state_dir);
    if !cache_dir.exists() {
        return false;
    }
    let has_commit = std::process::Command::new("git")
        .arg("--git-dir")
        .arg(&cache_dir)
        .args(["cat-file", "-e", &format!("{commit_sha}^{{commit}}")])
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !has_commit {
        return false;
    }
    let init_ok = std::process::Command::new("git")
        .current_dir(work_dir)
        .args(["init", "-q"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !init_ok {
        return false;
    }
    let fetch_ok = std::process::Command::new("git")
        .current_dir(work_dir)
        .arg("fetch")
        .arg("-q")
        .arg("--depth")
        .arg("1")
        .arg(&cache_dir)
        .arg(commit_sha)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !fetch_ok {
        return false;
    }
    std::process::Command::new("git")
        .current_dir(work_dir)
        .args(["checkout", "-q", "FETCH_HEAD"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recipes::LiveTrySession;
    use tempfile::tempdir;

    fn base_manifest(adapter: AdapterKind, os_matrix: Vec<HostOs>) -> RepoManifest {
        RepoManifest {
            schema_version: "1.0".to_string(),
            id: "test/fixture".to_string(),
            name: "fixture".to_string(),
            category: "test".to_string(),
            subcategory: "adapter".to_string(),
            episode: "2026-07-10".to_string(),
            repo_url: "https://github.com/test/fixture".to_string(),
            commit_sha: "0123456789abcdef0123456789abcdef01234567".to_string(),
            adapter,
            os_matrix,
            required_env_keys: vec![],
            declared_egress_domains: vec!["github.com".to_string()],
            budget_cap_usd: 0.50,
            preflight_binaries: vec![],
            provision_cmd: None,
            smoke_probe_cmd: None,
            notes: None,
        }
    }

    #[tokio::test]
    async fn adapter_separates_install_from_smoke_probe() {
        let tmp = tempdir().unwrap();
        let mut m = base_manifest(
            AdapterKind::AgentSkill,
            vec![HostOs::Linux, HostOs::Macos, HostOs::Windows],
        );
        m.provision_cmd = Some(if cfg!(windows) {
            vec!["cmd".into(), "/C".into(), "exit 0".into()]
        } else {
            vec!["sh".into(), "-c".into(), "exit 0".into()]
        });
        m.smoke_probe_cmd = Some(if cfg!(windows) {
            vec![
                "cmd".into(),
                "/C".into(),
                "echo broken 1>&2 & exit 1".into(),
            ]
        } else {
            vec!["sh".into(), "-c".into(), "echo broken >&2; exit 1".into()]
        });

        let card = execute_manifest(&m, b"fixture", tmp.path(), HostOs::current()).await;
        assert_eq!(card.verdict, Verdict::FailSmokeProbe);
        assert_eq!(card.rubric.setup_friction, 0);
        assert!(card.teardown_diff_clean);
    }

    #[tokio::test]
    async fn adapter_fails_closed_on_missing_preflight_binary() {
        let tmp = tempdir().unwrap();
        let mut m = base_manifest(
            AdapterKind::AgentSkill,
            vec![HostOs::Linux, HostOs::Macos, HostOs::Windows],
        );
        m.preflight_binaries = vec!["__definitely_missing_binary_repoforge__".to_string()];

        let card = execute_manifest(&m, b"fixture", tmp.path(), HostOs::current()).await;
        assert_eq!(card.verdict, Verdict::FailPreflight);
        assert!(card
            .summary
            .contains("__definitely_missing_binary_repoforge__"));
    }

    #[tokio::test]
    async fn adapter_fails_closed_on_unsupported_os() {
        let tmp = tempdir().unwrap();
        let m = base_manifest(AdapterKind::NativeGuarded, vec![HostOs::Macos]);
        let card = execute_manifest(&m, b"fixture", tmp.path(), HostOs::Linux).await;
        assert_eq!(card.verdict, Verdict::UnsupportedOs);
        assert_eq!(card.rubric.cross_platform_parity, 5);
    }

    #[tokio::test]
    async fn adapter_reference_only_passes_without_execution() {
        let tmp = tempdir().unwrap();
        let m = base_manifest(
            AdapterKind::ReferenceOnly,
            vec![HostOs::Linux, HostOs::Macos, HostOs::Windows],
        );
        let card = execute_manifest(&m, b"fixture", tmp.path(), HostOs::current()).await;
        assert_eq!(card.verdict, Verdict::Pass);
        assert_eq!(card.rubric.total, 100);
        assert_eq!(card.rubric.grade, "A");
        assert!(card.teardown_diff_clean);
    }

    #[test]
    fn format_cmd_output_falls_back_to_stdout_and_preserves_tail() {
        let status = if cfg!(windows) {
            std::process::Command::new("cmd")
                .args(["/C", "exit 1"])
                .status()
                .expect("cmd exit 1")
        } else {
            std::process::Command::new("sh")
                .args(["-c", "exit 1"])
                .status()
                .expect("sh exit 1")
        };
        let long_stdout = format!("{}ROOT_CAUSE_TAIL", "x".repeat(300));
        let out = std::process::Output {
            status,
            stdout: long_stdout.into_bytes(),
            stderr: Vec::new(),
        };
        let formatted = format_cmd_output(&out);
        assert!(formatted.starts_with("..."));
        assert!(formatted.ends_with("ROOT_CAUSE_TAIL"));
        assert!(formatted.chars().count() <= 243);
    }

    #[test]
    fn uv_guardrail_discovers_managed_venv_and_prepends_path() {
        let tmp = tempdir().unwrap();
        let uv_dir = managed_uv_venv_bin_dir(tmp.path());
        std::fs::create_dir_all(&uv_dir).unwrap();
        let uv_bin = uv_dir.join(uv_binary_name());
        std::fs::write(&uv_bin, "#!/bin/sh\necho uv 0.0.0\n").unwrap();

        let found = find_uv_bin_dir(tmp.path()).expect("should discover managed uv bin dir");
        assert!(found.is_absolute());
        assert!(found.join(uv_binary_name()).is_file());

        let mut env = BTreeMap::new();
        prepend_dirs_to_path(&mut env, std::slice::from_ref(&found));
        let path_val = env.get("PATH").expect("PATH populated");
        let first = std::env::split_paths(path_val).next().unwrap();
        assert_eq!(first, found);
    }

    #[tokio::test]
    async fn execute_manifest_accepts_managed_uv_without_host_uv() {
        let tmp = tempdir().unwrap();
        let uv_dir = managed_uv_venv_bin_dir(tmp.path());
        std::fs::create_dir_all(&uv_dir).unwrap();
        let uv_bin = uv_dir.join(uv_binary_name());
        std::fs::write(&uv_bin, "#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&uv_bin).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&uv_bin, perms).unwrap();
        }

        let mut m = base_manifest(
            AdapterKind::UvPython,
            vec![HostOs::Linux, HostOs::Macos, HostOs::Windows],
        );
        m.preflight_binaries = vec!["uv".to_string()];
        let check_uv = if cfg!(windows) {
            vec!["cmd".into(), "/C".into(), "where uv".into()]
        } else {
            vec!["sh".into(), "-c".into(), "command -v uv".into()]
        };
        m.provision_cmd = Some(check_uv.clone());
        m.smoke_probe_cmd = Some(check_uv);

        let card = execute_manifest(&m, b"fixture", tmp.path(), HostOs::current()).await;
        assert_eq!(card.verdict, Verdict::Pass);
        assert_eq!(card.rubric.grade, "A");
    }

    #[test]
    fn zig_guardrail_url_and_managed_discovery_are_cross_platform() {
        let linux_url = zig_download_url(HostOs::Linux, "x86_64").unwrap();
        assert_eq!(
            linux_url,
            "https://ziglang.org/download/0.16.0/zig-x86_64-linux-0.16.0.tar.xz"
        );
        let mac_url = zig_download_url(HostOs::Macos, "aarch64").unwrap();
        assert_eq!(
            mac_url,
            "https://ziglang.org/download/0.16.0/zig-aarch64-macos-0.16.0.tar.xz"
        );
        let win_url = zig_download_url(HostOs::Windows, "x86_64").unwrap();
        assert_eq!(
            win_url,
            "https://ziglang.org/download/0.16.0/zig-x86_64-windows-0.16.0.zip"
        );

        let tmp = tempdir().unwrap();
        let zdir = managed_zig_dir(tmp.path());
        std::fs::create_dir_all(&zdir).unwrap();
        std::fs::write(zdir.join(exe_name("zig")), "#!/bin/sh\necho 0.16.0\n").unwrap();
        let found = find_managed_or_user_bin_dir("zig", tmp.path())
            .expect("should discover managed zig binary");
        assert!(found.is_absolute());
        assert!(found.join(exe_name("zig")).is_file());
    }

    #[test]
    fn go_guardrail_url_and_managed_discovery_are_cross_platform() {
        let linux_url = go_download_url(HostOs::Linux, "x86_64").unwrap();
        assert_eq!(
            linux_url,
            format!("https://go.dev/dl/go{MANAGED_GO_VERSION}.linux-amd64.tar.gz")
        );
        let mac_url = go_download_url(HostOs::Macos, "aarch64").unwrap();
        assert_eq!(
            mac_url,
            format!("https://go.dev/dl/go{MANAGED_GO_VERSION}.darwin-arm64.tar.gz")
        );
        let win_url = go_download_url(HostOs::Windows, "x86_64").unwrap();
        assert_eq!(
            win_url,
            format!("https://go.dev/dl/go{MANAGED_GO_VERSION}.windows-amd64.zip")
        );

        let tmp = tempdir().unwrap();
        let gdir = managed_go_bin_dir(tmp.path());
        std::fs::create_dir_all(&gdir).unwrap();
        std::fs::write(gdir.join(exe_name("go")), "#!/bin/sh\necho go1.24\n").unwrap();
        let found = find_managed_or_user_bin_dir("go", tmp.path())
            .expect("should discover managed go binary");
        assert!(found.is_absolute());
        assert!(found.join(exe_name("go")).is_file());
    }

    #[test]
    fn python_cli_tool_uses_cpu_torch_index_for_whisper_on_linux() {
        let linux_args = uv_pip_install_extra_args("openai-whisper", HostOs::Linux);
        assert!(linux_args.contains(&"--extra-index-url"));
        assert!(linux_args.contains(&"https://download.pytorch.org/whl/cpu"));
        assert!(linux_args.contains(&"--index-strategy"));
        assert!(uv_pip_install_extra_args("yt-dlp", HostOs::Linux).is_empty());
        assert!(uv_pip_install_extra_args("openai-whisper", HostOs::Macos).is_empty());
    }

    #[tokio::test]
    async fn try_session_persists_until_destroyed_then_tears_down_cleanly() {
        let tmp = tempdir().unwrap();
        let mut m = base_manifest(
            AdapterKind::NodeEphemeral,
            vec![HostOs::Linux, HostOs::Macos, HostOs::Windows],
        );
        m.provision_cmd = Some(if cfg!(windows) {
            vec![
                "cmd".into(),
                "/C".into(),
                r#"mkdir sub && echo ready> sub\hello.txt && echo {"dependencies":{"vite":"^5.0.0"}}> package.json"#.into(),
            ]
        } else {
            vec![
                "sh".into(),
                "-c".into(),
                "mkdir -p sub && echo ready > sub/hello.txt && echo '{\"dependencies\":{\"vite\":\"^5.0.0\"}}' > package.json".into(),
            ]
        });

        let mut session = LiveTrySession::start(&m, tmp.path(), HostOs::current())
            .await
            .expect("start try session");
        let work_dir = session.info.work_dir.clone();
        assert!(work_dir.join("sub/hello.txt").is_file());
        assert_eq!(
            session.info.detected_recipe.as_deref(),
            Some("npm install (Node.js)")
        );

        let root_ls = session.list_sandbox_dir("").expect("list root");
        assert!(root_ls.entries.iter().any(|e| e.name == "sub/" && e.is_dir));
        let sub_ls = session.list_sandbox_dir("sub").expect("list sub");
        assert_eq!(sub_ls.parent_rel.as_deref(), Some(""));
        assert!(sub_ls.entries.iter().any(|e| e.name == "hello.txt"));
        assert!(session.list_sandbox_dir("../..").is_err());

        let read_cmd = if cfg!(windows) {
            "type hello.txt"
        } else {
            "cat hello.txt"
        };
        let out = session
            .exec_command_in(read_cmd, Some("sub"))
            .await
            .expect("exec in sub");
        assert_eq!(out.exit_code, 0);
        assert_eq!(out.stdout.trim(), "ready");

        let report = session.destroy();
        assert!(report.teardown_diff_clean);
        assert!(!work_dir.exists());
    }

    #[test]
    fn git_object_cache_seeds_and_provisions_offline_from_local_repo() {
        let tmp = tempdir().unwrap();
        let src_repo = tmp.path().join("src_repo");
        std::fs::create_dir_all(&src_repo).unwrap();
        assert!(std::process::Command::new("git")
            .current_dir(&src_repo)
            .args(["init", "-q"])
            .status()
            .unwrap()
            .success());
        assert!(std::process::Command::new("git")
            .current_dir(&src_repo)
            .args(["config", "user.email", "test@example.com"])
            .status()
            .unwrap()
            .success());
        assert!(std::process::Command::new("git")
            .current_dir(&src_repo)
            .args(["config", "user.name", "Test"])
            .status()
            .unwrap()
            .success());
        std::fs::write(src_repo.join("README.md"), "# Cached\n").unwrap();
        assert!(std::process::Command::new("git")
            .current_dir(&src_repo)
            .args(["add", "README.md"])
            .status()
            .unwrap()
            .success());
        assert!(std::process::Command::new("git")
            .current_dir(&src_repo)
            .args(["commit", "-q", "-m", "init"])
            .status()
            .unwrap()
            .success());
        let sha_out = std::process::Command::new("git")
            .current_dir(&src_repo)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap();
        let sha = String::from_utf8_lossy(&sha_out.stdout).trim().to_string();

        let state_dir = tmp.path().join("state");
        let url = "https://github.com/demo/cached-repo";
        seed_git_object_cache_from_workdir(url, &sha, &state_dir, &src_repo);

        let dest = tmp.path().join("work");
        std::fs::create_dir_all(&dest).unwrap();
        assert!(try_provision_from_git_cache(url, &sha, &state_dir, &dest));
        assert_eq!(
            std::fs::read_to_string(dest.join("README.md"))
                .unwrap()
                .replace("\r\n", "\n"),
            "# Cached\n"
        );
    }

    #[tokio::test]
    async fn zero_dependency_node_session_install_deps_returns_clean_noop() {
        let tmp = tempdir().unwrap();
        let mut m = base_manifest(
            AdapterKind::NodeEphemeral,
            vec![HostOs::Linux, HostOs::Macos, HostOs::Windows],
        );
        m.provision_cmd = Some(if cfg!(windows) {
            vec![
                "cmd".into(),
                "/C".into(),
                r#"echo {"name":"4ndr0mpv","scripts":{"verify:all":"echo ok"}}> package.json"#
                    .into(),
            ]
        } else {
            vec![
                "sh".into(),
                "-c".into(),
                "echo '{\"name\":\"4ndr0mpv\",\"scripts\":{\"verify:all\":\"echo ok\"}}' > package.json"
                    .into(),
            ]
        });

        let mut session = LiveTrySession::start(&m, tmp.path(), HostOs::current())
            .await
            .expect("start zero-dep try session");
        assert_eq!(session.info.detected_recipe, None);
        assert!(session.info.deps_installed);

        let out = session
            .install_deps()
            .await
            .expect("zero-dep install_deps should succeed as clean no-op");
        assert_eq!(out.exit_code, 0);
        assert!(out.stdout.contains("skipping npm install"));

        let _ = session.destroy();
    }

    #[tokio::test]
    async fn ensure_preflight_binary_handles_podman_or_docker() {
        let tmp = tempdir().unwrap();
        let host_os = HostOs::current();
        let res = ensure_preflight_binary("podman|docker", tmp.path(), host_os).await;
        if detect_container_runtime(host_os).is_some() {
            assert_eq!(res, Ok(None));
        } else {
            assert_eq!(
                res,
                Err("neither podman nor docker found on PATH".to_string())
            );
        }
    }

    #[tokio::test]
    async fn execute_manifest_reports_nonzero_peak_disk_bytes() {
        let tmp = tempdir().unwrap();
        let mut m = base_manifest(
            AdapterKind::AgentSkill,
            vec![HostOs::Linux, HostOs::Macos, HostOs::Windows],
        );
        m.provision_cmd = Some(if cfg!(windows) {
            vec![
                "cmd".into(),
                "/C".into(),
                "echo payload-for-disk-usage-check > disk_probe.txt".into(),
            ]
        } else {
            vec![
                "sh".into(),
                "-c".into(),
                "printf 'payload-for-disk-usage-check' > disk_probe.txt".into(),
            ]
        });

        let card = execute_manifest(&m, b"fixture", tmp.path(), HostOs::current()).await;
        assert_eq!(card.verdict, Verdict::Pass);
        assert!(
            card.peak_disk_bytes > 0,
            "expected non-zero peak_disk_bytes, got {}",
            card.peak_disk_bytes
        );
        assert!(card.teardown_diff_clean);
    }

    #[tokio::test]
    async fn execute_manifest_with_active_preserves_active_run_ids() {
        let tmp = tempdir().unwrap();
        let active_sb = SandboxRun::create(tmp.path(), "active/live").unwrap();
        let orphan_sb = SandboxRun::create(tmp.path(), "stale/orphan").unwrap();

        let mut active_ids = std::collections::BTreeSet::new();
        active_ids.insert(active_sb.run_id.clone());

        let m = base_manifest(
            AdapterKind::ReferenceOnly,
            vec![HostOs::Linux, HostOs::Macos, HostOs::Windows],
        );
        let card = execute_manifest_with_active(
            &m,
            b"fixture",
            tmp.path(),
            HostOs::current(),
            &active_ids,
        )
        .await;
        assert_eq!(card.verdict, Verdict::Pass);
        assert!(
            active_sb.paths.root.exists(),
            "active sandbox should not be swept"
        );
        assert!(
            !orphan_sb.paths.root.exists(),
            "orphan sandbox should be swept"
        );

        let _ = active_sb.teardown();
    }
}
