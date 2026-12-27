//! Cross-platform host environment detector and authoritative dependency provisioner.
//!
//! Architecture derived from `christitustech/linutil` (`common-script.sh`,
//! `common-service-script.sh`, `podman-setup.sh`, `docker-setup.sh`, and
//! `core/src/inner.rs` precondition probing) and extended across Linux, macOS,
//! and Windows in pure Rust with zero external script fragility.

use repoforge_core::manifest::RepoManifest;
use repoforge_core::verdict::HostOs;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::process::{Command, Stdio};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostEnvInfo {
    pub os: String,
    pub arch: String,
    pub distro: String,
    pub package_manager: Option<String>,
    pub escalation_tool: Option<String>,
    pub init_manager: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DependencyStatus {
    /// Already installed on host PATH or managed RepoForge tool dir.
    Installed,
    /// User-space tool (`uv`, `zig`, `yt-dlp`, `whisper`) auto-bootstrapped into `<state_dir>/tools/`.
    AutoBootstrap,
    /// System package/runtime with a verified cross-platform provision plan ready to execute.
    Provisionable,
    /// Cannot be provisioned on this OS/environment (e.g. `swift` on non-macOS or no package manager).
    Unsupported,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DependencyProbeItem {
    pub binary: String,
    pub status: DependencyStatus,
    pub resolved_via: Option<String>,
    pub provision_summary: Option<String>,
    pub provision_command: Option<String>,
    pub requires_elevation: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManifestDependencyProbe {
    pub manifest_id: String,
    pub host: HostEnvInfo,
    pub dependencies: Vec<DependencyProbeItem>,
    pub all_ready: bool,
    pub missing_count: usize,
    pub provisionable_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProvisionResult {
    pub binary: String,
    pub ok: bool,
    /// `"installed"` | `"already_installed"` | `"terminal_launched"` | `"failed"`
    pub mode: String,
    pub message: String,
    pub stdout: String,
    pub stderr: String,
    pub host: HostEnvInfo,
}

/// Detect host OS, CPU architecture, Linux distro (`/etc/os-release`), package manager,
/// privilege escalation tool, and init system — mirroring `linutil/core/tabs/common-script.sh`
/// and extending across macOS (`brew`) and Windows (`winget`/`choco`/`scoop`).
pub fn detect_host_env(host_os: HostOs) -> HostEnvInfo {
    let arch = match std::env::consts::ARCH {
        "x86_64" | "amd64" => "x86_64".to_string(),
        "aarch64" | "arm64" => "aarch64".to_string(),
        other => other.to_string(),
    };

    match host_os {
        HostOs::Linux => {
            let distro = detect_linux_distro().unwrap_or_else(|| "linux".to_string());
            let package_manager = [
                "nala",
                "apt-get",
                "dnf",
                "pacman",
                "zypper",
                "apk",
                "xbps-install",
                "eopkg",
            ]
            .into_iter()
            .find(|pm| crate::binary_exists_on_path(pm))
            .map(str::to_string);

            let escalation_tool = if is_unix_root() {
                Some("env".to_string())
            } else if has_desktop_display() && crate::binary_exists_on_path("pkexec") {
                Some("pkexec".to_string())
            } else if crate::binary_exists_on_path("sudo") {
                Some("sudo".to_string())
            } else if crate::binary_exists_on_path("doas") {
                Some("doas".to_string())
            } else if crate::binary_exists_on_path("pkexec") {
                Some("pkexec".to_string())
            } else {
                None
            };

            let init_manager = ["systemctl", "rc-service", "sv"]
                .into_iter()
                .find(|im| crate::binary_exists_on_path(im))
                .map(str::to_string);

            HostEnvInfo {
                os: "linux".to_string(),
                arch,
                distro,
                package_manager,
                escalation_tool,
                init_manager,
            }
        }
        HostOs::Macos => {
            let package_manager = if crate::binary_exists_on_path("brew") {
                Some("brew".to_string())
            } else {
                None
            };
            HostEnvInfo {
                os: "macos".to_string(),
                arch,
                distro: "macos".to_string(),
                package_manager,
                escalation_tool: None,
                init_manager: Some("launchctl".to_string()),
            }
        }
        HostOs::Windows => {
            let package_manager = ["winget", "choco", "scoop"]
                .into_iter()
                .find(|pm| crate::binary_exists_on_path(pm))
                .map(str::to_string);
            HostEnvInfo {
                os: "windows".to_string(),
                arch,
                distro: "windows".to_string(),
                package_manager,
                escalation_tool: Some("uac".to_string()),
                init_manager: Some("sc".to_string()),
            }
        }
    }
}

fn detect_linux_distro() -> Option<String> {
    let raw = std::fs::read_to_string("/etc/os-release").ok()?;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("ID=") {
            let cleaned = rest.trim().trim_matches('"').trim_matches('\'');
            if !cleaned.is_empty() {
                return Some(cleaned.to_string());
            }
        }
    }
    None
}

fn is_unix_root() -> bool {
    #[cfg(unix)]
    {
        if let Ok(out) = Command::new("id").arg("-u").output() {
            if out.status.success() {
                return String::from_utf8_lossy(&out.stdout).trim() == "0";
            }
        }
        false
    }
    #[cfg(not(unix))]
    {
        false
    }
}

fn has_desktop_display() -> bool {
    std::env::var_os("WAYLAND_DISPLAY").is_some() || std::env::var_os("DISPLAY").is_some()
}

pub fn is_auto_bootstrap_bin(bin: &str) -> bool {
    matches!(bin, "uv" | "zig" | "go" | "yt-dlp" | "whisper")
}

/// Build a deterministic cross-platform install command for a system binary,
/// following `christitustech/linutil`'s package manager matrix on Linux plus
/// native Homebrew (macOS) and winget/choco/scoop (Windows).
pub fn build_system_install_plan(bin: &str, host: &HostEnvInfo) -> Option<(String, String, bool)> {
    let pm = host.package_manager.as_deref()?;

    match host.os.as_str() {
        "linux" => {
            let pkg = match bin {
                "podman|docker" | "podman" => "podman",
                "docker" => "docker",
                "git" => "git",
                "ffmpeg" => "ffmpeg",
                "node" => {
                    if pm == "pacman" {
                        "nodejs npm"
                    } else {
                        "nodejs"
                    }
                }
                "npm" => "npm",
                "cargo" => {
                    if pm == "pacman" {
                        "rust"
                    } else {
                        "cargo"
                    }
                }
                "rustc" => {
                    if matches!(pm, "pacman" | "dnf" | "zypper" | "apk" | "xbps-install") {
                        "rust"
                    } else {
                        "rustc"
                    }
                }
                "python3" | "python" => {
                    if pm == "pacman" {
                        "python"
                    } else {
                        "python3"
                    }
                }
                "dotnet" => match pm {
                    "pacman" => "dotnet-sdk",
                    "apt-get" | "nala" | "dnf" | "zypper" => "dotnet-sdk-8.0",
                    "apk" => "dotnet8-sdk",
                    _ => "dotnet-sdk",
                },
                "go" => {
                    if matches!(pm, "apt-get" | "nala") {
                        "golang-go"
                    } else if pm == "dnf" {
                        "golang"
                    } else {
                        "go"
                    }
                }
                _ => return None,
            };

            let base_cmd = match pm {
                "pacman" => format!("pacman -S --noconfirm --needed {pkg}"),
                "nala" => format!("nala update && nala install -y {pkg}"),
                "apt-get" => format!("apt-get update && apt-get install -y {pkg}"),
                "dnf" => format!("dnf install -y {pkg}"),
                "zypper" => format!("zypper --non-interactive install {pkg}"),
                "apk" => format!("apk add {pkg}"),
                "xbps-install" => format!("xbps-install -Sy {pkg}"),
                "eopkg" => format!("eopkg install -y {pkg}"),
                _ => return None,
            };

            // Per linutil/core/tabs/applications-setup/podman-setup.sh:
            // ensure docker.io is registered as an unqualified search registry so short image names resolve.
            let full_cmd = if matches!(bin, "podman|docker" | "podman") {
                format!(
                    "{base_cmd} && mkdir -p /etc/containers/registries.conf.d && \
                     (grep -Fxq 'unqualified-search-registries = [\"docker.io\"]' /etc/containers/registries.conf.d/10-unqualified-search-registries.conf 2>/dev/null || \
                     printf '%s\\n' 'unqualified-search-registries = [\"docker.io\"]' >> /etc/containers/registries.conf.d/10-unqualified-search-registries.conf)"
                )
            } else {
                base_cmd
            };

            let needs_elev = host.escalation_tool.as_deref() != Some("env");
            let summary = format!("Install {pkg} via {pm} ({})", host.distro);
            Some((summary, full_cmd, needs_elev))
        }
        "macos" => {
            if pm != "brew" {
                return None;
            }
            let (summary, cmd) = match bin {
                "podman|docker" | "podman" => (
                    "Install Podman via Homebrew & initialize machine".to_string(),
                    "brew install podman && (podman machine init || true) && (podman machine start || true)".to_string(),
                ),
                "docker" => (
                    "Install Docker via Homebrew".to_string(),
                    "brew install --cask docker".to_string(),
                ),
                "git" => ("Install git via Homebrew".to_string(), "brew install git".to_string()),
                "ffmpeg" => ("Install ffmpeg via Homebrew".to_string(), "brew install ffmpeg".to_string()),
                "node" => ("Install node via Homebrew".to_string(), "brew install node".to_string()),
                "npm" => ("Install npm (via Node.js) with Homebrew".to_string(), "brew install node".to_string()),
                "cargo" => ("Install rust/cargo via Homebrew".to_string(), "brew install rust".to_string()),
                "rustc" => ("Install rust/rustc via Homebrew".to_string(), "brew install rust".to_string()),
                "python3" | "python" => (
                    "Install Python 3 via Homebrew".to_string(),
                    "brew install python".to_string(),
                ),
                "dotnet" => (
                    "Install .NET SDK via Homebrew".to_string(),
                    "brew install --cask dotnet-sdk".to_string(),
                ),
                "go" => ("Install Go via Homebrew".to_string(), "brew install go".to_string()),
                _ => return None,
            };
            Some((summary, cmd, false))
        }
        "windows" => {
            let (winget_id, choco_pkg, scoop_pkg) = match bin {
                "podman|docker" | "podman" => ("RedHat.Podman", "podman-cli", "podman"),
                "docker" => ("Docker.DockerDesktop", "docker-desktop", "docker"),
                "git" => ("Git.Git", "git", "git"),
                "ffmpeg" => ("Gyan.FFmpeg", "ffmpeg", "ffmpeg"),
                "node" => ("OpenJS.NodeJS.LTS", "nodejs-lts", "nodejs-lts"),
                "npm" => ("OpenJS.NodeJS.LTS", "nodejs-lts", "nodejs-lts"),
                "cargo" => ("Rustlang.Rustup", "rustup.install", "rustup"),
                "rustc" => ("Rustlang.Rustup", "rustup.install", "rustup"),
                "python3" | "python" => ("Python.Python.3.12", "python3", "python"),
                "dotnet" => ("Microsoft.DotNet.SDK.8", "dotnet-sdk", "dotnet-sdk"),
                "go" => ("GoLang.Go", "golang", "go"),
                _ => return None,
            };
            let cmd = match pm {
                "winget" => format!(
                    "winget install -e --id {winget_id} --accept-package-agreements --accept-source-agreements"
                ),
                "choco" => format!("choco install -y {choco_pkg}"),
                "scoop" => format!("scoop install {scoop_pkg}"),
                _ => return None,
            };
            let needs_elev = pm != "scoop";
            let summary = format!("Install {bin} via {pm}");
            Some((summary, cmd, needs_elev))
        }
        _ => None,
    }
}

/// Probe every effective dependency for a manifest against the live host + managed sandbox tools.
pub fn probe_manifest_dependencies(
    manifest: &RepoManifest,
    state_dir: &Path,
    host_os: HostOs,
) -> ManifestDependencyProbe {
    let host = detect_host_env(host_os);
    let effective = manifest.effective_preflight_binaries();
    let mut deps = Vec::with_capacity(effective.len());

    for bin in effective {
        if bin == "podman|docker" {
            if let Some(rt) = crate::detect_container_runtime(host_os) {
                deps.push(DependencyProbeItem {
                    binary: bin,
                    status: DependencyStatus::Installed,
                    resolved_via: Some(format!("host PATH ({rt})")),
                    provision_summary: None,
                    provision_command: None,
                    requires_elevation: false,
                });
                continue;
            }
        } else if crate::binary_exists_on_path(&bin) {
            deps.push(DependencyProbeItem {
                binary: bin,
                status: DependencyStatus::Installed,
                resolved_via: Some("host PATH".to_string()),
                provision_summary: None,
                provision_command: None,
                requires_elevation: false,
            });
            continue;
        } else if let Some(dir) = crate::find_managed_or_user_bin_dir(&bin, state_dir) {
            deps.push(DependencyProbeItem {
                binary: bin,
                status: DependencyStatus::Installed,
                resolved_via: Some(format!("managed ({})", dir.display())),
                provision_summary: None,
                provision_command: None,
                requires_elevation: false,
            });
            continue;
        }

        if is_auto_bootstrap_bin(&bin) {
            deps.push(DependencyProbeItem {
                binary: bin.clone(),
                status: DependencyStatus::AutoBootstrap,
                resolved_via: None,
                provision_summary: Some(format!(
                    "Auto-bootstraps {bin} into RepoForge's isolated sandbox (zero host changes)"
                )),
                provision_command: None,
                requires_elevation: false,
            });
        } else if let Some((summary, cmd, needs_elev)) = build_system_install_plan(&bin, &host) {
            deps.push(DependencyProbeItem {
                binary: bin,
                status: DependencyStatus::Provisionable,
                resolved_via: None,
                provision_summary: Some(summary),
                provision_command: Some(cmd),
                requires_elevation: needs_elev,
            });
        } else {
            deps.push(DependencyProbeItem {
                binary: bin,
                status: DependencyStatus::Unsupported,
                resolved_via: None,
                provision_summary: Some(
                    "No automatic installer available for this binary on this OS".to_string(),
                ),
                provision_command: None,
                requires_elevation: false,
            });
        }
    }

    let missing_count = deps
        .iter()
        .filter(|d| {
            !matches!(
                d.status,
                DependencyStatus::Installed | DependencyStatus::AutoBootstrap
            )
        })
        .count();
    let provisionable_count = deps
        .iter()
        .filter(|d| {
            matches!(
                d.status,
                DependencyStatus::Provisionable | DependencyStatus::AutoBootstrap
            )
        })
        .count();

    ManifestDependencyProbe {
        manifest_id: manifest.id.clone(),
        host,
        all_ready: missing_count == 0,
        missing_count,
        provisionable_count,
        dependencies: deps,
    }
}

/// Authoritatively provision a single dependency across Linux, macOS, and Windows.
pub async fn provision_dependency(bin: &str, state_dir: &Path, host_os: HostOs) -> ProvisionResult {
    let host = detect_host_env(host_os);

    // 1. Short-circuit if already present
    let already = if bin == "podman|docker" {
        crate::detect_container_runtime(host_os).is_some()
    } else {
        crate::binary_exists_on_path(bin)
            || crate::find_managed_or_user_bin_dir(bin, state_dir).is_some()
    };
    if already {
        return ProvisionResult {
            binary: bin.to_string(),
            ok: true,
            mode: "already_installed".to_string(),
            message: format!("{bin} is already installed and ready."),
            stdout: String::new(),
            stderr: String::new(),
            host,
        };
    }

    // 2. User-space sandbox auto-bootstrap (`uv`, `zig`, `yt-dlp`, `whisper`)
    if is_auto_bootstrap_bin(bin) {
        return match crate::ensure_preflight_binary(bin, state_dir, host_os).await {
            Ok(opt_dir) => ProvisionResult {
                binary: bin.to_string(),
                ok: true,
                mode: "installed".to_string(),
                message: format!(
                    "Auto-bootstrapped {bin} into RepoForge sandbox ({}).",
                    opt_dir
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| "PATH".to_string())
                ),
                stdout: String::new(),
                stderr: String::new(),
                host,
            },
            Err(reason) => ProvisionResult {
                binary: bin.to_string(),
                ok: false,
                mode: "failed".to_string(),
                message: format!("Auto-bootstrap failed for {bin}: {reason}"),
                stdout: String::new(),
                stderr: reason,
                host,
            },
        };
    }

    // 3. System package manager provisioning (linutil pattern across Linux / macOS / Windows)
    let Some((summary, install_cmd, needs_elev)) = build_system_install_plan(bin, &host) else {
        return ProvisionResult {
            binary: bin.to_string(),
            ok: false,
            mode: "failed".to_string(),
            message: format!(
                "No supported package manager or install recipe for '{bin}' on {} ({}).",
                host.os, host.distro
            ),
            stdout: String::new(),
            stderr: String::new(),
            host,
        };
    };

    if host.os == "linux" {
        return provision_linux_system_pkg(bin, &summary, &install_cmd, needs_elev, host).await;
    }

    if host.os == "macos" {
        let out = tokio::process::Command::new("sh")
            .args(["-ec", &install_cmd])
            .output()
            .await;
        return match out {
            Ok(o) if o.status.success() => ProvisionResult {
                binary: bin.to_string(),
                ok: true,
                mode: "installed".to_string(),
                message: format!("{summary} completed."),
                stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
                stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
                host,
            },
            Ok(o) => ProvisionResult {
                binary: bin.to_string(),
                ok: false,
                mode: "failed".to_string(),
                message: format!("{summary} exited with {:?}.", o.status.code()),
                stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
                stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
                host,
            },
            Err(e) => ProvisionResult {
                binary: bin.to_string(),
                ok: false,
                mode: "failed".to_string(),
                message: format!("Failed to spawn Homebrew installer: {e}"),
                stdout: String::new(),
                stderr: e.to_string(),
                host,
            },
        };
    }

    // Windows (`winget` / `choco` / `scoop`)
    let out = tokio::process::Command::new("cmd.exe")
        .args(["/C", &install_cmd])
        .output()
        .await;
    match out {
        Ok(o) if o.status.success() => ProvisionResult {
            binary: bin.to_string(),
            ok: true,
            mode: "installed".to_string(),
            message: format!("{summary} completed."),
            stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
            host,
        },
        Ok(o) => ProvisionResult {
            binary: bin.to_string(),
            ok: false,
            mode: "failed".to_string(),
            message: format!("{summary} exited with {:?}.", o.status.code()),
            stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
            host,
        },
        Err(e) => ProvisionResult {
            binary: bin.to_string(),
            ok: false,
            mode: "failed".to_string(),
            message: format!("Failed to spawn Windows package manager: {e}"),
            stdout: String::new(),
            stderr: e.to_string(),
            host,
        },
    }
}

async fn provision_linux_system_pkg(
    bin: &str,
    summary: &str,
    install_cmd: &str,
    needs_elev: bool,
    host: HostEnvInfo,
) -> ProvisionResult {
    // Path A: Already root -> run directly
    if !needs_elev {
        return run_direct_shell(bin, summary, "sh", &["-ec", install_cmd], host).await;
    }

    // Path B: Cached/passwordless sudo -> run directly without modal friction
    if crate::binary_exists_on_path("sudo") {
        let non_interactive = tokio::process::Command::new("sudo")
            .args(["-n", "true"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await
            .map(|s| s.success())
            .unwrap_or(false);
        if non_interactive {
            return run_direct_shell(
                bin,
                summary,
                "sudo",
                &["-n", "sh", "-ec", install_cmd],
                host,
            )
            .await;
        }
    }

    // Path C: Desktop polkit (`pkexec`) -> pops native GUI auth prompt right over the browser
    if has_desktop_display() && crate::binary_exists_on_path("pkexec") {
        return run_direct_shell(bin, summary, "pkexec", &["sh", "-ec", install_cmd], host).await;
    }

    // Path D: Interactive native desktop terminal fallback (`sudo`/`doas`)
    let escal = if crate::binary_exists_on_path("sudo") {
        "sudo"
    } else if crate::binary_exists_on_path("doas") {
        "doas"
    } else {
        return ProvisionResult {
            binary: bin.to_string(),
            ok: false,
            mode: "failed".to_string(),
            message: "No privilege escalation tool (pkexec, sudo, doas) found on host.".to_string(),
            stdout: String::new(),
            stderr: String::new(),
            host,
        };
    };

    match spawn_linux_provision_terminal(bin, escal, install_cmd) {
        Ok(term_name) => ProvisionResult {
            binary: bin.to_string(),
            ok: true,
            mode: "terminal_launched".to_string(),
            message: format!(
                "Launched {term_name} to run `{escal}` provisioning for {bin}. Complete the prompt in the terminal, then click RE-CHECK DEPS."
            ),
            stdout: format!("{escal} sh -ec '{install_cmd}'"),
            stderr: String::new(),
            host,
        },
        Err(e) => ProvisionResult {
            binary: bin.to_string(),
            ok: false,
            mode: "failed".to_string(),
            message: format!(
                "Could not launch interactive terminal ({e}). Run manually: {escal} sh -ec '{install_cmd}'"
            ),
            stdout: String::new(),
            stderr: e,
            host,
        },
    }
}

async fn run_direct_shell(
    bin: &str,
    summary: &str,
    program: &str,
    args: &[&str],
    host: HostEnvInfo,
) -> ProvisionResult {
    match tokio::process::Command::new(program)
        .args(args)
        .output()
        .await
    {
        Ok(o) if o.status.success() => ProvisionResult {
            binary: bin.to_string(),
            ok: true,
            mode: "installed".to_string(),
            message: format!("{summary} succeeded via {program}."),
            stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
            host,
        },
        Ok(o) => ProvisionResult {
            binary: bin.to_string(),
            ok: false,
            mode: "failed".to_string(),
            message: format!("{summary} via {program} exited with {:?}.", o.status.code()),
            stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
            host,
        },
        Err(e) => ProvisionResult {
            binary: bin.to_string(),
            ok: false,
            mode: "failed".to_string(),
            message: format!("Failed to spawn {program}: {e}"),
            stdout: String::new(),
            stderr: e.to_string(),
            host,
        },
    }
}

fn spawn_linux_provision_terminal(
    bin: &str,
    escal: &str,
    install_cmd: &str,
) -> Result<String, String> {
    let script_path = std::env::temp_dir().join(format!(
        "repoforge-provision-{}-{}.sh",
        bin.replace('|', "_"),
        std::process::id()
    ));
    let escaped = install_cmd.replace('\'', "'\\''");
    let script = format!(
        "#!/bin/sh\n\
         trap 'rm -f \"$0\"' EXIT\n\
         printf '\\033[36m=== RepoForge Cross-Platform Dependency Provisioner ===\\033[0m\\n'\n\
         printf 'Target: {bin}\\n'\n\
         printf 'Command: {escal} sh -ec ...\\n\\n'\n\
         {escal} sh -ec '{escaped}'\n\
         ec=$?\n\
         printf '\\n'\n\
         if [ \"$ec\" -eq 0 ]; then\n\
           printf '\\033[32m[OK] {bin} provisioned successfully. You may close this window and return to RepoForge.\\033[0m\\n'\n\
         else\n\
           printf '\\033[31m[FAIL] Provisioning exited with code %s.\\033[0m\\n' \"$ec\"\n\
         fi\n\
         printf 'Press Enter to close...'\n\
         read -r _\n\
         rm -f \"$0\"\n"
    );
    std::fs::write(&script_path, script).map_err(|e| format!("write script: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o700));
    }
    let script_str = script_path.display().to_string();

    if let Ok(custom) = std::env::var("REPOFORGE_TERMINAL") {
        let term = custom.trim();
        if !term.is_empty() && crate::binary_exists_on_path(term) {
            if let Err(e) = Command::new(term)
                .args(["-e", &script_str])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                let _ = std::fs::remove_file(&script_path);
                return Err(format!("spawn {term}: {e}"));
            }
            return Ok(term.to_string());
        }
    }

    let candidates: &[(&str, &[&str])] = &[
        ("kitty", &["--", "sh", &script_str]),
        ("alacritty", &["-e", "sh", &script_str]),
        ("foot", &["--", "sh", &script_str]),
        ("ghostty", &["-e", "sh", &script_str]),
        ("wezterm", &["start", "--", "sh", &script_str]),
        ("gnome-terminal", &["--", "sh", &script_str]),
        ("konsole", &["-e", "sh", &script_str]),
        ("xfce4-terminal", &["-e", &script_str]),
        ("xterm", &["-e", "sh", &script_str]),
    ];

    for (term, args) in candidates {
        if crate::binary_exists_on_path(term) {
            if let Err(e) = Command::new(term)
                .args(*args)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                let _ = std::fs::remove_file(&script_path);
                return Err(format!("spawn {term}: {e}"));
            }
            return Ok((*term).to_string());
        }
    }

    let _ = std::fs::remove_file(&script_path);
    Err("no supported desktop terminal emulator found on PATH".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linutil_matrix_builds_valid_cross_platform_podman_plans() {
        let arch_linux = HostEnvInfo {
            os: "linux".into(),
            arch: "x86_64".into(),
            distro: "arch".into(),
            package_manager: Some("pacman".into()),
            escalation_tool: Some("pkexec".into()),
            init_manager: Some("systemctl".into()),
        };
        let (sum, cmd, elev) = build_system_install_plan("podman|docker", &arch_linux).unwrap();
        assert!(sum.contains("pacman"));
        assert!(cmd.contains("pacman -S --noconfirm --needed podman"));
        assert!(cmd.contains("10-unqualified-search-registries.conf"));
        assert!(elev);

        let mac = HostEnvInfo {
            os: "macos".into(),
            arch: "aarch64".into(),
            distro: "macos".into(),
            package_manager: Some("brew".into()),
            escalation_tool: None,
            init_manager: Some("launchctl".into()),
        };
        let (_, mac_cmd, mac_elev) = build_system_install_plan("podman|docker", &mac).unwrap();
        assert!(mac_cmd.contains("brew install podman"));
        assert!(!mac_elev);

        let win = HostEnvInfo {
            os: "windows".into(),
            arch: "x86_64".into(),
            distro: "windows".into(),
            package_manager: Some("winget".into()),
            escalation_tool: Some("uac".into()),
            init_manager: Some("sc".into()),
        };
        let (_, win_cmd, win_elev) = build_system_install_plan("podman|docker", &win).unwrap();
        assert!(win_cmd.contains("RedHat.Podman"));
        assert!(win_elev);
    }

    #[test]
    fn probe_surfaces_implicit_container_dependency() {
        let raw = r#"
schema_version = "1.0"
id = "usestrix/strix"
name = "strix"
category = "test"
subcategory = "container"
episode = "2026-07-10"
repo_url = "https://github.com/usestrix/strix"
commit_sha = "8215c77901eb6db6aa31aa719483460b0b9cf8a4"
adapter = "container"
os_matrix = ["linux", "macos", "windows"]
required_env_keys = ["OPENAI_API_KEY"]
declared_egress_domains = ["github.com"]
budget_cap_usd = 0.50
preflight_binaries = ["git"]
"#;
        let manifest = RepoManifest::parse_and_validate(raw).unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let probe = probe_manifest_dependencies(&manifest, tmp.path(), HostOs::current());
        let bins: Vec<&str> = probe
            .dependencies
            .iter()
            .map(|d| d.binary.as_str())
            .collect();
        assert!(bins.contains(&"git"));
        assert!(bins.contains(&"podman|docker"));
    }

    #[test]
    fn system_install_plan_covers_npm_across_linux_macos_and_windows() {
        let linux = HostEnvInfo {
            os: "linux".to_string(),
            arch: "x86_64".to_string(),
            distro: "arch".to_string(),
            package_manager: Some("pacman".to_string()),
            escalation_tool: Some("sudo".to_string()),
            init_manager: Some("systemd".to_string()),
        };
        let (_, lcmd, _) = build_system_install_plan("npm", &linux).expect("linux npm plan");
        assert!(lcmd.contains("pacman -S --noconfirm --needed npm"));

        let mac = HostEnvInfo {
            os: "macos".to_string(),
            arch: "arm64".to_string(),
            distro: "macos".to_string(),
            package_manager: Some("brew".to_string()),
            escalation_tool: None,
            init_manager: Some("launchd".to_string()),
        };
        let (_, mcmd, _) = build_system_install_plan("npm", &mac).expect("macos npm plan");
        assert!(mcmd.contains("brew install node"));

        let win = HostEnvInfo {
            os: "windows".to_string(),
            arch: "x86_64".to_string(),
            distro: "windows".to_string(),
            package_manager: Some("winget".to_string()),
            escalation_tool: None,
            init_manager: None,
        };
        let (_, wcmd, _) = build_system_install_plan("npm", &win).expect("windows npm plan");
        assert!(wcmd.contains("OpenJS.NodeJS.LTS"));
    }

    #[test]
    fn is_auto_bootstrap_bin_includes_go() {
        assert!(is_auto_bootstrap_bin("go"));
        assert!(is_auto_bootstrap_bin("zig"));
        assert!(is_auto_bootstrap_bin("uv"));
    }

    #[test]
    fn system_install_plan_covers_rustc_python_and_dotnet_cross_platform() {
        let linux_pms = [
            ("pacman", "rust", "python", "dotnet-sdk"),
            ("nala", "rustc", "python3", "dotnet-sdk-8.0"),
            ("apt-get", "rustc", "python3", "dotnet-sdk-8.0"),
            ("dnf", "rust", "python3", "dotnet-sdk-8.0"),
            ("zypper", "rust", "python3", "dotnet-sdk-8.0"),
            ("apk", "rust", "python3", "dotnet8-sdk"),
            ("xbps-install", "rust", "python3", "dotnet-sdk"),
            ("eopkg", "rustc", "python3", "dotnet-sdk"),
        ];
        for (pm, rustc_pkg, py_pkg, dotnet_pkg) in linux_pms {
            let host = HostEnvInfo {
                os: "linux".into(),
                arch: "x86_64".into(),
                distro: "test".into(),
                package_manager: Some(pm.into()),
                escalation_tool: Some("sudo".into()),
                init_manager: None,
            };
            let (_, rcmd, relev) = build_system_install_plan("rustc", &host).expect("rustc plan");
            assert!(
                rcmd.contains(pm) && rcmd.contains(rustc_pkg),
                "{pm}: {rcmd}"
            );
            assert!(relev);
            for py_bin in ["python3", "python"] {
                let (_, pcmd, pelev) =
                    build_system_install_plan(py_bin, &host).expect("python plan");
                assert!(pcmd.contains(pm) && pcmd.contains(py_pkg), "{pm}: {pcmd}");
                assert!(pelev);
            }
            let (_, dcmd, delev) = build_system_install_plan("dotnet", &host).expect("dotnet plan");
            assert!(
                dcmd.contains(pm) && dcmd.contains(dotnet_pkg),
                "{pm}: {dcmd}"
            );
            assert!(delev);
        }

        let mac = HostEnvInfo {
            os: "macos".into(),
            arch: "aarch64".into(),
            distro: "macos".into(),
            package_manager: Some("brew".into()),
            escalation_tool: None,
            init_manager: Some("launchctl".into()),
        };
        assert_eq!(
            build_system_install_plan("rustc", &mac).unwrap().1,
            "brew install rust"
        );
        assert_eq!(
            build_system_install_plan("python3", &mac).unwrap().1,
            "brew install python"
        );
        assert_eq!(
            build_system_install_plan("python", &mac).unwrap().1,
            "brew install python"
        );
        assert_eq!(
            build_system_install_plan("dotnet", &mac).unwrap().1,
            "brew install --cask dotnet-sdk"
        );

        let win_pms = [
            (
                "winget",
                "Rustlang.Rustup",
                "Python.Python.3.12",
                "Microsoft.DotNet.SDK.8",
                true,
            ),
            ("choco", "rustup.install", "python3", "dotnet-sdk", true),
            ("scoop", "rustup", "python", "dotnet-sdk", false),
        ];
        for (pm, rustc_pkg, py_pkg, dotnet_pkg, expected_elev) in win_pms {
            let win = HostEnvInfo {
                os: "windows".into(),
                arch: "x86_64".into(),
                distro: "windows".into(),
                package_manager: Some(pm.into()),
                escalation_tool: Some("uac".into()),
                init_manager: Some("sc".into()),
            };
            let (_, rcmd, relev) = build_system_install_plan("rustc", &win).expect("win rustc");
            assert!(
                rcmd.contains(pm) && rcmd.contains(rustc_pkg),
                "{pm}: {rcmd}"
            );
            assert_eq!(relev, expected_elev);
            for py_bin in ["python3", "python"] {
                let (_, pcmd, pelev) = build_system_install_plan(py_bin, &win).expect("win python");
                assert!(pcmd.contains(pm) && pcmd.contains(py_pkg), "{pm}: {pcmd}");
                assert_eq!(pelev, expected_elev);
            }
            let (_, dcmd, delev) = build_system_install_plan("dotnet", &win).expect("win dotnet");
            assert!(
                dcmd.contains(pm) && dcmd.contains(dotnet_pkg),
                "{pm}: {dcmd}"
            );
            assert_eq!(delev, expected_elev);
        }
    }
}
