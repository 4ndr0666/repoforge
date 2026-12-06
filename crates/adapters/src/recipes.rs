//! Per-language isolated environment recipes and interactive TrySession lifecycle
//! with in-sandbox command execution, safe file browsing, and optional desktop terminal launch.

use chrono::{DateTime, Utc};
use repoforge_core::manifest::RepoManifest;
use repoforge_core::proxy::{EgressBudgetProxy, ProxyPolicy};
use repoforge_core::sandbox::{SandboxPaths, SandboxRun};
use repoforge_core::verdict::{AdapterKind, HostOs};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Build per-language isolated environment variables so Python/Node/Agent/Container toolchains
/// never pollute host caches, global packages, or ~/.claude configs.
pub fn build_language_env(
    adapter: AdapterKind,
    paths: &SandboxPaths,
    proxy_url: &str,
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    env.insert("HTTP_PROXY".to_string(), proxy_url.to_string());
    env.insert("HTTPS_PROXY".to_string(), proxy_url.to_string());
    env.insert("REPOFORGE_ADAPTER".to_string(), format!("{adapter:?}"));

    match adapter {
        AdapterKind::UvPython => {
            env.insert(
                "UV_CACHE_DIR".to_string(),
                paths.xdg_cache.join("uv").display().to_string(),
            );
            env.insert(
                "UV_PYTHON_INSTALL_DIR".to_string(),
                paths.xdg_data.join("uv-python").display().to_string(),
            );
            env.insert(
                "VIRTUAL_ENV".to_string(),
                paths.root.join("venv").display().to_string(),
            );
            env.insert(
                "PIP_CACHE_DIR".to_string(),
                paths.xdg_cache.join("pip").display().to_string(),
            );
        }
        AdapterKind::NodeEphemeral => {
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
        }
        AdapterKind::AgentSkill => {
            env.insert(
                "CLAUDE_CONFIG_DIR".to_string(),
                paths.xdg_config.join("claude").display().to_string(),
            );
        }
        AdapterKind::Container | AdapterKind::NativeGuarded | AdapterKind::ReferenceOnly => {}
    }
    env
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrySessionInfo {
    pub session_id: String,
    pub manifest_id: String,
    pub commit_sha: String,
    pub adapter: AdapterKind,
    pub work_dir: PathBuf,
    pub proxy_url: String,
    pub isolated_shell_cmd: String,
    pub top_level_files: Vec<String>,
    pub started_at: DateTime<Utc>,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecOutput {
    pub session_id: String,
    pub command: String,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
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
        if let Err(v) = manifest.check_platform_gate(host_os) {
            return Err(format!(
                "{v}: host OS {host_os:?} is not supported by {}",
                manifest.id
            ));
        }

        let mut missing = Vec::new();
        for bin in &manifest.preflight_binaries {
            if !crate::binary_exists_on_path(bin) {
                missing.push(bin.clone());
            }
        }
        if manifest.adapter == AdapterKind::Container
            && crate::detect_container_runtime(host_os).is_none()
        {
            missing.push("podman|docker".to_string());
        }
        if !missing.is_empty() {
            return Err(format!(
                "FAIL_PREFLIGHT: missing required binaries: {}",
                missing.join(", ")
            ));
        }

        let _ = SandboxRun::gc_orphans(state_dir);
        let mut sandbox = SandboxRun::create(state_dir, &manifest.id)
            .map_err(|e| format!("sandbox init failed: {e}"))?;

        let proxy = EgressBudgetProxy::start(ProxyPolicy {
            allowed_domains: manifest.declared_egress_domains.clone(),
            budget_cap_usd: manifest.budget_cap_usd,
            default_request_cost_usd: 0.0,
        })
        .await
        .map_err(|e| format!("proxy start failed: {e}"))?;

        let proxy_url = format!("http://{}", proxy.addr);
        let extra_env = build_language_env(manifest.adapter, &sandbox.paths, &proxy_url);

        if manifest.adapter == AdapterKind::ReferenceOnly {
            let repo_git = format!("{}.git", manifest.repo_url.trim_end_matches(".git"));
            let fetch_cmd = format!(
                "git init -q && git fetch --depth 1 '{}' '{}' && git checkout -q FETCH_HEAD",
                repo_git, manifest.commit_sha
            );
            let out = sandbox
                .run_command_async("sh", &["-c".to_string(), fetch_cmd], &extra_env)
                .await
                .map_err(|e| format!("reference checkout error: {e}"))?;
            if !out.status.success() {
                proxy.shutdown();
                let _ = sandbox.teardown();
                return Err(format!(
                    "FAIL_INSTALL: reference checkout exited {:?}: {}",
                    out.status.code(),
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
        } else if let Some(cmd) = &manifest.provision_cmd {
            if let Some((prog, args)) = cmd.split_first() {
                let out = sandbox
                    .run_command_async(prog, args, &extra_env)
                    .await
                    .map_err(|e| format!("provision spawn error: {e}"))?;
                if !out.status.success() {
                    proxy.shutdown();
                    let _ = sandbox.teardown();
                    return Err(format!(
                        "FAIL_INSTALL: provision exited {:?}: {}",
                        out.status.code(),
                        String::from_utf8_lossy(&out.stderr).trim()
                    ));
                }
            }
        }

        let isolated_shell_cmd = format!(
            "env -i TERM=\"${{TERM:-xterm-256color}}\" HOME='{}' XDG_CONFIG_HOME='{}' XDG_DATA_HOME='{}' XDG_CACHE_HOME='{}' TMPDIR='{}' HTTP_PROXY='{}' HTTPS_PROXY='{}' PATH=\"$PATH\" bash -c 'cd \"{}\" && exec bash'",
            sandbox.paths.home.display(),
            sandbox.paths.xdg_config.display(),
            sandbox.paths.xdg_data.display(),
            sandbox.paths.xdg_cache.display(),
            sandbox.paths.tmp_dir.display(),
            proxy_url,
            proxy_url,
            sandbox.paths.work_dir.display(),
        );

        let top_level_files = list_top_level(&sandbox.paths.work_dir);

        let info = TrySessionInfo {
            session_id: sandbox.run_id.clone(),
            manifest_id: manifest.id.clone(),
            commit_sha: manifest.commit_sha.clone(),
            adapter: manifest.adapter,
            work_dir: sandbox.paths.work_dir.clone(),
            proxy_url,
            isolated_shell_cmd,
            top_level_files,
            started_at: Utc::now(),
            status: "RUNNING".to_string(),
        };

        Ok(Self {
            info,
            sandbox,
            proxy,
            extra_env,
        })
    }

    /// Execute an arbitrary shell command strictly inside this isolated sandbox + proxy.
    pub async fn exec_command(&mut self, command: &str) -> Result<ExecOutput, String> {
        let out = self
            .sandbox
            .run_command(
                "sh",
                &["-c".to_string(), command.to_string()],
                &self.extra_env,
            )
            .map_err(|e| format!("exec error: {e}"))?;
        let snap = self.proxy.snapshot();
        Ok(ExecOutput {
            session_id: self.info.session_id.clone(),
            command: command.to_string(),
            exit_code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout)
                .chars()
                .take(16384)
                .collect(),
            stderr: String::from_utf8_lossy(&out.stderr)
                .chars()
                .take(8192)
                .collect(),
            observed_egress_domains: snap.observed_domains.into_iter().collect(),
            egress_violations: snap.egress_violations,
            measured_token_spend_usd: snap.measured_spend_usd,
        })
    }

    /// Read a text file safely inside work_dir (prevents path traversal).
    pub fn read_sandbox_file(&self, rel_path: &str) -> Result<String, String> {
        let clean = rel_path.trim_start_matches('/');
        let base = fs::canonicalize(&self.sandbox.paths.work_dir)
            .map_err(|e| format!("work_dir canonicalize: {e}"))?;
        let target = fs::canonicalize(base.join(clean))
            .map_err(|e| format!("file not found '{clean}': {e}"))?;
        if !target.starts_with(&base) {
            return Err("path traversal outside sandbox work_dir is forbidden".to_string());
        }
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

    /// Best-effort launch of a native host terminal emulator directly inside the isolated sandbox.
    pub fn launch_desktop_terminal(&self) -> Result<String, String> {
        let shell = &self.info.isolated_shell_cmd;
        let candidates: &[(&str, &[&str])] = &[
            ("kitty", &["sh", "-c"]),
            ("alacritty", &["-e", "sh", "-c"]),
            ("foot", &["sh", "-c"]),
            ("wezterm", &["start", "--", "sh", "-c"]),
            ("ghostty", &["-e", "sh", "-c"]),
            ("gnome-terminal", &["--", "sh", "-c"]),
            ("konsole", &["-e", "sh", "-c"]),
            ("xterm", &["-e", "sh", "-c"]),
        ];
        for (bin, args) in candidates {
            if crate::binary_exists_on_path(bin) {
                let mut cmd = Command::new(bin);
                cmd.args(*args)
                    .arg(shell)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                cmd.spawn()
                    .map_err(|e| format!("failed to spawn {bin}: {e}"))?;
                return Ok(format!("Launched {bin} inside isolated sandbox."));
            }
        }
        Err("No supported desktop terminal found on PATH; use the built-in web shell or Copy Shell Cmd.".to_string())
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
