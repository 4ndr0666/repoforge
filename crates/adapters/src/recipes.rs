//! Per-language isolated environment recipes and interactive TrySession lifecycle.

use chrono::{DateTime, Utc};
use repoforge_core::manifest::RepoManifest;
use repoforge_core::proxy::{EgressBudgetProxy, ProxyPolicy};
use repoforge_core::sandbox::{SandboxPaths, SandboxRun};
use repoforge_core::verdict::{AdapterKind, HostOs};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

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
    pub started_at: DateTime<Utc>,
    pub status: String,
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
                .run_command("sh", &["-c".to_string(), fetch_cmd], &extra_env)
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
                    .run_command(prog, args, &extra_env)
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

        let info = TrySessionInfo {
            session_id: sandbox.run_id.clone(),
            manifest_id: manifest.id.clone(),
            commit_sha: manifest.commit_sha.clone(),
            adapter: manifest.adapter,
            work_dir: sandbox.paths.work_dir.clone(),
            proxy_url,
            isolated_shell_cmd,
            started_at: Utc::now(),
            status: "RUNNING".to_string(),
        };

        Ok(Self {
            info,
            sandbox,
            proxy,
        })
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
