//! repoforge CLI entry point.

use clap::{Parser, Subcommand};
use repoforge_adapters::brief::generate_repo_brief;
use repoforge_adapters::execute_manifest;
use repoforge_adapters::provisioner::{
    probe_manifest_dependencies, provision_dependency, DependencyStatus,
};
use repoforge_adapters::recipes::LiveTrySession;
use repoforge_core::manifest::RepoManifest;
use repoforge_core::sandbox::SandboxRun;
use repoforge_core::verdict::HostOs;
use std::fs;
use std::io::BufRead;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Debug, Parser)]
#[command(
    name = "repoforge",
    version,
    about = "Cross-platform GitHub repo verifier & ephemeral sandbox runner"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// List all validated manifests in the registry directory.
    List {
        #[arg(long, default_value = "registry/manifests")]
        registry: PathBuf,
    },
    /// Inspect pre-flight disclosure for a manifest TOML file.
    Preflight {
        #[arg(long)]
        manifest: PathBuf,
    },
    /// Extract a grounded deterministic (or optional AI-assisted) repository brief.
    Brief {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Execute automated verification and emit a 5-dimension JSON scorecard.
    Verify {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long, default_value = ".repoforge-state")]
        state_dir: PathBuf,
        /// Explicitly acknowledge pre-flight permissions, egress domains, and budget cap.
        #[arg(long)]
        yes_accept_preflight: bool,
    },
    /// Provision an interactive Try sandbox and keep it alive until you press Enter to destroy it.
    Try {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long, default_value = ".repoforge-state")]
        state_dir: PathBuf,
        /// Explicitly acknowledge pre-flight permissions, egress domains, and budget cap.
        #[arg(long)]
        yes_accept_preflight: bool,
    },
    /// Probe (and optionally install) pre-flight binary dependencies for a manifest.
    Deps {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long, default_value = ".repoforge-state")]
        state_dir: PathBuf,
        /// Attempt to provision any missing dependencies (auto-bootstrap or native package manager).
        #[arg(long)]
        install: bool,
    },
    /// Sweep orphaned sandboxes and processes from prior crashed runs.
    Gc {
        #[arg(long, default_value = ".repoforge-state")]
        state_dir: PathBuf,
    },
    /// Start the local 127.0.0.1 visual web UI.
    Serve {
        #[arg(long, default_value = "127.0.0.1:7878")]
        bind: String,
        #[arg(long, default_value = "registry/manifests")]
        registry: PathBuf,
        #[arg(long, default_value = ".repoforge-state")]
        state_dir: PathBuf,
    },
}

pub async fn run_cli(cli: Cli) -> Result<String, String> {
    match cli.command {
        Commands::List { registry } => {
            let loaded = repoforge_ui::load_manifests_from_dir(&registry);
            let disclosures: Vec<_> = loaded.into_iter().map(|m| m.disclosure).collect();
            serde_json::to_string_pretty(&disclosures).map_err(|e| e.to_string())
        }
        Commands::Preflight { manifest } => {
            let raw = fs::read(&manifest).map_err(|e| format!("read manifest: {e}"))?;
            let text = String::from_utf8(raw.clone()).map_err(|e| format!("utf8: {e}"))?;
            let parsed = RepoManifest::parse_and_validate(&text).map_err(|e| e.to_string())?;
            let disclosure = parsed.preflight_disclosure(&raw);
            serde_json::to_string_pretty(&disclosure).map_err(|e| e.to_string())
        }
        Commands::Brief { manifest, dir } => {
            let raw = fs::read(&manifest).map_err(|e| format!("read manifest: {e}"))?;
            let text = String::from_utf8(raw).map_err(|e| format!("utf8: {e}"))?;
            let parsed = RepoManifest::parse_and_validate(&text).map_err(|e| e.to_string())?;
            let target_dir = dir.unwrap_or_else(|| PathBuf::from("."));
            let brief = generate_repo_brief(&parsed, &target_dir).await;
            serde_json::to_string_pretty(&brief).map_err(|e| e.to_string())
        }
        Commands::Verify {
            manifest,
            state_dir,
            yes_accept_preflight,
        } => {
            if !yes_accept_preflight {
                return Err(
                    "FAIL_PREFLIGHT: execution refused until pre-flight disclosure is accepted (--yes-accept-preflight)."
                        .to_string(),
                );
            }
            let raw = fs::read(&manifest).map_err(|e| format!("read manifest: {e}"))?;
            let text = String::from_utf8(raw.clone()).map_err(|e| format!("utf8: {e}"))?;
            let parsed = RepoManifest::parse_and_validate(&text).map_err(|e| e.to_string())?;
            let card = execute_manifest(&parsed, &raw, &state_dir, HostOs::current()).await;
            serde_json::to_string_pretty(&card).map_err(|e| e.to_string())
        }
        Commands::Try {
            manifest,
            state_dir,
            yes_accept_preflight,
        } => {
            if !yes_accept_preflight {
                return Err(
                    "FAIL_PREFLIGHT: execution refused until pre-flight disclosure is accepted (--yes-accept-preflight)."
                        .to_string(),
                );
            }
            let raw = fs::read(&manifest).map_err(|e| format!("read manifest: {e}"))?;
            let text = String::from_utf8(raw).map_err(|e| format!("utf8: {e}"))?;
            let parsed = RepoManifest::parse_and_validate(&text).map_err(|e| e.to_string())?;
            let session = LiveTrySession::start(&parsed, &state_dir, HostOs::current()).await?;
            eprintln!("=== REPOFORGE TRY SESSION LIVE ===");
            eprintln!("Manifest : {}", session.info.manifest_id);
            eprintln!("Work dir : {}", session.info.work_dir.display());
            eprintln!("Proxy    : {}", session.info.proxy_url);
            eprintln!(
                "Isolated shell command:\n  {}\n",
                session.info.isolated_shell_cmd
            );
            eprintln!("Press ENTER to destroy this sandbox and sweep all artifacts...");
            let mut line = String::new();
            let _ = std::io::stdin().lock().read_line(&mut line);
            let report = session.destroy();
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())
        }
        Commands::Deps {
            manifest,
            state_dir,
            install,
        } => {
            let raw = fs::read(&manifest).map_err(|e| format!("read manifest: {e}"))?;
            let text = String::from_utf8(raw).map_err(|e| format!("utf8: {e}"))?;
            let parsed = RepoManifest::parse_and_validate(&text).map_err(|e| e.to_string())?;
            let host_os = HostOs::current();
            if install {
                let probe = probe_manifest_dependencies(&parsed, &state_dir, host_os);
                let mut results = Vec::new();
                for dep in probe
                    .dependencies
                    .iter()
                    .filter(|d| d.status != DependencyStatus::Installed)
                {
                    results.push(provision_dependency(&dep.binary, &state_dir, host_os).await);
                }
                let post_probe = probe_manifest_dependencies(&parsed, &state_dir, host_os);
                serde_json::to_string_pretty(&serde_json::json!({
                    "results": results,
                    "probe": post_probe,
                }))
                .map_err(|e| e.to_string())
            } else {
                let probe = probe_manifest_dependencies(&parsed, &state_dir, host_os);
                serde_json::to_string_pretty(&probe).map_err(|e| e.to_string())
            }
        }
        Commands::Gc { state_dir } => {
            let report = SandboxRun::gc_orphans(&state_dir).map_err(|e| e.to_string())?;
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())
        }
        Commands::Serve {
            bind,
            registry,
            state_dir,
        } => {
            let loaded = repoforge_ui::load_manifests_from_dir(&registry);
            let count = loaded.len();
            let listener = tokio::net::TcpListener::bind(&bind)
                .await
                .map_err(|e| format!("bind {bind}: {e}"))?;
            let addr = listener.local_addr().map_err(|e| e.to_string())?;
            eprintln!(
                "repoforge UI listening on http://{addr} (loaded {count} manifests from {})",
                registry.display()
            );
            let ui_state = repoforge_ui::UiState::load(loaded, state_dir);
            let shutdown_state = ui_state.clone();
            axum::serve(listener, repoforge_ui::build_router(ui_state))
                .with_graceful_shutdown(shutdown_signal())
                .await
                .map_err(|e| format!("serve error: {e}"))?;
            let cleaned = shutdown_state.shutdown_all_sessions().await;
            eprintln!(
                "repoforge UI shutdown complete (torn down {cleaned} active sandbox session(s))"
            );
            Ok("server stopped".to_string())
        }
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match run_cli(cli).await {
        Ok(out) => {
            println!("{out}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[tokio::test]
    async fn cli_refuses_verify_without_preflight_acceptance() {
        let tmp = tempdir().unwrap();
        let mpath = tmp.path().join("ref.toml");
        fs::write(
            &mpath,
            r#"
schema_version = "1.0"
id = "asgeirtj/system_prompts_leaks"
name = "system_prompts_leaks"
category = "reference"
subcategory = "prompts"
episode = "2026-07-10"
repo_url = "https://github.com/asgeirtj/system_prompts_leaks"
commit_sha = "4426e53a87465a4e96212f7c7d24b8825eac77c3"
adapter = "reference_only"
os_matrix = ["linux", "macos", "windows"]
"#,
        )
        .unwrap();

        let err = run_cli(Cli {
            command: Commands::Verify {
                manifest: mpath.clone(),
                state_dir: tmp.path().join("state"),
                yes_accept_preflight: false,
            },
        })
        .await
        .unwrap_err();
        assert!(err.contains("FAIL_PREFLIGHT"));

        let ok = run_cli(Cli {
            command: Commands::Verify {
                manifest: mpath,
                state_dir: tmp.path().join("state"),
                yes_accept_preflight: true,
            },
        })
        .await
        .unwrap();
        assert!(ok.contains("\"verdict\": \"PASS\""));
        assert!(ok.contains("\"grade\": \"A\""));
    }

    #[tokio::test]
    async fn cli_brief_extracts_package_json_and_scripts() {
        let tmp = tempfile::tempdir().unwrap();
        let manifest_path = tmp.path().join("m.toml");
        fs::write(
            &manifest_path,
            r#"
schema_version = "1.0"
id = "demo/cli-brief"
name = "cli-brief"
category = "test"
subcategory = "node_ephemeral"
episode = "2026-07-10"
repo_url = "https://github.com/demo/cli-brief"
commit_sha = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
adapter = "node_ephemeral"
os_matrix = ["linux", "macos", "windows"]
required_env_keys = []
declared_egress_domains = ["github.com"]
budget_cap_usd = 0.0
preflight_binaries = []
notes = "Fallback note"
"#,
        )
        .unwrap();
        fs::write(
            tmp.path().join("package.json"),
            r#"{"name":"cli-brief","description":"CLI extracted summary","scripts":{"test":"vitest"}}"#,
        )
        .unwrap();
        let out = run_cli(Cli {
            command: Commands::Brief {
                manifest: manifest_path,
                dir: Some(tmp.path().to_path_buf()),
            },
        })
        .await
        .expect("brief command ok");
        assert!(out.contains("CLI extracted summary"));
        assert!(out.contains("npm run test"));
    }

    #[tokio::test]
    async fn cli_deps_probes_manifest_dependencies() {
        let tmp = tempfile::tempdir().unwrap();
        let manifest_path = tmp.path().join("deps.toml");
        fs::write(
            &manifest_path,
            r#"
schema_version = "1.0"
id = "demo/cli-deps"
name = "cli-deps"
category = "test"
subcategory = "reference"
episode = "2026-07-10"
repo_url = "https://github.com/demo/cli-deps"
commit_sha = "cccccccccccccccccccccccccccccccccccccccc"
adapter = "reference_only"
os_matrix = ["linux", "macos", "windows"]
preflight_binaries = ["git"]
"#,
        )
        .unwrap();
        let out = run_cli(Cli {
            command: Commands::Deps {
                manifest: manifest_path,
                state_dir: tmp.path().join("state"),
                install: false,
            },
        })
        .await
        .expect("deps probe command ok");
        assert!(out.contains(r#""manifest_id": "demo/cli-deps""#));
        assert!(out.contains(r#""binary": "git""#));
    }
}
