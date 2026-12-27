//! repoforge CLI entry point.

use clap::{Parser, Subcommand};
use repoforge_adapters::brief::generate_repo_brief;
use repoforge_adapters::execute_manifest;
use repoforge_adapters::provisioner::{
    probe_manifest_dependencies, provision_dependency, DependencyStatus,
};
use repoforge_adapters::recipes::LiveTrySession;
use repoforge_core::sandbox::SandboxRun;
use repoforge_core::verdict::HostOs;
use std::io::BufRead;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutputFormat {
    Json,
    Markdown,
    Html,
}

fn parse_output_format(format: &str) -> Result<OutputFormat, String> {
    match format.trim().to_ascii_lowercase().as_str() {
        "json" => Ok(OutputFormat::Json),
        "markdown" | "md" => Ok(OutputFormat::Markdown),
        "html" => Ok(OutputFormat::Html),
        _ => Err(format!(
            "INVALID_FORMAT: unsupported --format '{format}'; expected one of: json, markdown, md, html"
        )),
    }
}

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
        /// Optional explicit Ed25519 verifying key file (defaults to signing-key.pub beside manifest or parent).
        #[arg(long)]
        pubkey: Option<PathBuf>,
    },
    /// Extract a grounded deterministic (or optional AI-assisted) repository brief.
    Brief {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Optional explicit Ed25519 verifying key file (defaults to signing-key.pub beside manifest or parent).
        #[arg(long)]
        pubkey: Option<PathBuf>,
    },
    /// Execute automated verification and emit a 5-dimension scorecard (json, markdown, or html).
    Verify {
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long, default_value = ".repoforge-state")]
        state_dir: PathBuf,
        /// Explicitly acknowledge pre-flight permissions, egress domains, and budget cap.
        #[arg(long)]
        yes_accept_preflight: bool,
        /// Optional explicit Ed25519 verifying key file (defaults to signing-key.pub beside manifest or parent).
        #[arg(long)]
        pubkey: Option<PathBuf>,
        /// Output format: json, markdown (md), or html.
        #[arg(long, default_value = "json")]
        format: String,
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
        /// Optional explicit Ed25519 verifying key file (defaults to signing-key.pub beside manifest or parent).
        #[arg(long)]
        pubkey: Option<PathBuf>,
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
        /// Optional explicit Ed25519 verifying key file (defaults to signing-key.pub beside manifest or parent).
        #[arg(long)]
        pubkey: Option<PathBuf>,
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
        Commands::Preflight { manifest, pubkey } => {
            let (parsed, raw) = repoforge_core::manifest::load_and_verify_manifest_file(
                &manifest,
                pubkey.as_deref(),
            )
            .map_err(|e| format!("UNVERIFIED_MANIFEST: {e}"))?;
            let disclosure = parsed.preflight_disclosure(&raw);
            serde_json::to_string_pretty(&disclosure).map_err(|e| e.to_string())
        }
        Commands::Brief {
            manifest,
            dir,
            pubkey,
        } => {
            let (parsed, _raw) = repoforge_core::manifest::load_and_verify_manifest_file(
                &manifest,
                pubkey.as_deref(),
            )
            .map_err(|e| format!("UNVERIFIED_MANIFEST: {e}"))?;
            let target_dir = dir.unwrap_or_else(|| PathBuf::from("."));
            let brief = generate_repo_brief(&parsed, &target_dir).await;
            serde_json::to_string_pretty(&brief).map_err(|e| e.to_string())
        }
        Commands::Verify {
            manifest,
            state_dir,
            yes_accept_preflight,
            pubkey,
            format,
        } => {
            if !yes_accept_preflight {
                return Err(
                    "FAIL_PREFLIGHT: execution refused until pre-flight disclosure is accepted (--yes-accept-preflight)."
                        .to_string(),
                );
            }
            let output_format = parse_output_format(&format)?;
            let (parsed, raw) = repoforge_core::manifest::load_and_verify_manifest_file(
                &manifest,
                pubkey.as_deref(),
            )
            .map_err(|e| format!("UNVERIFIED_MANIFEST: {e}"))?;
            let card = execute_manifest(&parsed, &raw, &state_dir, HostOs::current()).await;
            match output_format {
                OutputFormat::Json => {
                    serde_json::to_string_pretty(&card).map_err(|e| e.to_string())
                }
                OutputFormat::Markdown => Ok(card.render_markdown()),
                OutputFormat::Html => Ok(card.render_html()),
            }
        }
        Commands::Try {
            manifest,
            state_dir,
            yes_accept_preflight,
            pubkey,
        } => {
            if !yes_accept_preflight {
                return Err(
                    "FAIL_PREFLIGHT: execution refused until pre-flight disclosure is accepted (--yes-accept-preflight)."
                        .to_string(),
                );
            }
            let (parsed, _raw) = repoforge_core::manifest::load_and_verify_manifest_file(
                &manifest,
                pubkey.as_deref(),
            )
            .map_err(|e| format!("UNVERIFIED_MANIFEST: {e}"))?;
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
            pubkey,
        } => {
            let (parsed, _raw) = repoforge_core::manifest::load_and_verify_manifest_file(
                &manifest,
                pubkey.as_deref(),
            )
            .map_err(|e| format!("UNVERIFIED_MANIFEST: {e}"))?;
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
            if !addr.ip().is_loopback() {
                drop(listener);
                return Err(format!(
                    "SECURITY_VIOLATION: repoforge UI refuses non-loopback bind address '{addr}' (must bind 127.0.0.1 or ::1)"
                ));
            }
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
    use repoforge_core::manifest::sign_manifest_with_seed;
    use std::fs;
    use std::path::Path;
    use tempfile::tempdir;

    const REF_MANIFEST_TOML: &str = r#"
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
"#;

    fn write_signed_manifest(dir: &Path, filename: &str, toml_text: &str) -> PathBuf {
        let (pubkey_hex, sig_hex) = sign_manifest_with_seed([7u8; 32], toml_text.as_bytes());
        fs::write(dir.join("signing-key.pub"), format!("{pubkey_hex}\n")).unwrap();
        let manifest_path = dir.join(filename);
        fs::write(&manifest_path, toml_text).unwrap();
        fs::write(dir.join(format!("{filename}.sig")), format!("{sig_hex}\n")).unwrap();
        manifest_path
    }

    #[tokio::test]
    async fn cli_refuses_verify_without_preflight_acceptance() {
        let tmp = tempdir().unwrap();
        let mpath = write_signed_manifest(tmp.path(), "ref.toml", REF_MANIFEST_TOML);

        let err = run_cli(Cli {
            command: Commands::Verify {
                manifest: mpath.clone(),
                state_dir: tmp.path().join("state"),
                yes_accept_preflight: false,
                pubkey: None,
                format: "json".to_string(),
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
                pubkey: None,
                format: "json".to_string(),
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
        let manifest_path = write_signed_manifest(
            tmp.path(),
            "m.toml",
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
        );
        fs::write(
            tmp.path().join("package.json"),
            r#"{"name":"cli-brief","description":"CLI extracted summary","scripts":{"test":"vitest"}}"#,
        )
        .unwrap();
        let out = run_cli(Cli {
            command: Commands::Brief {
                manifest: manifest_path,
                dir: Some(tmp.path().to_path_buf()),
                pubkey: None,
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
        let manifest_path = write_signed_manifest(
            tmp.path(),
            "deps.toml",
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
        );
        let out = run_cli(Cli {
            command: Commands::Deps {
                manifest: manifest_path,
                state_dir: tmp.path().join("state"),
                install: false,
                pubkey: None,
            },
        })
        .await
        .expect("deps probe command ok");
        assert!(out.contains(r#""manifest_id": "demo/cli-deps""#));
        assert!(out.contains(r#""binary": "git""#));
    }

    #[tokio::test]
    async fn cli_rejects_unsigned_and_tampered_manifests() {
        let tmp = tempdir().unwrap();
        let unsigned_path = tmp.path().join("unsigned.toml");
        fs::write(&unsigned_path, REF_MANIFEST_TOML).unwrap();

        let state_dir = tmp.path().join("state");
        for cmd in [
            Commands::Preflight {
                manifest: unsigned_path.clone(),
                pubkey: None,
            },
            Commands::Brief {
                manifest: unsigned_path.clone(),
                dir: None,
                pubkey: None,
            },
            Commands::Verify {
                manifest: unsigned_path.clone(),
                state_dir: state_dir.clone(),
                yes_accept_preflight: true,
                pubkey: None,
                format: "json".to_string(),
            },
            Commands::Try {
                manifest: unsigned_path.clone(),
                state_dir: state_dir.clone(),
                yes_accept_preflight: true,
                pubkey: None,
            },
            Commands::Deps {
                manifest: unsigned_path,
                state_dir: state_dir.clone(),
                install: false,
                pubkey: None,
            },
        ] {
            let err = run_cli(Cli { command: cmd }).await.unwrap_err();
            assert!(
                err.contains("UNVERIFIED_MANIFEST"),
                "expected UNVERIFIED_MANIFEST for unsigned manifest, got: {err}"
            );
        }

        let tampered_dir = tempdir().unwrap();
        let tampered_path =
            write_signed_manifest(tampered_dir.path(), "ref.toml", REF_MANIFEST_TOML);
        let tampered = REF_MANIFEST_TOML.replace("prompts", "tampered");
        fs::write(&tampered_path, tampered).unwrap();

        let preflight_err = run_cli(Cli {
            command: Commands::Preflight {
                manifest: tampered_path.clone(),
                pubkey: None,
            },
        })
        .await
        .unwrap_err();
        assert!(preflight_err.contains("UNVERIFIED_MANIFEST"));

        let verify_err = run_cli(Cli {
            command: Commands::Verify {
                manifest: tampered_path,
                state_dir: tampered_dir.path().join("state"),
                yes_accept_preflight: true,
                pubkey: None,
                format: "json".to_string(),
            },
        })
        .await
        .unwrap_err();
        assert!(verify_err.contains("UNVERIFIED_MANIFEST"));
    }

    #[tokio::test]
    async fn cli_verify_supports_markdown_html_and_rejects_invalid_format() {
        let tmp = tempdir().unwrap();
        let mpath = write_signed_manifest(tmp.path(), "ref.toml", REF_MANIFEST_TOML);
        let state_dir = tmp.path().join("state");

        let md = run_cli(Cli {
            command: Commands::Verify {
                manifest: mpath.clone(),
                state_dir: state_dir.clone(),
                yes_accept_preflight: true,
                pubkey: None,
                format: "markdown".to_string(),
            },
        })
        .await
        .unwrap();
        assert!(md.contains("# Evidence Card"));

        let md_alias = run_cli(Cli {
            command: Commands::Verify {
                manifest: mpath.clone(),
                state_dir: state_dir.clone(),
                yes_accept_preflight: true,
                pubkey: None,
                format: "MD".to_string(),
            },
        })
        .await
        .unwrap();
        assert!(md_alias.contains("# Evidence Card"));

        let html = run_cli(Cli {
            command: Commands::Verify {
                manifest: mpath,
                state_dir: state_dir.clone(),
                yes_accept_preflight: true,
                pubkey: None,
                format: "html".to_string(),
            },
        })
        .await
        .unwrap();
        assert!(html.contains("<!DOCTYPE html>"));

        let invalid_err = run_cli(Cli {
            command: Commands::Verify {
                manifest: tmp.path().join("nonexistent.toml"),
                state_dir,
                yes_accept_preflight: true,
                pubkey: None,
                format: "xml".to_string(),
            },
        })
        .await
        .unwrap_err();
        assert!(invalid_err.contains("INVALID_FORMAT"));
        assert!(invalid_err.contains("json, markdown, md, html"));
    }

    #[tokio::test]
    async fn cli_list_loads_all_23_signed_registry_manifests() {
        let registry = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../registry/manifests");
        let out = run_cli(Cli {
            command: Commands::List { registry },
        })
        .await
        .expect("list command ok");
        let disclosures: Vec<serde_json::Value> = serde_json::from_str(&out).unwrap();
        assert_eq!(disclosures.len(), 23);
    }

    #[tokio::test]
    async fn cli_serve_refuses_non_loopback_bind() {
        let tmp = tempdir().unwrap();
        let err = run_cli(Cli {
            command: Commands::Serve {
                bind: "0.0.0.0:0".to_string(),
                registry: tmp.path().join("registry"),
                state_dir: tmp.path().join("state"),
            },
        })
        .await
        .unwrap_err();
        assert!(err.contains("SECURITY_VIOLATION"));
    }
}
