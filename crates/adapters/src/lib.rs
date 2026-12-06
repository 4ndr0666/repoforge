//! repoforge-adapters: pluggable runtime adapters with strict
//! preflight -> provision -> smoke_probe -> teardown lifecycle + interactive TrySession recipes.

pub mod brief;
pub mod recipes;

use chrono::Utc;
use repoforge_core::manifest::{sha256_hex, RepoManifest};
use repoforge_core::proxy::{EgressBudgetProxy, ProxyPolicy};
use repoforge_core::sandbox::SandboxRun;
use repoforge_core::scorecard::{
    ScoreBreakdown, Scorecard, AI_DISCLOSURE_FOOTER, SCORECARD_SCHEMA_VERSION,
};
use repoforge_core::verdict::{AdapterKind, HostOs, Verdict};
use std::path::Path;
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

pub async fn execute_manifest(
    manifest: &RepoManifest,
    raw_manifest_bytes: &[u8],
    state_dir: &Path,
    host_os: HostOs,
) -> Scorecard {
    let started = Instant::now();
    let manifest_sha = sha256_hex(raw_manifest_bytes);

    let make_card = |verdict: Verdict,
                     missing_prereqs: usize,
                     observed: Vec<String>,
                     violations: Vec<String>,
                     spend: f64,
                     teardown_clean: bool,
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
            manifest_sha256: manifest_sha.clone(),
            repo_commit_sha: manifest.commit_sha.clone(),
            host_os_arch: HostOs::os_arch_string(),
            verdict,
            rubric,
            cold_setup_ms,
            peak_rss_bytes: 0,
            peak_disk_bytes: 0,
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
            format!(
                "Host OS {:?} is not in manifest os_matrix {:?}",
                host_os, manifest.os_matrix
            ),
        );
    }

    // 2. Preflight binary & OCI runtime check
    let mut missing_bins = Vec::new();
    for bin in &manifest.preflight_binaries {
        if !binary_exists_on_path(bin) {
            missing_bins.push(bin.clone());
        }
    }
    if manifest.adapter == AdapterKind::Container && detect_container_runtime(host_os).is_none() {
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
            format!(
                "Missing required preflight binaries: {}",
                missing_bins.join(", ")
            ),
        );
    }

    // 3. Sweep orphans from any prior crashed run before creating sandbox
    let _ = SandboxRun::gc_orphans(state_dir);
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
            let clean = sandbox.teardown().unwrap_or(false);
            return make_card(
                Verdict::FailInstall,
                0,
                vec![],
                vec![],
                0.0,
                clean,
                format!("Failed to start local egress proxy: {e}"),
            );
        }
    };

    let proxy_url = format!("http://{}", proxy.addr);
    let extra_env = recipes::build_language_env(manifest.adapter, &sandbox.paths, &proxy_url);

    let mut verdict = Verdict::Pass;
    let mut summary = format!(
        "Adapter {:?} completed preflight, provision, and smoke probe.",
        manifest.adapter
    );

    if manifest.adapter == AdapterKind::ReferenceOnly {
        summary = "Reference-only manifest verified with zero code execution.".to_string();
    } else {
        if let Some(cmd) = &manifest.provision_cmd {
            if let Some((prog, args)) = cmd.split_first() {
                match sandbox.run_command_async(prog, args, &extra_env).await {
                    Ok(out) if out.status.success() => {}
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
        summary,
    )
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
        m.provision_cmd = Some(vec!["sh".into(), "-c".into(), "exit 0".into()]);
        m.smoke_probe_cmd = Some(vec![
            "sh".into(),
            "-c".into(),
            "echo broken >&2; exit 1".into(),
        ]);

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

    #[tokio::test]
    async fn try_session_persists_until_destroyed_then_tears_down_cleanly() {
        let tmp = tempdir().unwrap();
        let mut m = base_manifest(
            AdapterKind::NodeEphemeral,
            vec![HostOs::Linux, HostOs::Macos, HostOs::Windows],
        );
        m.provision_cmd = Some(vec![
            "sh".into(),
            "-c".into(),
            "mkdir -p sub && echo ready > sub/hello.txt && echo '{}' > package.json".into(),
        ]);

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

        let out = session
            .exec_command_in("cat hello.txt", Some("sub"))
            .await
            .expect("exec in sub");
        assert_eq!(out.exit_code, 0);
        assert_eq!(out.stdout.trim(), "ready");

        let report = session.destroy();
        assert!(report.teardown_diff_clean);
        assert!(!work_dir.exists());
    }
}
