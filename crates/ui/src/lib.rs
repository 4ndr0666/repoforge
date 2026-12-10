//! repoforge-ui: localhost 127.0.0.1 Axum web UI bound strictly to repoforge-core & repoforge-adapters.
//! Implements 3lectric 6lass (3LG-UI-001 v1.0): brushed charcoal alloy plate, debossed flush geometry,
//! recessed #15FFFF groove emitter, cold inactive states, Cinzel Decorative wordmark-only,
//! Orbitron structural display, JetBrains Mono operational data, and navigable FILE MANAGER drawer.

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Html;
use axum::routing::{get, post};
use axum::{Json, Router};
use repoforge_adapters::brief::{generate_repo_brief, RepoBrief};
use repoforge_adapters::execute_manifest;
use repoforge_adapters::provisioner::{
    probe_manifest_dependencies, provision_dependency, DependencyStatus, ManifestDependencyProbe,
    ProvisionResult,
};
use repoforge_adapters::recipes::{
    DestroyReport, DirListing, ExecOutput, LiveTrySession, TrySessionInfo,
};
use repoforge_core::manifest::{PreflightDisclosure, RepoManifest};
use repoforge_core::sandbox::{GcReport, SandboxRun};
use repoforge_core::scorecard::Scorecard;
use repoforge_core::verdict::HostOs;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

pub const UI_VERSION: &str = repoforge_core::CRATE_VERSION;

#[derive(Clone)]
pub struct LoadedManifest {
    pub manifest: RepoManifest,
    pub raw_bytes: Vec<u8>,
    pub disclosure: PreflightDisclosure,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DebugEvent {
    pub ts: String,
    pub route: String,
    pub session_id: Option<String>,
    pub ok: bool,
    pub status: u16,
    pub duration_ms: u64,
    pub exit_code: Option<i32>,
    pub detail: String,
}

#[derive(Clone)]
pub struct TelemetryHandle {
    pub manifest_id: String,
    pub budget_cap_usd: f64,
    pub telemetry: Arc<Mutex<repoforge_core::proxy::ProxyTelemetry>>,
    pub bytes: Arc<AtomicU64>,
}

#[derive(Clone)]
pub struct UiState {
    pub manifests: Arc<Vec<LoadedManifest>>,
    pub state_dir: PathBuf,
    pub ack_file: PathBuf,
    pub acks: Arc<Mutex<BTreeSet<String>>>,
    pub sessions: Arc<tokio::sync::Mutex<BTreeMap<String, LiveTrySession>>>,
    pub telemetry_handles: Arc<Mutex<BTreeMap<String, TelemetryHandle>>>,
    pub debug_events: Arc<Mutex<VecDeque<DebugEvent>>>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AckRequest {
    pub manifest_id: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AckResponse {
    pub acknowledged: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct VerifyRequest {
    pub manifest_id: String,
}

#[derive(Debug, Deserialize)]
pub struct DepsProbeRequest {
    pub manifest_id: String,
}

#[derive(Debug, Deserialize)]
pub struct DepsProvisionRequest {
    pub manifest_id: String,
    #[serde(default)]
    pub binary: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct DepsProvisionResponse {
    pub manifest_id: String,
    pub results: Vec<ProvisionResult>,
    pub probe: ManifestDependencyProbe,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct StopSessionRequest {
    pub session_id: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ExecRequest {
    pub session_id: String,
    pub command: String,
    #[serde(default)]
    pub cwd: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ReadFileRequest {
    pub session_id: String,
    pub path: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ListDirRequest {
    pub session_id: String,
    #[serde(default)]
    pub path: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ReadFileResponse {
    pub path: String,
    pub content: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct OpenTerminalRequest {
    pub session_id: String,
    #[serde(default)]
    pub command: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct TerminalLaunchResponse {
    pub message: String,
}

#[derive(Debug, Deserialize)]
pub struct SessionIdRequest {
    pub session_id: String,
}

#[derive(Debug, Serialize)]
pub struct TelemetryResponse {
    pub session_id: String,
    pub manifest_id: String,
    pub budget_cap_usd: f64,
    pub declared_egress_domains: Vec<String>,
    pub observed_domains: Vec<String>,
    pub egress_violations: Vec<String>,
    pub measured_spend_usd: f64,
    pub budget_exceeded: bool,
    pub requests_allowed: usize,
    pub requests_blocked: usize,
    pub bytes_transferred: u64,
}

#[derive(Debug, Deserialize)]
pub struct CloneRequest {
    pub manifest_id: String,
    #[serde(default)]
    pub destination: Option<String>,
    #[serde(default)]
    pub checkout_pinned_sha: bool,
}

#[derive(Debug, Serialize)]
pub struct CloneResponse {
    pub manifest_id: String,
    pub clone_url: String,
    pub destination: String,
    pub checked_out_sha: Option<String>,
    pub duration_ms: u64,
    pub stdout: String,
    pub stderr: String,
}

pub fn load_manifests_from_dir(dir: &Path) -> Vec<LoadedManifest> {
    let mut loaded = Vec::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return loaded;
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|x| x.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("toml"))
        .collect();
    paths.sort();

    for path in paths {
        if let Ok(raw_bytes) = fs::read(&path) {
            if let Ok(text) = String::from_utf8(raw_bytes.clone()) {
                if let Ok(manifest) = RepoManifest::parse_and_validate(&text) {
                    let disclosure = manifest.preflight_disclosure(&raw_bytes);
                    loaded.push(LoadedManifest {
                        manifest,
                        raw_bytes,
                        disclosure,
                    });
                }
            }
        }
    }
    loaded
}

impl UiState {
    pub fn load(manifests: Vec<LoadedManifest>, state_dir: PathBuf) -> Self {
        let ack_file = state_dir.join("ui_acks.json");
        let existing: BTreeSet<String> = fs::read_to_string(&ack_file)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        Self {
            manifests: Arc::new(manifests),
            state_dir,
            ack_file,
            acks: Arc::new(Mutex::new(existing)),
            sessions: Arc::new(tokio::sync::Mutex::new(BTreeMap::new())),
            telemetry_handles: Arc::new(Mutex::new(BTreeMap::new())),
            debug_events: Arc::new(Mutex::new(VecDeque::with_capacity(100))),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_debug(
        &self,
        route: &str,
        session_id: Option<String>,
        ok: bool,
        status: StatusCode,
        duration_ms: u64,
        exit_code: Option<i32>,
        detail: impl Into<String>,
    ) {
        let mut guard = self.debug_events.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= 100 {
            guard.pop_front();
        }
        guard.push_back(DebugEvent {
            ts: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            route: route.to_string(),
            session_id,
            ok,
            status: status.as_u16(),
            duration_ms,
            exit_code,
            detail: detail.into(),
        });
    }

    fn persist(&self, set: &BTreeSet<String>) {
        if let Some(parent) = self.ack_file.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(bytes) = serde_json::to_vec_pretty(set) {
            let tmp = self.ack_file.with_extension("json.tmp");
            if fs::write(&tmp, bytes).is_ok() {
                let _ = fs::rename(tmp, &self.ack_file);
            }
        }
    }
}

pub fn build_router(state: UiState) -> Router {
    Router::new()
        .route("/", get(index_html))
        .route("/favicon.ico", get(favicon_svg))
        .route("/api/manifests", get(list_manifests))
        .route("/api/acknowledgements", get(list_acks))
        .route("/api/acknowledge", post(post_ack))
        .route("/api/verify", post(post_verify))
        .route("/api/deps/probe", post(post_deps_probe))
        .route("/api/deps/provision", post(post_deps_provision))
        .route("/api/clone", post(post_clone))
        .route("/api/sessions", get(list_sessions))
        .route("/api/try/start", post(post_try_start))
        .route("/api/try/ls", post(post_try_ls))
        .route("/api/try/install", post(post_try_install))
        .route("/api/try/exec", post(post_try_exec))
        .route("/api/try/file", post(post_try_file))
        .route("/api/try/telemetry", post(post_try_telemetry))
        .route("/api/try/brief", post(post_try_brief))
        .route("/api/try/open-terminal", post(post_try_open_terminal))
        .route("/api/try/stop", post(post_try_stop))
        .route("/api/gc", post(post_gc))
        .route("/api/debug/events", get(list_debug_events))
        .with_state(state)
}

async fn index_html() -> Html<&'static str> {
    Html(INDEX_HTML)
}

async fn favicon_svg() -> (
    [(axum::http::header::HeaderName, &'static str); 1],
    &'static str,
) {
    (
        [(axum::http::header::CONTENT_TYPE, "image/svg+xml")],
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" fill="none"><rect width="128" height="128" rx="14" fill="#080D11"/><path d="M 64,12 A 52,52 0 1 1 63.9,12 Z" stroke="#15FFFF" stroke-dasharray="21.78 21.78" stroke-width="2"/><path d="M 64,20 A 44,44 0 1 1 63.9,20 Z" stroke="#15FFFF" stroke-dasharray="10 10" stroke-width="1.5" opacity="0.7"/><path d="M64 30 L91.3 47 L91.3 81 L64 98 L36.7 81 L36.7 47 Z" stroke="#15FFFF" stroke-width="3"/><text x="64" y="67" text-anchor="middle" dominant-baseline="middle" fill="#15FFFF" font-size="56" font-weight="700" font-family="'Cinzel Decorative', Georgia, serif">Ψ</text></svg>"##,
    )
}

async fn list_manifests(State(state): State<UiState>) -> Json<Vec<PreflightDisclosure>> {
    Json(
        state
            .manifests
            .iter()
            .map(|m| m.disclosure.clone())
            .collect(),
    )
}

async fn list_acks(State(state): State<UiState>) -> Json<AckResponse> {
    let guard = state.acks.lock().unwrap_or_else(|e| e.into_inner());
    Json(AckResponse {
        acknowledged: guard.iter().cloned().collect(),
    })
}

async fn post_ack(State(state): State<UiState>, Json(req): Json<AckRequest>) -> Json<AckResponse> {
    let mut guard = state.acks.lock().unwrap_or_else(|e| e.into_inner());
    guard.insert(req.manifest_id);
    state.persist(&guard);
    Json(AckResponse {
        acknowledged: guard.iter().cloned().collect(),
    })
}

async fn post_deps_probe(
    State(state): State<UiState>,
    Json(req): Json<DepsProbeRequest>,
) -> Result<Json<ManifestDependencyProbe>, (StatusCode, String)> {
    let Some(entry) = state
        .manifests
        .iter()
        .find(|m| m.manifest.id == req.manifest_id)
    else {
        return Err((
            StatusCode::NOT_FOUND,
            format!("manifest '{}' not found", req.manifest_id),
        ));
    };
    let probe = probe_manifest_dependencies(&entry.manifest, &state.state_dir, HostOs::current());
    Ok(Json(probe))
}

async fn post_deps_provision(
    State(state): State<UiState>,
    Json(req): Json<DepsProvisionRequest>,
) -> Result<Json<DepsProvisionResponse>, (StatusCode, String)> {
    let Some(entry) = state
        .manifests
        .iter()
        .find(|m| m.manifest.id == req.manifest_id)
    else {
        return Err((
            StatusCode::NOT_FOUND,
            format!("manifest '{}' not found", req.manifest_id),
        ));
    };

    let host_os = HostOs::current();
    let targets: Vec<String> = if let Some(bin) = req.binary.filter(|b| !b.trim().is_empty()) {
        vec![bin]
    } else {
        let initial = probe_manifest_dependencies(&entry.manifest, &state.state_dir, host_os);
        initial
            .dependencies
            .into_iter()
            .filter(|d| {
                matches!(
                    d.status,
                    DependencyStatus::Provisionable | DependencyStatus::AutoBootstrap
                )
            })
            .map(|d| d.binary)
            .collect()
    };

    let mut results = Vec::with_capacity(targets.len());
    for bin in targets {
        results.push(provision_dependency(&bin, &state.state_dir, host_os).await);
    }
    let probe = probe_manifest_dependencies(&entry.manifest, &state.state_dir, host_os);
    Ok(Json(DepsProvisionResponse {
        manifest_id: req.manifest_id,
        results,
        probe,
    }))
}

async fn post_verify(
    State(state): State<UiState>,
    Json(req): Json<VerifyRequest>,
) -> Result<Json<Scorecard>, (StatusCode, String)> {
    let acknowledged = {
        let guard = state.acks.lock().unwrap_or_else(|e| e.into_inner());
        guard.contains(&req.manifest_id)
    };
    if !acknowledged {
        return Err((
            StatusCode::FORBIDDEN,
            "FAIL_PREFLIGHT: acknowledge pre-flight disclosure before running verification"
                .to_string(),
        ));
    }

    let Some(entry) = state
        .manifests
        .iter()
        .find(|m| m.manifest.id == req.manifest_id)
    else {
        return Err((
            StatusCode::NOT_FOUND,
            format!("manifest '{}' not found", req.manifest_id),
        ));
    };

    let started = std::time::Instant::now();
    let card = execute_manifest(
        &entry.manifest,
        &entry.raw_bytes,
        &state.state_dir,
        HostOs::current(),
    )
    .await;
    state.record_debug(
        "POST /api/verify",
        None,
        matches!(card.verdict, repoforge_core::verdict::Verdict::Pass),
        StatusCode::OK,
        started.elapsed().as_millis() as u64,
        None,
        format!("{} -> {:?}", req.manifest_id, card.verdict),
    );
    Ok(Json(card))
}

async fn list_sessions(State(state): State<UiState>) -> Json<Vec<TrySessionInfo>> {
    let guard = state.sessions.lock().await;
    Json(guard.values().map(|s| s.info.clone()).collect())
}

async fn post_try_start(
    State(state): State<UiState>,
    Json(req): Json<VerifyRequest>,
) -> Result<Json<TrySessionInfo>, (StatusCode, String)> {
    let acknowledged = {
        let guard = state.acks.lock().unwrap_or_else(|e| e.into_inner());
        guard.contains(&req.manifest_id)
    };
    if !acknowledged {
        return Err((
            StatusCode::FORBIDDEN,
            "FAIL_PREFLIGHT: acknowledge pre-flight disclosure before starting Try session"
                .to_string(),
        ));
    }

    let Some(entry) = state
        .manifests
        .iter()
        .find(|m| m.manifest.id == req.manifest_id)
    else {
        return Err((
            StatusCode::NOT_FOUND,
            format!("manifest '{}' not found", req.manifest_id),
        ));
    };

    let started = std::time::Instant::now();
    let session =
        match LiveTrySession::start(&entry.manifest, &state.state_dir, HostOs::current()).await {
            Ok(s) => s,
            Err(e) => {
                state.record_debug(
                    "POST /api/try/start",
                    None,
                    false,
                    StatusCode::BAD_REQUEST,
                    started.elapsed().as_millis() as u64,
                    None,
                    format!("{} -> {}", req.manifest_id, e),
                );
                return Err((StatusCode::BAD_REQUEST, e));
            }
        };
    let info = session.info.clone();
    state.record_debug(
        "POST /api/try/start",
        Some(info.session_id.clone()),
        true,
        StatusCode::OK,
        started.elapsed().as_millis() as u64,
        Some(0),
        format!(
            "{} recipe={}",
            info.manifest_id,
            info.detected_recipe.as_deref().unwrap_or("none")
        ),
    );
    let tel_handle = TelemetryHandle {
        manifest_id: info.manifest_id.clone(),
        budget_cap_usd: info.budget_cap_usd,
        telemetry: session.telemetry_handle(),
        bytes: session.bytes_handle(),
    };
    state
        .telemetry_handles
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(info.session_id.clone(), tel_handle);
    state
        .sessions
        .lock()
        .await
        .insert(info.session_id.clone(), session);
    Ok(Json(info))
}

async fn post_try_ls(
    State(state): State<UiState>,
    Json(req): Json<ListDirRequest>,
) -> Result<Json<DirListing>, (StatusCode, String)> {
    let guard = state.sessions.lock().await;
    let Some(session) = guard.get(&req.session_id) else {
        return Err((
            StatusCode::NOT_FOUND,
            format!("session '{}' not found", req.session_id),
        ));
    };
    session
        .list_sandbox_dir(&req.path)
        .map(Json)
        .map_err(|e| (StatusCode::BAD_REQUEST, e))
}

async fn post_try_install(
    State(state): State<UiState>,
    Json(req): Json<StopSessionRequest>,
) -> Result<Json<ExecOutput>, (StatusCode, String)> {
    let started = std::time::Instant::now();
    let mut guard = state.sessions.lock().await;
    let Some(session) = guard.get_mut(&req.session_id) else {
        let msg = format!("session '{}' not found", req.session_id);
        state.record_debug(
            "POST /api/try/install",
            Some(req.session_id),
            false,
            StatusCode::NOT_FOUND,
            started.elapsed().as_millis() as u64,
            None,
            msg.clone(),
        );
        return Err((StatusCode::NOT_FOUND, msg));
    };
    match session.install_deps().await {
        Ok(out) => {
            state.record_debug(
                "POST /api/try/install",
                Some(req.session_id),
                out.exit_code == 0 && !out.timed_out,
                StatusCode::OK,
                out.duration_ms,
                Some(out.exit_code),
                format!(
                    "cmd='{}' timed_out={} violations={}",
                    out.command,
                    out.timed_out,
                    out.egress_violations.len()
                ),
            );
            Ok(Json(out))
        }
        Err(e) => {
            state.record_debug(
                "POST /api/try/install",
                Some(req.session_id),
                false,
                StatusCode::BAD_REQUEST,
                started.elapsed().as_millis() as u64,
                None,
                e.clone(),
            );
            Err((StatusCode::BAD_REQUEST, e))
        }
    }
}

async fn post_try_exec(
    State(state): State<UiState>,
    Json(req): Json<ExecRequest>,
) -> Result<Json<ExecOutput>, (StatusCode, String)> {
    let started = std::time::Instant::now();
    let mut guard = state.sessions.lock().await;
    let Some(session) = guard.get_mut(&req.session_id) else {
        let msg = format!("session '{}' not found", req.session_id);
        state.record_debug(
            "POST /api/try/exec",
            Some(req.session_id),
            false,
            StatusCode::NOT_FOUND,
            started.elapsed().as_millis() as u64,
            None,
            msg.clone(),
        );
        return Err((StatusCode::NOT_FOUND, msg));
    };
    match session
        .exec_command_in(&req.command, req.cwd.as_deref())
        .await
    {
        Ok(out) => {
            state.record_debug(
                "POST /api/try/exec",
                Some(req.session_id),
                out.exit_code == 0 && !out.timed_out,
                StatusCode::OK,
                out.duration_ms,
                Some(out.exit_code),
                format!(
                    "cmd='{}' timed_out={} violations={}",
                    out.command,
                    out.timed_out,
                    out.egress_violations.len()
                ),
            );
            Ok(Json(out))
        }
        Err(e) => {
            state.record_debug(
                "POST /api/try/exec",
                Some(req.session_id),
                false,
                StatusCode::BAD_REQUEST,
                started.elapsed().as_millis() as u64,
                None,
                e.clone(),
            );
            Err((StatusCode::BAD_REQUEST, e))
        }
    }
}

async fn post_try_file(
    State(state): State<UiState>,
    Json(req): Json<ReadFileRequest>,
) -> Result<Json<ReadFileResponse>, (StatusCode, String)> {
    let guard = state.sessions.lock().await;
    let Some(session) = guard.get(&req.session_id) else {
        return Err((
            StatusCode::NOT_FOUND,
            format!("session '{}' not found", req.session_id),
        ));
    };
    let content = session
        .read_sandbox_file(&req.path)
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    Ok(Json(ReadFileResponse {
        path: req.path,
        content,
    }))
}

async fn post_try_telemetry(
    State(state): State<UiState>,
    Json(req): Json<SessionIdRequest>,
) -> Result<Json<TelemetryResponse>, (StatusCode, String)> {
    let handle = {
        let handles = state
            .telemetry_handles
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        handles.get(&req.session_id).cloned()
    }
    .ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            format!("unknown session {}", req.session_id),
        )
    })?;
    let snap = handle
        .telemetry
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let declared = state
        .manifests
        .iter()
        .find(|m| m.manifest.id == handle.manifest_id)
        .map(|m| m.manifest.declared_egress_domains.clone())
        .unwrap_or_default();
    Ok(Json(TelemetryResponse {
        session_id: req.session_id,
        manifest_id: handle.manifest_id,
        budget_cap_usd: handle.budget_cap_usd,
        declared_egress_domains: declared,
        observed_domains: snap.observed_domains.into_iter().collect(),
        egress_violations: snap.egress_violations,
        measured_spend_usd: snap.measured_spend_usd,
        budget_exceeded: snap.budget_exceeded,
        requests_allowed: snap.requests_allowed,
        requests_blocked: snap.requests_blocked,
        bytes_transferred: handle.bytes.load(Ordering::Relaxed),
    }))
}

async fn post_try_brief(
    State(state): State<UiState>,
    Json(req): Json<SessionIdRequest>,
) -> Result<Json<RepoBrief>, (StatusCode, String)> {
    let (manifest_id, work_dir) = {
        let sessions = state.sessions.lock().await;
        let session = sessions.get(&req.session_id).ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                format!("unknown session {}", req.session_id),
            )
        })?;
        (
            session.info.manifest_id.clone(),
            session.info.work_dir.clone(),
        )
    };
    let loaded = state
        .manifests
        .iter()
        .find(|m| m.manifest.id == manifest_id)
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                format!("unknown manifest {manifest_id}"),
            )
        })?;
    let started = std::time::Instant::now();
    let brief = generate_repo_brief(&loaded.manifest, &work_dir).await;
    state.record_debug(
        "POST /api/try/brief",
        Some(req.session_id),
        true,
        StatusCode::OK,
        started.elapsed().as_millis() as u64,
        Some(0),
        format!("{} ai_assisted={}", manifest_id, brief.ai_assisted),
    );
    Ok(Json(brief))
}

async fn post_try_open_terminal(
    State(state): State<UiState>,
    Json(req): Json<OpenTerminalRequest>,
) -> Result<Json<TerminalLaunchResponse>, (StatusCode, String)> {
    let started = std::time::Instant::now();
    let mut guard = state.sessions.lock().await;
    let Some(session) = guard.get_mut(&req.session_id) else {
        let msg = format!("session '{}' not found", req.session_id);
        state.record_debug(
            "POST /api/try/open-terminal",
            Some(req.session_id),
            false,
            StatusCode::NOT_FOUND,
            started.elapsed().as_millis() as u64,
            None,
            msg.clone(),
        );
        return Err((StatusCode::NOT_FOUND, msg));
    };
    match session.launch_desktop_terminal(req.command.as_deref()) {
        Ok(message) => {
            state.record_debug(
                "POST /api/try/open-terminal",
                Some(req.session_id),
                true,
                StatusCode::OK,
                started.elapsed().as_millis() as u64,
                Some(0),
                format!(
                    "{} cmd={}",
                    message,
                    req.command.as_deref().unwrap_or("(interactive)")
                ),
            );
            Ok(Json(TerminalLaunchResponse { message }))
        }
        Err(e) => {
            state.record_debug(
                "POST /api/try/open-terminal",
                Some(req.session_id),
                false,
                StatusCode::BAD_REQUEST,
                started.elapsed().as_millis() as u64,
                None,
                e.clone(),
            );
            Err((StatusCode::BAD_REQUEST, e))
        }
    }
}

async fn post_try_stop(
    State(state): State<UiState>,
    Json(req): Json<StopSessionRequest>,
) -> Result<Json<DestroyReport>, (StatusCode, String)> {
    state
        .telemetry_handles
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&req.session_id);
    let session = state.sessions.lock().await.remove(&req.session_id);
    let Some(live) = session else {
        return Err((
            StatusCode::NOT_FOUND,
            format!("session '{}' not found", req.session_id),
        ));
    };
    let started = std::time::Instant::now();
    let rep = live.destroy();
    state.record_debug(
        "POST /api/try/stop",
        Some(req.session_id),
        rep.teardown_diff_clean,
        StatusCode::OK,
        started.elapsed().as_millis() as u64,
        Some(0),
        format!(
            "{} teardown_clean={} violations={}",
            rep.manifest_id,
            rep.teardown_diff_clean,
            rep.egress_violations.len()
        ),
    );
    Ok(Json(rep))
}

async fn post_gc(State(state): State<UiState>) -> Result<Json<GcReport>, (StatusCode, String)> {
    let started = std::time::Instant::now();
    match SandboxRun::gc_orphans(&state.state_dir) {
        Ok(rep) => {
            state.record_debug(
                "POST /api/gc",
                None,
                true,
                StatusCode::OK,
                started.elapsed().as_millis() as u64,
                Some(0),
                format!(
                    "journals={} pids={} dirs={}",
                    rep.journals_swept, rep.pids_terminated, rep.dirs_removed
                ),
            );
            Ok(Json(rep))
        }
        Err(e) => {
            state.record_debug(
                "POST /api/gc",
                None,
                false,
                StatusCode::INTERNAL_SERVER_ERROR,
                started.elapsed().as_millis() as u64,
                None,
                e.to_string(),
            );
            Err((StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
        }
    }
}

fn resolve_clone_destination(
    manifest_id: &str,
    requested: Option<&str>,
) -> Result<PathBuf, String> {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from);
    let raw = requested.map(str::trim).filter(|s| !s.is_empty());
    let path = match raw {
        Some(r) => {
            if let Some(rest) = r.strip_prefix("~/").or_else(|| r.strip_prefix("~\\")) {
                let h =
                    home.ok_or_else(|| "Cannot expand '~': HOME/USERPROFILE not set".to_string())?;
                h.join(rest)
            } else if r == "~" {
                home.ok_or_else(|| "Cannot expand '~': HOME/USERPROFILE not set".to_string())?
            } else {
                PathBuf::from(r)
            }
        }
        None => {
            let repo_name = manifest_id
                .rsplit('/')
                .next()
                .filter(|s| !s.is_empty())
                .unwrap_or("repo");
            let base = home
                .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
            base.join("repoforge-clones").join(repo_name)
        }
    };
    Ok(path)
}

async fn post_clone(
    State(state): State<UiState>,
    Json(req): Json<CloneRequest>,
) -> Result<Json<CloneResponse>, (StatusCode, String)> {
    let started = std::time::Instant::now();
    let Some(manifest) = state
        .manifests
        .iter()
        .find(|m| m.manifest.id == req.manifest_id)
        .map(|m| m.manifest.clone())
    else {
        let msg = format!("unknown manifest '{}'", req.manifest_id);
        state.record_debug(
            "POST /api/clone",
            None,
            false,
            StatusCode::NOT_FOUND,
            started.elapsed().as_millis() as u64,
            None,
            msg.clone(),
        );
        return Err((StatusCode::NOT_FOUND, msg));
    };

    let dest = resolve_clone_destination(&manifest.id, req.destination.as_deref())
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;

    if dest.exists() {
        let non_empty = std::fs::read_dir(&dest)
            .map(|mut rd| rd.next().is_some())
            .unwrap_or(true);
        if non_empty {
            let msg = format!(
                "Destination already exists and is not empty: {}. Pick a new path or remove it first.",
                dest.display()
            );
            state.record_debug(
                "POST /api/clone",
                None,
                false,
                StatusCode::CONFLICT,
                started.elapsed().as_millis() as u64,
                None,
                msg.clone(),
            );
            return Err((StatusCode::CONFLICT, msg));
        }
    }

    if let Some(parent) = dest.parent() {
        if let Err(e) = std::fs::create_dir_all(parent) {
            let msg = format!(
                "Failed to create parent directory {}: {e}",
                parent.display()
            );
            state.record_debug(
                "POST /api/clone",
                None,
                false,
                StatusCode::INTERNAL_SERVER_ERROR,
                started.elapsed().as_millis() as u64,
                None,
                msg.clone(),
            );
            return Err((StatusCode::INTERNAL_SERVER_ERROR, msg));
        }
    }

    let clone_url = if manifest.repo_url.ends_with(".git") {
        manifest.repo_url.clone()
    } else {
        format!("{}.git", manifest.repo_url)
    };
    let dest_clone = dest.clone();
    let url_clone = clone_url.clone();
    let pin_sha = if req.checkout_pinned_sha {
        Some(manifest.commit_sha.clone())
    } else {
        None
    };

    let res = tokio::task::spawn_blocking(
        move || -> Result<(String, String, Option<String>), String> {
            let out = std::process::Command::new("git")
                .args(["clone", "--progress", &url_clone])
                .arg(&dest_clone)
                .output()
                .map_err(|e| format!("Failed to invoke git clone: {e}"))?;
            let mut stdout = String::from_utf8_lossy(&out.stdout).to_string();
            let mut stderr = String::from_utf8_lossy(&out.stderr).to_string();
            if !out.status.success() {
                return Err(format!(
                    "git clone failed (exit {}):\n{}{}",
                    out.status.code().unwrap_or(-1),
                    stdout,
                    stderr
                ));
            }
            let mut checked_out = None;
            if let Some(sha) = pin_sha {
                let co = std::process::Command::new("git")
                    .arg("-C")
                    .arg(&dest_clone)
                    .args(["checkout", &sha])
                    .output()
                    .map_err(|e| format!("Cloned ok, but failed to run git checkout {sha}: {e}"))?;
                if !co.stdout.is_empty() {
                    stdout.push_str(&String::from_utf8_lossy(&co.stdout));
                }
                if !co.stderr.is_empty() {
                    stderr.push_str(&String::from_utf8_lossy(&co.stderr));
                }
                if !co.status.success() {
                    return Err(format!(
                        "Cloned to {}, but git checkout {} failed (exit {}):\n{}",
                        dest_clone.display(),
                        sha,
                        co.status.code().unwrap_or(-1),
                        stderr
                    ));
                }
                checked_out = Some(sha);
            }
            Ok((stdout, stderr, checked_out))
        },
    )
    .await
    .map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("clone task panicked: {e}"),
        )
    })?;

    let elapsed = started.elapsed().as_millis() as u64;
    match res {
        Ok((stdout, stderr, checked_out_sha)) => {
            let dest_str = dest.display().to_string();
            state.record_debug(
                "POST /api/clone",
                None,
                true,
                StatusCode::OK,
                elapsed,
                Some(0),
                format!("{} -> {}", manifest.id, dest_str),
            );
            Ok(Json(CloneResponse {
                manifest_id: manifest.id,
                clone_url,
                destination: dest_str,
                checked_out_sha,
                duration_ms: elapsed,
                stdout,
                stderr,
            }))
        }
        Err(msg) => {
            state.record_debug(
                "POST /api/clone",
                None,
                false,
                StatusCode::BAD_GATEWAY,
                elapsed,
                Some(1),
                msg.clone(),
            );
            Err((StatusCode::BAD_GATEWAY, msg))
        }
    }
}

async fn list_debug_events(State(state): State<UiState>) -> Json<Vec<DebugEvent>> {
    let guard = state.debug_events.lock().unwrap_or_else(|e| e.into_inner());
    Json(guard.iter().cloned().collect())
}

const INDEX_HTML: &str = r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>RepoForge · 3lectric 6lass Verification Plate</title>
<link rel="icon" type="image/svg+xml" href="/favicon.ico">
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Cinzel+Decorative:wght@700;900&family=JetBrains+Mono:wght@400;500;600;700&family=Orbitron:wght@500;600;700&display=swap" rel="stylesheet">
<style>
  :root {
    /* 3LG-UI-001 v1.0 Canonical Material Tokens */
    --metal-950: #080D11;
    --metal-900: #0D1419;
    --metal-850: #111A20;
    --metal-800: #172229;
    --metal-700: #26343B;
    --metal-500: #52616A;
    --metal-300: #9AA7AC;
    --metal-100: #D6E0E3;

    /* 3LG-UI-001 v1.0 Emission & Semantic Tokens */
    --emitter: #15FFFF;
    --emitter-hi: #8FFFFF;
    --emitter-shadow: #00666B;
    --text-primary: #C7D1D5;
    --text-secondary: #8D9AA0;
    --text-disabled: #56636A;
    --groove-cold: #202B31;
    --danger: #E32655;
    --warning: #C58B43;
    --success: #78B99A;

    /* 3LG-UI-001 v1.0 Typography Roles */
    --font-brand: "Cinzel Decorative", "Cinzel", Georgia, serif;
    --font-display: "Orbitron", "JetBrains Mono", sans-serif;
    --font-data: "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;

    /* Non-repeating horizontal brushed titanium alloy grain (zero external requests) */
    --brushed-grain: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='640' height='256'%3E%3Cfilter id='b'%3E%3CfeTurbulence type='fractalNoise' baseFrequency='0.006 0.72' numOctaves='3' seed='11' stitchTiles='stitch'/%3E%3CfeColorMatrix type='matrix' values='0 0 0 0 0.80  0 0 0 0 0.87  0 0 0 0 0.91  0 0 0 0.13 0'/%3E%3C/filter%3E%3Crect width='640' height='256' filter='url(%23b)'/%3E%3C/svg%3E");
  }

  * {
    box-sizing: border-box;
  }

  button, input, .repo-slot {
    transition: color 120ms ease-in-out, background-color 120ms ease-in-out,
                filter 130ms ease-in-out, opacity 120ms ease-in-out;
  }

  @media (prefers-reduced-motion: reduce) {
    *, *::before, *::after { animation: none !important; transition: none !important; }
  }

  html, body {
    margin: 0;
    min-height: 100vh;
    background-color: #060a0d;
    background-image:
      var(--brushed-grain),
      radial-gradient(ellipse 85% 55% at 50% 0%, rgba(44, 66, 78, 0.45), transparent 72%),
      linear-gradient(125deg, #0b1217 0%, #17242d 28%, #0c141a 56%, #192831 84%, #090f14 100%);
    background-attachment: fixed;
    color: var(--text-primary);
    font-family: var(--font-data);
    font-size: 13px;
    line-height: 1.48;
    overflow-x: hidden;
  }

  /* =========================================================================
     PERIMETER ARMOR FRAME (Sparse outer circuit traces & machined bezel)
     Strictly outside reading areas per 3LG-UI-001 §2
     ========================================================================= */
  .armor-shell {
    position: relative;
    min-height: 100vh;
    width: 100%;
    padding: 16px 28px 20px;
  }

  .perimeter-traces {
    position: fixed;
    inset: 0;
    width: 100vw;
    height: 100vh;
    pointer-events: none;
    z-index: 0;
  }

  /* =========================================================================
     TRUE 8-SIDED 45° CHAMFERED BORDER ENGINE (::before frame + ::after plate)
     Never clips diagonal corners!
     ========================================================================= */
  .chamfer-box {
    position: relative;
    z-index: 1;
    isolation: isolate;
    --c: 10px;
    --bw: 1px;
    --frame: linear-gradient(155deg, #5c717d 0%, #2a3942 48%, #162026 100%);
    --plate: var(--brushed-grain), linear-gradient(160deg, #16232b 0%, #0e171d 52%, #0a1116 100%);
  }

  .chamfer-box::before,
  .chamfer-box::after {
    content: "";
    position: absolute;
    pointer-events: none;
  }

  .chamfer-box::before {
    inset: 0;
    z-index: -2;
    background: var(--frame);
    clip-path: polygon(
      var(--c) 0, calc(100% - var(--c)) 0,
      100% var(--c), 100% calc(100% - var(--c)),
      calc(100% - var(--c)) 100%, var(--c) 100%,
      0 calc(100% - var(--c)), 0 var(--c)
    );
  }

  .chamfer-box::after {
    inset: var(--bw);
    z-index: -1;
    background: var(--plate);
    clip-path: polygon(
      calc(var(--c) - var(--bw) * 0.42) 0, calc(100% - var(--c) + var(--bw) * 0.42) 0,
      100% calc(var(--c) - var(--bw) * 0.42), 100% calc(100% - var(--c) + var(--bw) * 0.42),
      calc(100% - var(--c) + var(--bw) * 0.42) 100%, calc(var(--c) - var(--bw) * 0.42) 100%,
      0 calc(100% - var(--c) + var(--bw) * 0.42), 0 calc(var(--c) - var(--bw) * 0.42)
    );
    box-shadow: inset 0 1px 0 rgba(214, 224, 227, 0.11), inset 0 -1px 0 rgba(0, 0, 0, 0.85);
  }

  /* Main Chassis Plate (14px chamfer) */
  .chassis {
    position: relative;
    z-index: 1;
    max-width: 1864px;
    margin: 0 auto;
    padding: 16px 22px 20px;
    --c: 14px;
    --bw: 1.5px;
    --frame: linear-gradient(150deg, #627885 0%, #2c3c46 35%, #19252c 70%, #445864 100%);
    --plate: var(--brushed-grain),
      radial-gradient(ellipse 90% 60% at 50% 8%, rgba(36, 56, 68, 0.58), transparent 68%),
      linear-gradient(135deg, #121d24 0%, #0d151b 45%, #16242d 82%, #0b1217 100%);
    filter: drop-shadow(0 0 24px rgba(0, 0, 0, 0.78));
  }

  /* Machined corner rivets helper */
  .rivet {
    position: absolute;
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: radial-gradient(circle at 32% 32%, #7f94a0 0%, #2f3e47 55%, #090e12 100%);
    box-shadow: 0 0 0 1px rgba(0, 0, 0, 0.82);
    pointer-events: none;
    z-index: 3;
  }
  .rivet.tl { top: 9px; left: 9px; }
  .rivet.tr { top: 9px; right: 9px; }
  .rivet.bl { bottom: 9px; left: 9px; }
  .rivet.br { bottom: 9px; right: 9px; }

  /* =========================================================================
     1. HEADER RAIL (10px chamfer)
     ========================================================================= */
  .header-plate {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 18px;
    padding: 11px 20px;
    margin-bottom: 16px;
    --c: 10px;
    --bw: 1.5px;
    --frame: linear-gradient(180deg, #5c717e 0%, #28363e 55%, #151e24 100%);
    --plate: var(--brushed-grain),
      linear-gradient(180deg, #131e26 0%, #0a1015 62%, #0f181f 100%);
  }

  .brand {
    display: flex;
    align-items: center;
    gap: 16px;
    min-width: 0;
  }

  .glyph-well {
    width: 52px;
    height: 52px;
    flex-shrink: 0;
    display: grid;
    place-items: center;
    --c: 8px;
    --bw: 1.5px;
    --frame: linear-gradient(145deg, var(--emitter) 0%, var(--emitter-shadow) 65%, #1c2b33 100%);
    --plate: radial-gradient(circle at 50% 50%, rgba(21, 255, 255, 0.16) 0%, #070d11 72%);
    filter: drop-shadow(0 0 6px rgba(21, 255, 255, 0.36));
  }

  .glyph-svg {
    width: 44px;
    height: 44px;
    display: block;
    filter: drop-shadow(0 0 4px rgba(21, 255, 255, 0.58));
  }

  /* 3LG-UI-001 §5: Cinzel Decorative on RepoForge wordmark ONLY */
  .brand-title {
    position: relative;
    display: inline-block;
    margin: 0;
    padding-bottom: 6px;
    font-family: var(--font-brand);
    font-size: 31px;
    font-weight: 700;
    letter-spacing: 0.08em;
    line-height: 1.05;
    color: var(--emitter);
    text-shadow:
      0 0 2px rgba(143, 255, 255, 0.85),
      0 0 12px rgba(21, 255, 255, 0.48),
      0 2px 4px rgba(0, 0, 0, 0.9);
  }

  .brand-title::after {
    content: "";
    display: block;
    position: absolute;
    left: 0;
    right: -22px;
    bottom: 0;
    height: 2px;
    border-radius: 2px;
    background: linear-gradient(
      90deg,
      rgba(143, 255, 255, 0.98) 0%,
      rgba(21, 255, 255, 0.92) 42%,
      rgba(21, 255, 255, 0.35) 78%,
      rgba(21, 255, 255, 0.0) 100%
    );
    box-shadow:
      0 0 6px rgba(21, 255, 255, 0.88),
      0 0 14px rgba(21, 255, 255, 0.48);
  }

  .brand-sub {
    margin-top: 3px;
    font-family: var(--font-data);
    font-size: 11px;
    letter-spacing: 0.13em;
    color: var(--text-secondary);
    text-transform: uppercase;
  }

  .header-active-repo {
    flex: 1 1 auto;
    min-width: 0;
    padding: 0 14px;
    text-align: center;
    font-family: var(--font-display);
    font-size: clamp(15px, 1.85vw, 24px);
    font-weight: 700;
    letter-spacing: 0.06em;
    line-height: 1.15;
    color: var(--text-secondary);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    transition: color 160ms ease, text-shadow 160ms ease;
  }

  .header-active-repo.has-repo {
    color: var(--emitter);
    text-shadow:
      0 0 2px rgba(143, 255, 255, 0.7),
      0 0 10px rgba(21, 255, 255, 0.36);
  }

  .deps-alert-row td {
    padding-top: 8px !important;
    padding-bottom: 2px !important;
    border-bottom: none !important;
  }

  .deps-alert-text {
    color: #ff4b78 !important;
    font-family: var(--font-display);
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 0.1em;
    text-transform: uppercase;
    text-shadow: 0 0 8px rgba(255, 75, 120, 0.42);
  }

  .deps-val-cyan {
    color: var(--emitter) !important;
    font-weight: 600;
    text-shadow: 0 0 6px rgba(21, 255, 255, 0.28);
  }

  .dep-pills {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 6px;
  }

  .dep-pill {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    padding: 2px 7px;
    font-family: var(--font-data);
    font-size: 10.5px;
    border: 1px solid rgba(138, 152, 168, 0.35);
    background: rgba(8, 12, 17, 0.85);
    color: var(--text-primary);
  }

  .dep-pill.dep-installed {
    border-color: rgba(34, 229, 168, 0.55);
    color: #22e5a8;
  }

  .dep-pill.dep-auto {
    border-color: rgba(21, 255, 255, 0.55);
    color: var(--emitter);
  }

  .dep-pill.dep-missing {
    border-color: rgba(251, 191, 36, 0.65);
    color: #fbbf24;
  }

  .dep-pill.dep-unsupported {
    border-color: rgba(255, 75, 120, 0.65);
    color: #ff4b78;
  }

  .dep-provision-btn {
    padding: 2px 9px;
    font-family: var(--font-display);
    font-size: 9.5px;
    font-weight: 700;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: #061015;
    background: linear-gradient(135deg, #15ffff, #22e5a8);
    border: 1px solid #15ffff;
    cursor: pointer;
    box-shadow: 0 0 10px rgba(21, 255, 255, 0.28);
  }

  .dep-provision-btn:hover {
    filter: brightness(1.1);
  }

  .dep-provision-btn:disabled {
    opacity: 0.5;
    cursor: wait;
  }

  .rubric-help-wrap {
    position: relative;
    display: inline-flex;
    align-items: center;
    margin-left: 8px;
  }

  .rubric-help-btn {
    padding: 1px 6px;
    font-family: var(--font-data);
    font-size: 9.5px;
    letter-spacing: 0.06em;
    color: var(--emitter);
    background: rgba(21, 255, 255, 0.08);
    border: 1px solid rgba(21, 255, 255, 0.4);
    cursor: pointer;
  }

  .rubric-popover {
    display: none;
    position: absolute;
    right: 0;
    bottom: calc(100% + 8px);
    width: 340px;
    z-index: 40;
    padding: 12px 14px;
    background: #070b10;
    border: 1px solid rgba(21, 255, 255, 0.55);
    box-shadow: 0 12px 32px rgba(0, 0, 0, 0.85), 0 0 14px rgba(21, 255, 255, 0.16);
    font-family: var(--font-data);
    font-size: 11px;
    line-height: 1.5;
    color: #d6e2ec;
    text-align: left;
  }

  .rubric-help-wrap:hover .rubric-popover,
  .rubric-help-wrap.open .rubric-popover {
    display: block;
  }

  .rubric-popover-title {
    font-family: var(--font-display);
    font-size: 10px;
    letter-spacing: 0.12em;
    color: var(--emitter);
    margin-bottom: 6px;
    text-transform: uppercase;
  }

  .rubric-popover ul {
    margin: 0 0 8px 0;
    padding-left: 15px;
  }

  .rubric-popover li {
    margin-bottom: 3px;
  }

  .rubric-popover-foot {
    color: #8ea0b2;
    font-size: 10px;
    border-top: 1px solid rgba(21, 255, 255, 0.18);
    padding-top: 6px;
  }

  .panel-slash {
    color: var(--emitter);
    font-weight: 700;
  }

  .rf-toast {
    position: fixed;
    top: 90px;
    right: 26px;
    z-index: 950;
    width: min(440px, calc(100vw - 40px));
    padding: 14px 16px;
    --c: 9px;
    --bw: 1.5px;
    --frame: linear-gradient(135deg, var(--emitter) 0%, #0d626b 55%, var(--emitter) 100%);
    --plate: var(--brushed-grain), linear-gradient(180deg, rgba(10, 24, 32, 0.97) 0%, rgba(6, 13, 18, 0.98) 100%);
    box-shadow: 0 14px 36px rgba(0, 0, 0, 0.72), 0 0 18px rgba(21, 255, 255, 0.16);
    animation: toast-in 180ms ease-out;
  }

  @keyframes toast-in {
    from { opacity: 0; transform: translateY(-8px); }
    to { opacity: 1; transform: translateY(0); }
  }

  .rf-toast-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    margin-bottom: 8px;
    font-family: var(--font-display);
    font-size: 11px;
    letter-spacing: 0.1em;
    color: var(--emitter);
  }

  .rf-toast-body {
    font-family: var(--font-data);
    font-size: 12px;
    line-height: 1.5;
    color: var(--text-primary);
  }

  .rf-toast-deps {
    margin: 8px 0;
    padding: 8px 10px;
    background: rgba(3, 9, 14, 0.88);
    border: 1px solid rgba(21, 255, 255, 0.28);
    border-radius: 3px;
    font-family: var(--font-data);
    font-size: 11px;
    font-weight: 600;
    letter-spacing: 0.08em;
    color: var(--emitter);
    white-space: pre-wrap;
  }

  .rf-toast-actions {
    display: flex;
    align-items: center;
    gap: 8px;
    margin-top: 10px;
  }

  .header-actions {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
    flex-shrink: 0;
  }

  .telemetry-chip {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    padding: 8px 14px;
    font-family: var(--font-display);
    font-size: 11px;
    letter-spacing: 0.11em;
    color: var(--text-primary);
    --c: 6px;
    --bw: 1px;
    --frame: linear-gradient(160deg, #566b77 0%, #24323a 100%);
    --plate: var(--brushed-grain), linear-gradient(180deg, #131f27 0%, #090e12 100%);
  }

  .telemetry-chip strong {
    color: var(--emitter);
    font-weight: 700;
    text-shadow: 0 0 6px rgba(21, 255, 255, 0.48);
  }

  /* =========================================================================
     2. TWO-COLUMN WORKSTATION GRID
     ========================================================================= */
  .workstation {
    display: grid;
    grid-template-columns: minmax(520px, 1.02fr) minmax(560px, 0.98fr);
    gap: 18px;
    align-items: start;
  }

  @media (max-width: 1160px) {
    .workstation { grid-template-columns: 1fr; }
  }

  .panel-label {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    margin: 0 0 10px 2px;
    font-family: var(--font-display);
    font-size: 12px;
    font-weight: 600;
    letter-spacing: 0.15em;
    color: var(--metal-100);
    text-transform: uppercase;
  }

  .panel-label .active-tag {
    font-family: var(--font-data);
    font-size: 10.5px;
    color: var(--emitter);
    letter-spacing: 0.08em;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  /* =========================================================================
     LEFT COLUMN: PINNED REPOSITORY SLOTS (7px chamfer cards)
     ========================================================================= */
  .repo-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 8px;
  }

  @media (max-width: 680px) {
    .repo-grid { grid-template-columns: 1fr; }
  }

  /* Cold inactive brushed-metal card at rest; cyan groove on hover & active */
  .repo-slot {
    position: relative;
    padding: 9px 12px 8px;
    cursor: pointer;
    outline: none;
    --c: 7px;
    --bw: 1px;
    --frame: linear-gradient(155deg, #546873 0%, #26353e 52%, #141e24 100%);
    --plate: var(--brushed-grain),
      linear-gradient(155deg, #15222a 0%, #0d161c 55%, #091015 100%);
  }

  .repo-slot:hover {
    --frame: linear-gradient(155deg, rgba(21, 255, 255, 0.85) 0%, #008288 60%, rgba(21, 255, 255, 0.52) 100%);
    --plate: var(--brushed-grain),
      linear-gradient(155deg, #162932 0%, #0d1a22 58%, #0a1319 100%);
    filter: drop-shadow(0 0 6px rgba(21, 255, 255, 0.30));
  }

  .repo-slot:focus-visible {
    --frame: var(--emitter);
    filter: drop-shadow(0 0 6px rgba(21, 255, 255, 0.45));
  }

  /* Single active emitter card per selection group */
  .repo-slot.active {
    --bw: 1.5px;
    --frame: linear-gradient(145deg, var(--emitter-hi) 0%, var(--emitter) 42%, #00a8b0 85%, var(--emitter) 100%);
    --plate: var(--brushed-grain),
      radial-gradient(ellipse 90% 80% at 35% 15%, rgba(21, 255, 255, 0.14), transparent 72%),
      linear-gradient(155deg, #10262f 0%, #0a1820 60%, #081218 100%);
    filter: drop-shadow(0 0 7px rgba(21, 255, 255, 0.45));
  }

  .repo-id {
    font-family: var(--font-data);
    font-size: 13px;
    font-weight: 600;
    color: var(--metal-100);
    margin: 0 0 6px;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .repo-slot.active .repo-id {
    color: var(--emitter);
    text-shadow: 0 0 8px rgba(21, 255, 255, 0.45);
  }

  .capsule-row {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    margin-bottom: 6px;
  }

  .capsule {
    position: relative;
    display: inline-block;
    padding: 2px 7px;
    font-family: var(--font-data);
    font-size: 10px;
    font-weight: 500;
    letter-spacing: 0.05em;
    color: var(--text-primary);
    text-transform: uppercase;
    --c: 3px;
    --bw: 1px;
    --frame: #3f525d;
    --plate: #0a1116;
  }

  .repo-slot.active .capsule {
    --frame: #008288;
    --plate: #08151c;
    color: var(--metal-100);
  }

  .repo-desc {
    font-family: var(--font-data);
    font-size: 11px;
    line-height: 1.38;
    color: var(--text-secondary);
    margin: 0 0 7px;
    display: -webkit-box;
    -webkit-line-clamp: 2;
    -webkit-box-orient: vertical;
    overflow: hidden;
  }

  .repo-slot.active .repo-desc {
    color: var(--text-primary);
  }

  .repo-link {
    color: var(--emitter);
    text-decoration: none;
  }

  .repo-link:hover {
    text-decoration: underline;
  }

  .wb-telemetry {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
    padding: 6px 11px;
    margin-bottom: 10px;
    font-family: var(--font-data);
    font-size: 10.5px;
    letter-spacing: 0.06em;
    color: var(--text-secondary);
    --c: 4px;
    --bw: 1px;
    --frame: linear-gradient(90deg, #273740 0%, #3d525d 50%, #273740 100%);
    --plate: linear-gradient(180deg, #091015 0%, #060a0e 100%);
  }

  .wb-telemetry .tel-val {
    color: var(--metal-100);
    font-weight: 600;
  }

  .wb-telemetry .tel-ok {
    color: var(--success);
    font-weight: 600;
  }

  .wb-telemetry .tel-err {
    color: #ff4b78;
    font-weight: 700;
  }

  .btn-ghost.recipe-ready {
    border-color: var(--emitter);
    color: var(--emitter);
    background: rgba(21, 255, 255, 0.10);
  }

  .repo-price {
    font-family: var(--font-data);
    font-size: 12px;
    font-weight: 600;
    color: var(--metal-100);
    margin-bottom: 2px;
  }

  .repo-meta-line {
    font-family: var(--font-data);
    font-size: 10.5px;
    color: var(--text-secondary);
    letter-spacing: 0.03em;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .repo-slot.active .repo-meta-line {
    color: #9fd3d8;
  }

  /* =========================================================================
     RIGHT COLUMN: MAJOR INSPECTOR / WORKBENCH PLATE (10px chamfer)
     ========================================================================= */
  .right-column {
    position: sticky;
    top: 14px;
    display: flex;
    flex-direction: column;
    gap: 14px;
  }

  .inspector-plate {
    padding: 16px 18px 18px;
    --c: 10px;
    --bw: 1.5px;
    --frame: linear-gradient(155deg, #5d727e 0%, #2a3a43 48%, #162128 100%);
    --plate: var(--brushed-grain),
      linear-gradient(160deg, #16232b 0%, #0e171d 48%, #0a1116 100%);
  }

  .mode-view { display: flex; flex-direction: column; }
  .hidden { display: none !important; }

  .kv-table {
    width: 100%;
    border-collapse: collapse;
    margin-bottom: 14px;
    font-size: 12.5px;
  }

  .kv-table td {
    padding: 4.5px 0;
    border-bottom: 1px solid rgba(64, 84, 95, 0.28);
    vertical-align: top;
  }

  .kv-table tr:last-child td { border-bottom: none; }

  .kv-table td:first-child {
    width: 148px;
    color: var(--text-secondary);
    text-transform: uppercase;
    font-size: 11px;
    letter-spacing: 0.09em;
    padding-top: 5px;
  }

  .kv-table td:last-child {
    color: var(--metal-100);
    word-break: break-all;
  }

  /* =========================================================================
     HARDWARE CHAMFERED BUTTONS (5px chamfer, cold inactive, cyan/crimson active)
     ========================================================================= */
  .action-pair {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 12px;
    margin-top: 12px;
    margin-bottom: 0;
  }

  .btn-chamfer {
    position: relative;
    z-index: 1;
    isolation: isolate;
    border: none;
    background: transparent;
    padding: 10px 14px;
    cursor: pointer;
    font-family: var(--font-display);
    font-size: 11.5px;
    font-weight: 600;
    letter-spacing: 0.11em;
    text-transform: uppercase;
    color: var(--metal-100);
    white-space: nowrap;
    --c: 5px;
    --bw: 1.5px;
    --frame: linear-gradient(160deg, #5a707c 0%, #2a3942 55%, #182329 100%);
    --plate: var(--brushed-grain), linear-gradient(180deg, #18262f 0%, #0d161c 55%, #091015 100%);
  }

  .btn-chamfer::before,
  .btn-chamfer::after {
    content: "";
    position: absolute;
    pointer-events: none;
  }

  .btn-chamfer::before {
    inset: 0;
    z-index: -2;
    background: var(--frame);
    clip-path: polygon(
      var(--c) 0, calc(100% - var(--c)) 0,
      100% var(--c), 100% calc(100% - var(--c)),
      calc(100% - var(--c)) 100%, var(--c) 100%,
      0 calc(100% - var(--c)), 0 var(--c)
    );
  }

  .btn-chamfer::after {
    inset: var(--bw);
    z-index: -1;
    background: var(--plate);
    clip-path: polygon(
      calc(var(--c) - var(--bw) * 0.42) 0, calc(100% - var(--c) + var(--bw) * 0.42) 0,
      100% calc(var(--c) - var(--bw) * 0.42), 100% calc(100% - var(--c) + var(--bw) * 0.42),
      calc(100% - var(--c) + var(--bw) * 0.42) 100%, calc(var(--c) - var(--bw) * 0.42) 100%,
      0 calc(100% - var(--c) + var(--bw) * 0.42), 0 calc(var(--c) - var(--bw) * 0.42)
    );
    box-shadow: inset 0 1px 0 rgba(214, 224, 227, 0.12), inset 0 -1px 0 rgba(0, 0, 0, 0.85);
  }

  .btn-chamfer:hover:not(:disabled) {
    --frame: linear-gradient(145deg, var(--emitter-hi) 0%, var(--emitter) 55%, #008b92 100%);
    color: var(--emitter);
    filter: drop-shadow(0 0 5px rgba(21, 255, 255, 0.35));
  }

  .btn-chamfer:focus-visible {
    outline: none;
    --frame: var(--emitter);
    filter: drop-shadow(0 0 6px rgba(21, 255, 255, 0.55));
  }

  .btn-chamfer:active:not(:disabled) {
    filter: brightness(0.92);
  }

  .btn-chamfer:disabled {
    cursor: not-allowed;
    color: var(--text-disabled);
    --frame: #243138;
    --plate: #0a1015;
    filter: none;
  }

  /* Active Cyan Emitter Button (e.g., VERIFY, RUN, OPEN TERMINAL, COPY SHELL CMD) */
  .btn-primary {
    color: var(--emitter);
    --frame: linear-gradient(145deg, var(--emitter-hi) 0%, var(--emitter) 50%, #008b92 100%);
    --plate: var(--brushed-grain),
      radial-gradient(ellipse 80% 70% at 50% 0%, rgba(21, 255, 255, 0.17), transparent 72%),
      linear-gradient(180deg, #0e252e 0%, #08171e 100%);
    filter: drop-shadow(0 0 5px rgba(21, 255, 255, 0.36));
  }

  .btn-primary:hover:not(:disabled) {
    color: #ffffff;
    filter: drop-shadow(0 0 8px rgba(21, 255, 255, 0.58));
  }

  /* Destructive Crimson Emitter Button (GC ORPHANS, DESTROY SESSION) */
  .btn-destructive {
    color: #ff4b78;
    --frame: linear-gradient(145deg, #ff5d87 0%, var(--danger) 55%, #7e1330 100%);
    --plate: var(--brushed-grain),
      radial-gradient(ellipse 80% 70% at 50% 0%, rgba(227, 38, 85, 0.20), transparent 72%),
      linear-gradient(180deg, #210e15 0%, #14090d 100%);
    filter: drop-shadow(0 0 4px rgba(227, 38, 85, 0.35));
  }

  .btn-destructive:hover:not(:disabled) {
    color: #ff9bb4;
    --frame: #ff5b86;
    filter: drop-shadow(0 0 7px rgba(227, 38, 85, 0.55));
  }

  .btn-sm {
    padding: 7px 12px;
    font-size: 10.5px;
    letter-spacing: 0.09em;
  }

  .btn-ghost {
    border: 1px solid #354650;
    background: linear-gradient(180deg, #142027 0%, #0a1015 100%);
    color: var(--text-secondary);
    padding: 4px 10px;
    cursor: pointer;
    font-family: var(--font-data);
    font-size: 10.5px;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    white-space: nowrap;
  }

  .btn-ghost:hover:not(:disabled) {
    border-color: var(--emitter);
    color: var(--emitter);
  }

  .btn-ghost:disabled {
    opacity: 0.4;
    cursor: not-allowed;
  }

  .btn-ghost.active-sort {
    border-color: var(--emitter);
    color: var(--emitter);
    background: rgba(21, 255, 255, 0.09);
  }

  /* =========================================================================
     EVIDENCE CONSOLE WELL & LIVE WORKBENCH STDOUT RECESS
     ========================================================================= */
  .console-well {
    padding: 14px 15px;
    min-height: 170px;
    max-height: 360px;
    overflow: auto;
    font-family: var(--font-data);
    font-size: 12.5px;
    line-height: 1.55;
    color: var(--text-primary);
    white-space: pre-wrap;
    word-break: break-word;
    user-select: text;
    --c: 7px;
    --bw: 1px;
    --frame: linear-gradient(180deg, #1c2930 0%, #3d525d 100%);
    --plate: var(--brushed-grain), linear-gradient(180deg, #060b0f 0%, #0a1116 100%);
  }

  /* Live Workbench Mode */
  .wb-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    margin-bottom: 10px;
  }

  .wb-header .panel-label {
    margin: 0;
    min-width: 0;
    flex: 1;
    white-space: nowrap;
    overflow: hidden;
  }

  .repo-url-cell {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
  }
  .copy-clone-btn {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 3px 8px;
    font-family: var(--font-data);
    font-size: 11px;
    color: var(--emitter);
    background: rgba(12, 88, 96, 0.25);
    border: 1px solid rgba(56, 232, 240, 0.45);
    border-radius: 3px;
    cursor: pointer;
    transition: background 120ms ease, border-color 120ms ease;
    word-break: break-all;
    text-align: left;
  }
  .copy-clone-btn:hover {
    background: rgba(56, 232, 240, 0.18);
    border-color: var(--emitter);
  }
  .copy-clone-badge {
    font-size: 10px;
    letter-spacing: 0.06em;
    color: var(--text-primary);
    background: rgba(56, 232, 240, 0.2);
    padding: 1px 5px;
    border-radius: 2px;
    white-space: nowrap;
  }
  .export-bar {
    display: flex;
    gap: 8px;
    margin-top: 8px;
  }
  .dock-combined-input {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 1px 10px;
  }
  .dock-dest-input {
    flex: 0 1 auto;
    min-width: 130px;
    max-width: 65%;
    background: transparent;
    border: none;
    outline: none;
    color: var(--text-secondary);
    font-family: var(--font-data);
    font-size: 12.5px;
    padding: 7px 0;
  }
  .dock-dest-input:focus {
    color: var(--emitter);
  }
  .dock-prompt-sep {
    color: var(--emitter);
    font-family: var(--font-data);
    font-size: 12.5px;
    user-select: none;
    opacity: 0.85;
    flex-shrink: 0;
  }
  .dock-cmd-input {
    flex: 1 1 80px;
    padding: 7px 2px;
  }
  .dock-pin-toggle {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    user-select: none;
  }
  .dock-pin-toggle input[type="checkbox"] {
    appearance: none;
    -webkit-appearance: none;
    width: 10px;
    height: 10px;
    margin: 0;
    border: 1px solid var(--metal-300);
    border-radius: 2px;
    background: rgba(6, 12, 18, 0.9);
    cursor: pointer;
    flex-shrink: 0;
  }
  .dock-pin-toggle input[type="checkbox"]:checked {
    border-color: var(--emitter);
    background: var(--emitter);
    box-shadow: 0 0 6px rgba(21, 255, 255, 0.65);
  }
  .dock-pin-toggle.is-pinned {
    --frame: linear-gradient(135deg, var(--emitter) 0%, #1c808c 55%, var(--emitter) 100%);
    color: var(--emitter);
  }
  .wb-status-bar {
    display: flex;
    flex-direction: column;
    gap: 5px;
    padding: 6px 11px 7px;
    margin-bottom: 8px;
    font-family: var(--font-data);
    font-size: 11px;
    color: var(--text-secondary);
    --c: 4px;
    --bw: 1px;
    --frame: linear-gradient(90deg, #273740 0%, #3d525d 50%, #273740 100%);
    --plate: linear-gradient(180deg, #091015 0%, #060a0e 100%);
  }
  .wb-status-bar.st-running { --frame: linear-gradient(90deg, #0c5860 0%, var(--emitter) 50%, #0c5860 100%); color: var(--emitter); }
  .wb-status-bar.st-ok { --frame: linear-gradient(90deg, #154e3c 0%, var(--success) 50%, #154e3c 100%); color: var(--success); }
  .wb-status-bar.st-warn { --frame: linear-gradient(90deg, #664912 0%, #ffb84d 50%, #664912 100%); color: #ffd080; }
  .wb-status-bar.st-err { --frame: linear-gradient(90deg, #5e1828 0%, #ff4b78 50%, #5e1828 100%); color: #ff7a99; }
  .wb-status-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
  }
  .wb-status-timer {
    font-weight: 700;
    white-space: nowrap;
    letter-spacing: 0.05em;
  }
  .wb-progress-track {
    position: relative;
    height: 3px;
    width: 100%;
    background: rgba(60, 82, 94, 0.35);
    overflow: hidden;
    border-radius: 1px;
  }
  .wb-progress-fill {
    height: 100%;
    width: 0%;
    background: var(--emitter);
    transition: width 0.2s ease;
  }
  .wb-status-bar.st-running .wb-progress-fill {
    position: absolute;
    width: 34%;
    animation: wb-sweep 1.3s ease-in-out infinite;
    box-shadow: 0 0 8px var(--emitter);
  }
  .wb-status-bar.st-ok .wb-progress-fill { width: 100%; background: var(--success); }
  .wb-status-bar.st-warn .wb-progress-fill { width: 100%; background: #ffb84d; }
  .wb-status-bar.st-err .wb-progress-fill { width: 100%; background: #ff4b78; }
  @keyframes wb-sweep {
    0% { left: -35%; }
    100% { left: 105%; }
  }

  .wb-terminal {
    padding: 12px 14px;
    height: 275px;
    overflow: auto;
    font-family: var(--font-data);
    font-size: 12.5px;
    line-height: 1.5;
    color: var(--metal-100);
    white-space: pre-wrap;
    word-break: break-word;
    user-select: text;
    margin-bottom: 8px;
    --c: 7px;
    --bw: 1px;
    --frame: linear-gradient(180deg, #1b282f 0%, #3d525d 100%);
    --plate: linear-gradient(180deg, #05090c 0%, #080e13 100%);
  }

  .ansi-bold { font-weight: 700; }
  .ansi-dim { opacity: 0.68; }
  .ansi-black { color: #6c7d87; }
  .ansi-red { color: #ff6488; }
  .ansi-green { color: #4dffb8; }
  .ansi-yellow { color: #ffd166; }
  .ansi-blue { color: #63b3ff; }
  .ansi-magenta { color: #d68fff; }
  .ansi-cyan { color: var(--emitter); }
  .ansi-white { color: #e8f1f4; }
  .ansi-bg-cyan { background: rgba(21, 255, 255, 0.22); color: #e8ffff; padding: 0 3px; }
  .ansi-bg-yellow { background: rgba(255, 209, 102, 0.22); color: #fff0c2; padding: 0 3px; }
  .ansi-bg-green { background: rgba(77, 255, 184, 0.22); color: #e0fff2; padding: 0 3px; }
  .ansi-bg-red { background: rgba(255, 100, 136, 0.24); color: #ffe0e8; padding: 0 3px; }

  .wb-callout {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
    padding: 8px 12px;
    margin-bottom: 8px;
    font-family: var(--font-data);
    font-size: 11.5px;
    color: #ffe2a8;
    --c: 5px;
    --bw: 1.5px;
    --frame: linear-gradient(90deg, #8a5a10 0%, #ffb84d 50%, var(--emitter) 100%);
    --plate: linear-gradient(180deg, #1b160a 0%, #100d07 100%);
  }
  .wb-callout-msg { flex: 1; min-width: 200px; line-height: 1.4; }
  .wb-callout-btns { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }

  .wb-runbar {
    display: flex;
    align-items: center;
    gap: 8px;
    margin-bottom: 10px;
  }

  .wb-actions-bar {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
    padding: 7px 10px;
    margin-top: 8px;
    margin-bottom: 0;
    --c: 5px;
    --bw: 1px;
    --frame: linear-gradient(90deg, #273740 0%, #445c68 50%, #273740 100%);
    --plate: linear-gradient(180deg, #0b1318 0%, #070d11 100%);
  }
  .wb-actions-label {
    font-family: var(--font-display);
    font-size: 10px;
    font-weight: 600;
    letter-spacing: 0.12em;
    color: var(--text-secondary);
    margin-right: 4px;
    white-space: nowrap;
  }
  .action-chip {
    font-family: var(--font-data);
    font-size: 11px;
    padding: 4px 9px;
    border-color: rgba(21, 255, 255, 0.35);
    color: var(--metal-100);
    background: rgba(21, 255, 255, 0.06);
  }
  .action-chip:hover:not(:disabled) {
    border-color: var(--emitter);
    color: var(--emitter);
    background: rgba(21, 255, 255, 0.14);
  }
  .action-chip.is-server {
    border-color: rgba(255, 184, 77, 0.55);
    color: #ffd88a;
    background: rgba(255, 184, 77, 0.08);
  }
  .action-chip.is-server:hover:not(:disabled) {
    border-color: #ffb84d;
    color: #fff0c2;
    background: rgba(255, 184, 77, 0.18);
  }
  .chip-tag {
    font-size: 9px;
    opacity: 0.85;
    margin-left: 5px;
    letter-spacing: 0.06em;
  }

  .wb-cursor {
    display: inline-block;
    width: 7px;
    height: 14px;
    background: var(--emitter);
    vertical-align: middle;
    margin-left: 2px;
    animation: blink 1.1s steps(1) infinite;
  }

  @keyframes blink {
    0%, 50% { opacity: 1; }
    50.01%, 100% { opacity: 0; }
  }

  /* =========================================================================
     NAVIGABLE FILE MANAGER DRAWER (round-15 preserved verbatim)
     ========================================================================= */
  .fm-drawer {
    margin-bottom: 12px;
    overflow: hidden;
    --c: 7px;
    --bw: 1px;
    --frame: linear-gradient(160deg, #4b5f6a 0%, #24323a 100%);
    --plate: var(--brushed-grain), linear-gradient(180deg, #0d161c 0%, #080e13 100%);
  }

  .fm-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 8px 11px;
    background: rgba(18, 29, 36, 0.88);
    border-bottom: 1px solid rgba(60, 80, 91, 0.65);
    flex-wrap: wrap;
  }

  .fm-left, .fm-right {
    display: flex;
    align-items: center;
    gap: 6px;
  }

  .fm-title {
    font-family: var(--font-display);
    font-size: 11px;
    font-weight: 600;
    letter-spacing: 0.14em;
    color: var(--metal-100);
    margin-left: 4px;
  }

  .fm-cwd {
    font-family: var(--font-data);
    font-size: 11px;
    color: var(--emitter);
    margin-left: 4px;
  }

  .fm-scroll {
    max-height: 205px;
    overflow: auto;
  }

  .fm-table {
    width: 100%;
    border-collapse: collapse;
    font-family: var(--font-data);
    font-size: 11.5px;
  }

  .fm-table thead th {
    position: sticky;
    top: 0;
    background: #0c141a;
    color: var(--text-secondary);
    text-align: left;
    padding: 6px 10px;
    font-size: 10px;
    letter-spacing: 0.11em;
    border-bottom: 1px solid rgba(58, 78, 88, 0.55);
  }

  .fm-table tbody tr {
    cursor: pointer;
    border-bottom: 1px solid rgba(42, 57, 65, 0.35);
  }

  .fm-table tbody tr:hover {
    background: rgba(21, 255, 255, 0.08);
  }

  .fm-table td {
    padding: 5px 10px;
    color: var(--text-secondary);
    white-space: nowrap;
  }

  .fm-table td.fm-dir {
    color: var(--emitter);
    font-weight: 600;
  }

  .fm-table td.fm-file {
    color: var(--metal-100);
  }

  /* =========================================================================
     DOCKED WORKBENCH TOOLBAR (matching Screenshot 2 bottom dock)
     ========================================================================= */
  .wb-toolbar {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }

  .shell-input-wrap {
    flex: 1;
    min-width: 160px;
    padding: 1px;
    --c: 4px;
    --bw: 1px;
    --frame: linear-gradient(180deg, #1d2a31 0%, #445864 100%);
    --plate: #060a0e;
  }

  .shell-input-wrap:focus-within {
    --frame: var(--emitter);
    filter: drop-shadow(0 0 4px rgba(21, 255, 255, 0.38));
  }

  .shell-input {
    width: 100%;
    background: transparent;
    border: none;
    outline: none;
    color: var(--metal-100);
    font-family: var(--font-data);
    font-size: 12.5px;
    padding: 7px 11px;
  }

  .shell-input::placeholder {
    color: var(--text-disabled);
  }

  /* Preflight bottom workbench preview dock (matches Screenshot 2 section 03) */
  .preflight-dock {
    padding: 14px 18px 16px;
    --c: 10px;
    --bw: 1.5px;
    --frame: linear-gradient(155deg, #556a76 0%, #27363f 55%, #151f26 100%);
    --plate: var(--brushed-grain), linear-gradient(160deg, #15222a 0%, #0c141a 100%);
  }

  .dock-row {
    display: flex;
    align-items: center;
    gap: 10px;
    margin-bottom: 10px;
  }

  .dock-btns {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
  }

  /* Custom Recessed Scrollbars */
  ::-webkit-scrollbar { width: 6px; height: 6px; }
  ::-webkit-scrollbar-track { background: #070b0f; }
  ::-webkit-scrollbar-thumb { background: #2f414b; }
  ::-webkit-scrollbar-thumb:hover { background: var(--emitter); }
</style>
</head>
<body>
  <!-- Sparse Outer Armored Perimeter Circuit Traces (strictly outside reading zones) -->
  <svg class="perimeter-traces" viewBox="0 0 1920 1080" preserveAspectRatio="none" aria-hidden="true">
    <defs>
      <filter id="cyanGlow" x="-20%" y="-20%" width="140%" height="140%">
        <feGaussianBlur stdDeviation="2.5" result="blur"/>
        <feMerge>
          <feMergeNode in="blur"/>
          <feMergeNode in="SourceGraphic"/>
        </feMerge>
      </filter>
    </defs>
    <!-- Top-left machined conduit -->
    <path d="M 10 420 L 10 115 L 44 82 L 44 12 L 260 12" fill="none" stroke="#1e2d35" stroke-width="2.5"/>
    <path d="M 10 380 L 10 140 L 34 116" fill="none" stroke="#15FFFF" stroke-width="1.5" opacity="0.78" filter="url(#cyanGlow)"/>
    <path d="M 18 590 L 18 455 L 6 443" fill="none" stroke="#15FFFF" stroke-width="1.3" opacity="0.62" filter="url(#cyanGlow)"/>
    <!-- Top-center subtle trace -->
    <path d="M 900 8 L 1045 8 L 1068 24 L 1165 24" fill="none" stroke="#15FFFF" stroke-width="1.3" opacity="0.56" filter="url(#cyanGlow)"/>
    <!-- Right-edge machined conduit -->
    <path d="M 1910 210 L 1910 610 L 1888 632 L 1888 955" fill="none" stroke="#1e2d35" stroke-width="2.5"/>
    <path d="M 1910 530 L 1910 740 L 1894 756" fill="none" stroke="#15FFFF" stroke-width="1.5" opacity="0.72" filter="url(#cyanGlow)"/>
    <!-- Bottom-center machined conduit -->
    <path d="M 740 1072 L 940 1072 L 966 1054 L 1160 1054" fill="none" stroke="#15FFFF" stroke-width="1.4" opacity="0.65" filter="url(#cyanGlow)"/>
  </svg>

  <div class="armor-shell">
    <div class="chassis chamfer-box">
      <span class="rivet tl" aria-hidden="true"></span>
      <span class="rivet tr" aria-hidden="true"></span>
      <span class="rivet bl" aria-hidden="true"></span>
      <span class="rivet br" aria-hidden="true"></span>

      <header class="header-plate chamfer-box">
        <div class="brand">
          <div class="glyph-well chamfer-box" aria-hidden="true">
            <svg viewBox="0 0 128 128" xmlns="http://www.w3.org/2000/svg" class="glyph-svg" fill="none" stroke="var(--emitter)" stroke-width="3" stroke-linecap="round" stroke-linejoin="round">
              <path class="glyph-ring-1" d="M 64,12 A 52,52 0 1 1 63.9,12 Z" stroke-dasharray="21.78 21.78" stroke-width="2" />
              <path class="glyph-ring-2" d="M 64,20 A 44,44 0 1 1 63.9,20 Z" stroke-dasharray="10 10" stroke-width="1.5" opacity="0.7" />
              <path class="glyph-hex" d="M64 30 L91.3 47 L91.3 81 L64 98 L36.7 81 L36.7 47 Z" />
              <text x="64" y="67" text-anchor="middle" dominant-baseline="middle" fill="var(--emitter)" stroke="none" font-size="56" font-weight="700" font-family="'Cinzel Decorative', Georgia, serif">Ψ</text>
            </svg>
          </div>
          <div>
            <h1 class="brand-title">RepoForge</h1>
            <div class="brand-sub">INTERACTIVE SANDBOX TRY WORKBENCH &amp; SUBMISSION EVIDENCE HARNESS • 127.0.0.1</div>
          </div>
        </div>
        <div id="header-active-repo" class="header-active-repo" aria-live="polite">SELECT A REPOSITORY SLOT</div>
        <div class="header-actions">
          <div class="telemetry-chip chamfer-box">MANIFESTS: <strong id="manifest-count">0</strong></div>
          <div class="telemetry-chip chamfer-box">LIVE SESSIONS: <strong id="session-count">0</strong></div>
          <button id="gc-btn" class="btn-chamfer btn-sm btn-destructive" type="button" title="Clean up leftover sandbox folders or stray processes if RepoForge crashed or was force-closed" aria-label="Clean up crashed or leftover sandboxes">CLEANUP</button>
        </div>
      </header>
      <div id="rf-toast" class="rf-toast chamfer-box hidden" role="status" aria-live="polite">
        <div class="rf-toast-head">
          <span id="rf-toast-title">SANDBOX DEPENDENCY SETUP</span>
          <button id="rf-toast-close" class="btn-ghost" type="button" style="padding:2px 7px;font-size:11px;" aria-label="Dismiss notification">×</button>
        </div>
        <div id="rf-toast-lead" class="rf-toast-body"></div>
        <pre id="rf-toast-deps" class="rf-toast-deps"></pre>
        <div id="rf-toast-tail" class="rf-toast-body"></div>
        <div class="rf-toast-actions">
          <button id="rf-toast-install-btn" class="btn-chamfer btn-sm btn-primary" type="button">INSTALL DEPS</button>
          <button id="rf-toast-dismiss-btn" class="btn-ghost" type="button">DISMISS</button>
        </div>
      </div>

      <div class="workstation">
        <section aria-label="Pinned Repository Slots">
          <div class="panel-label">
            <span>01 <span class="panel-slash">//</span> PINNED REPOSITORY SLOTS</span>
            <span id="active-indicator" class="active-tag">IDLE</span>
          </div>
          <div id="repo-grid" class="repo-grid" role="listbox" aria-label="Repositories">Loading manifests...</div>
        </section>

        <aside class="right-column">
          <div id="inspector" class="inspector-plate chamfer-box">
            <span class="rivet tl" aria-hidden="true"></span>
            <span class="rivet tr" aria-hidden="true"></span>
            <span class="rivet bl" aria-hidden="true"></span>
            <span class="rivet br" aria-hidden="true"></span>

            <!-- MODE A: Pre-Flight Disclosure & Evidence Console -->
            <div id="preflight-view" class="mode-view">
              <div class="panel-label">
                <span>02 <span class="panel-slash">//</span> PRE-FLIGHT DISCLOSURE &amp; EVIDENCE CONSOLE</span>
                <button id="resume-wb-btn" class="btn-ghost hidden" type="button">OPEN LIVE SANDBOX →</button>
              </div>
              <table class="kv-table" id="kv-table">
                <tbody>
                  <tr><td>Status</td><td>All slots cold. Select a repository slot to inspect pre-flight permissions, run a 5-dimension Scorecard Verify, or start an isolated Try session.</td></tr>
                </tbody>
              </table>
              <div id="pf-status-bar" class="wb-status-bar chamfer-box hidden">
                <div class="wb-status-row">
                  <span id="pf-status-text">READY</span>
                  <span style="display:inline-flex;align-items:center;">
                    <span id="pf-status-timer" class="wb-status-timer">IDLE</span>
                    <span class="rubric-help-wrap" id="rubric-help-wrap">
                      <button type="button" id="rubric-help-btn" class="rubric-help-btn" aria-label="Explain 5-dimension scorecard rubric">? RUBRIC</button>
                      <div class="rubric-popover" role="tooltip">
                        <div class="rubric-popover-title">5-Dimension Scorecard Rubric (100 pts)</div>
                        <ul>
                          <li><strong>Setup (25):</strong> 25 if &lt;30s, 20 if &ge;30s</li>
                          <li><strong>OS Parity (20):</strong> 20 (3 OS) · 12 (2 OS) · 5 (1 OS)</li>
                          <li><strong>Egress (25):</strong> 25 on 0 violations · Auto-F on leak</li>
                          <li><strong>Cost (15):</strong> 15 within cap · Auto-F on overrun</li>
                          <li><strong>Teardown (15):</strong> 15 clean diff · Auto-F on residue</li>
                        </ul>
                        <div class="rubric-popover-foot">
                          A: 90+ · B: 80+ · C: 70+ · D: 60+ · F: repo/security failure.<br/>
                          <strong>N/A:</strong> host prereq or unsupported OS (never penalizes the repo).
                        </div>
                      </div>
                    </span>
                  </span>
                </div>
                <div class="wb-progress-track"><div class="wb-progress-fill"></div></div>
              </div>
              <div id="console-well" class="console-well chamfer-box">Awaiting operator target selection...</div>
              <div id="export-bar" class="export-bar hidden">
                <button id="export-html-btn" class="btn-ghost recipe-ready" type="button" title="Download a self-contained HTML Evidence Card for this verification run">EXPORT SCORECARD (HTML)</button>
                <button id="export-json-btn" class="btn-ghost" type="button" title="Copy the raw immutable Scorecard JSON to clipboard">COPY JSON</button>
              </div>
              <div class="action-pair">
                <button id="run-btn" class="btn-chamfer btn-primary" type="button" disabled>VERIFY (SCORECARD)</button>
                <button id="try-btn" class="btn-chamfer" type="button" disabled>START TRY SESSION</button>
              </div>
            </div>

            <!-- MODE B: Live Sandbox Workbench + Navigable FILE MANAGER Drawer -->
            <div id="workbench-view" class="mode-view hidden">
              <div class="wb-header">
                <div class="panel-label">
                  <span>03 <span class="panel-slash">//</span> LIVE SANDBOX WORKBENCH</span>
                  <span id="wb-target-tag" class="active-tag"></span>
                </div>
                <button id="back-preflight-btn" class="btn-ghost" type="button">← PRE-FLIGHT</button>
              </div>
              <div id="wb-telemetry" class="wb-telemetry chamfer-box">
                <span>EGRESS: <span id="tel-egress" class="tel-val">none</span></span>
                <span>REQ: <span id="tel-req" class="tel-val">0 conn · 0 B</span></span>
                <span>VIOLATIONS: <span id="tel-viol" class="tel-ok">0</span></span>
                <span>SPEND: <span id="tel-spend" class="tel-val">$0.00 / $0.00</span></span>
              </div>
              <div id="wb-status-bar" class="wb-status-bar chamfer-box">
                <div class="wb-status-row">
                  <span id="wb-status-text">READY · Install dependencies or click a Repo Action below</span>
                  <span id="wb-status-timer" class="wb-status-timer">IDLE</span>
                </div>
                <div class="wb-progress-track"><div id="wb-progress-fill" class="wb-progress-fill"></div></div>
              </div>
              <div id="wb-terminal" class="wb-terminal chamfer-box"></div>
              <div id="wb-callout" class="wb-callout chamfer-box hidden">
                <div id="wb-callout-msg" class="wb-callout-msg"></div>
                <div class="wb-callout-btns">
                  <button id="wb-callout-install" class="btn-chamfer btn-primary btn-sm hidden" type="button">INSTALL DEPS NOW</button>
                  <button id="wb-callout-term" class="btn-chamfer btn-primary btn-sm" type="button">OPEN NATIVE TERMINAL</button>
                  <button id="wb-callout-copy" class="btn-ghost" type="button">COPY CMD</button>
                  <button id="wb-callout-close" class="btn-ghost" type="button" aria-label="Dismiss notice">×</button>
                </div>
              </div>
              <div class="wb-runbar">
                <button id="wb-run-btn" class="btn-chamfer btn-primary btn-sm" type="button">RUN</button>
                <div class="shell-input-wrap chamfer-box">
                  <input id="wb-input" class="shell-input" type="text" value="ls -la" placeholder="command inside sandbox..." aria-label="Sandbox command" />
                </div>
              </div>
              <div class="fm-drawer chamfer-box">
                <div class="fm-bar">
                  <div class="fm-left">
                    <button id="fm-sort-name" class="btn-ghost active-sort" type="button">NAME</button>
                    <button id="fm-sort-size" class="btn-ghost" type="button">SIZE</button>
                    <span class="fm-title">FILE MANAGER</span>
                    <span id="fm-cwd" class="fm-cwd">/</span>
                  </div>
                  <div class="fm-right">
                    <button id="fm-install-btn" class="btn-ghost" type="button" disabled>INSTALL DEPS</button>
                    <button id="fm-debug-btn" class="btn-ghost" type="button" title="Dump server + client diagnostic trace into terminal">DEBUG</button>
                    <button id="fm-up-btn" class="btn-ghost" type="button" disabled>↑ UP</button>
                    <button id="fm-refresh-btn" class="btn-ghost" type="button" aria-label="Refresh file manager">↻</button>
                  </div>
                </div>
                <div class="fm-scroll">
                  <table class="fm-table">
                    <thead>
                      <tr>
                        <th>PERMISSIONS</th>
                        <th>SIZE</th>
                        <th>MODIFIED</th>
                        <th>NAME ↑</th>
                      </tr>
                    </thead>
                    <tbody id="fm-tbody"></tbody>
                  </table>
                </div>
              </div>
              <div class="wb-toolbar">
                <button id="fm-brief-btn" class="btn-chamfer btn-sm" type="button" title="Inspect README & package metadata and refresh clickable Repo Actions">REPO ACTIONS</button>
                <button id="wb-term-btn" class="btn-chamfer btn-primary btn-sm" type="button">OPEN TERMINAL</button>
                <button id="wb-copy-btn" class="btn-chamfer btn-primary btn-sm" type="button">COPY SHELL CMD</button>
                <button id="wb-destroy-btn" class="btn-chamfer btn-destructive btn-sm" type="button">DESTROY SESSION</button>
              </div>
              <div id="wb-actions-bar" class="wb-actions-bar chamfer-box">
                <span class="wb-actions-label">REPO ACTIONS:</span>
                <span id="wb-actions-list" style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;">
                  <span style="font-size:11px;color:var(--text-secondary);">Detecting runnable commands...</span>
                </span>
              </div>
            </div>
          </div>

          <!-- Section 03 Idle Dock (visible in Pre-Flight mode, matching Screenshot 2) -->
          <div id="preflight-dock" class="preflight-dock chamfer-box">
            <span class="rivet tl" aria-hidden="true"></span>
            <span class="rivet tr" aria-hidden="true"></span>
            <div class="panel-label" style="margin-bottom:10px;">
              <span>03 // LIVE SANDBOX WORKBENCH (INTERACTIVE TRY SESSIONS)</span>
            </div>
            <div class="dock-row">
              <div class="shell-input-wrap dock-combined-input chamfer-box">
                <input id="clone-dest-input" class="dock-dest-input" type="text" value="~/repoforge-clones/repo" placeholder="~/repoforge-clones/repo" aria-label="Local clone destination path" title="Local clone destination path (editable for CLONE TO MACHINE)" />
                <span class="dock-prompt-sep" aria-hidden="true">$</span>
                <input id="dock-cmd-preview" class="shell-input dock-cmd-input" type="text" value="ls -la" readonly aria-label="Default sandbox command" />
              </div>
              <button id="dock-run-preview" class="btn-chamfer btn-primary btn-sm" type="button" disabled>RUN</button>
            </div>
            <div class="dock-btns">
              <button class="btn-chamfer btn-primary btn-sm" type="button" disabled>OPEN TERMINAL</button>
              <button class="btn-chamfer btn-primary btn-sm" type="button" disabled>COPY SHELL CMD</button>
              <button class="btn-chamfer btn-destructive btn-sm" type="button" disabled>DESTROY SESSION</button>
              <label id="clone-pin-label" class="btn-chamfer btn-sm dock-pin-toggle" title="Checkout the manifest's audited commit SHA instead of default branch"><input id="clone-pin-sha" type="checkbox" /><span>PIN SHA</span></label>
              <button id="clone-btn" class="btn-chamfer btn-sm" type="button" disabled title="Clone this repository directly onto your local machine">CLONE TO MACHINE</button>
            </div>
          </div>
        </aside>
      </div>
    </div>
  </div>

<script>
let MANIFESTS = [];
let ACKS = new Set();
let SESSIONS = [];
let ACTIVE_ID = null;
let ACTIVE_SESSION = null;
let FM_CWD = '';
let FM_PARENT = null;
let FM_ENTRIES = [];
let FM_SORT = 'name';
let FM_HAS_RECIPE = false;
let FM_DEPS_INSTALLED = true;
let LAST_SCORECARDS = {};
const CLIENT_DEBUG_LOG = [];

function logClientDebug(action, ok, detail) {
  if (CLIENT_DEBUG_LOG.length >= 50) CLIENT_DEBUG_LOG.shift();
  CLIENT_DEBUG_LOG.push({
    ts: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
    action,
    ok: Boolean(ok),
    detail: String(detail ?? '').slice(0, 240)
  });
}

function fmtDur(ms) {
  const n = Number(ms || 0);
  return n >= 1000 ? (n / 1000).toFixed(1) + 's' : n + 'ms';
}

function fmtBytes(bytes) {
  const b = Number(bytes || 0);
  if (b >= 1024 * 1024) return (b / (1024 * 1024)).toFixed(1) + ' MB';
  if (b >= 1024) return (b / 1024).toFixed(1) + ' KB';
  return b + ' B';
}

window.addEventListener('error', ev => {
  logClientDebug('window.error', false, `${ev.message || 'unknown'} (${ev.filename || ''}:${ev.lineno || 0})`);
});
window.addEventListener('unhandledrejection', ev => {
  logClientDebug('unhandledrejection', false, String(ev.reason || 'unknown'));
});

function escHtml(v) {
  return String(v ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

const gridEl = document.getElementById('repo-grid');
const countEl = document.getElementById('manifest-count');
const sessionCountEl = document.getElementById('session-count');
const activeIndEl = document.getElementById('active-indicator');

const preflightView = document.getElementById('preflight-view');
const workbenchView = document.getElementById('workbench-view');
const resumeWbBtn = document.getElementById('resume-wb-btn');
const backPreflightBtn = document.getElementById('back-preflight-btn');

const headerActiveRepoEl = document.getElementById('header-active-repo');
const rfToastEl = document.getElementById('rf-toast');
const rfToastTitleEl = document.getElementById('rf-toast-title');
const rfToastLeadEl = document.getElementById('rf-toast-lead');
const rfToastDepsEl = document.getElementById('rf-toast-deps');
const rfToastTailEl = document.getElementById('rf-toast-tail');
const rfToastInstallBtn = document.getElementById('rf-toast-install-btn');
const rfToastCloseBtn = document.getElementById('rf-toast-close');
const rfToastDismissBtn = document.getElementById('rf-toast-dismiss-btn');
const kvBodyEl = document.querySelector('#kv-table tbody');
const runBtnEl = document.getElementById('run-btn');
const tryBtnEl = document.getElementById('try-btn');
const exportBarEl = document.getElementById('export-bar');
const exportHtmlBtn = document.getElementById('export-html-btn');
const exportJsonBtn = document.getElementById('export-json-btn');
const consoleEl = document.getElementById('console-well');
const gcBtnEl = document.getElementById('gc-btn');

const wbTargetTag = document.getElementById('wb-target-tag');
const wbStatusBarEl = document.getElementById('wb-status-bar');
const pfStatusBarEl = document.getElementById('pf-status-bar');
const pfStatusTextEl = document.getElementById('pf-status-text');
const pfStatusTimerEl = document.getElementById('pf-status-timer');
const cloneDestInputEl = document.getElementById('clone-dest-input');
const clonePinLabelEl = document.getElementById('clone-pin-label');
const clonePinShaEl = document.getElementById('clone-pin-sha');
const cloneBtnEl = document.getElementById('clone-btn');
function syncCloneDestWidth() {
  const len = (cloneDestInputEl.value || cloneDestInputEl.placeholder || '').length;
  cloneDestInputEl.size = Math.max(18, Math.min(48, len + 1));
}
cloneDestInputEl.addEventListener('input', syncCloneDestWidth);
cloneDestInputEl.addEventListener('keydown', (e) => {
  if (e.key === 'Enter' && !cloneBtnEl.disabled) {
    e.preventDefault();
    cloneBtnEl.click();
  }
});
clonePinShaEl.addEventListener('change', () => {
  clonePinLabelEl.classList.toggle('is-pinned', clonePinShaEl.checked);
});
syncCloneDestWidth();
let PF_TIMER_HANDLE = null;
const wbStatusTextEl = document.getElementById('wb-status-text');
const wbStatusTimerEl = document.getElementById('wb-status-timer');
const wbTermEl = document.getElementById('wb-terminal');
const wbCalloutEl = document.getElementById('wb-callout');
const wbCalloutMsgEl = document.getElementById('wb-callout-msg');
const wbCalloutInstallBtn = document.getElementById('wb-callout-install');
const wbCalloutTermBtn = document.getElementById('wb-callout-term');
const wbCalloutCopyBtn = document.getElementById('wb-callout-copy');
const wbCalloutCloseBtn = document.getElementById('wb-callout-close');
const wbActionsListEl = document.getElementById('wb-actions-list');
let WB_TIMER_HANDLE = null;
let WB_TEL_POLL_HANDLE = null;
let WB_CALLOUT_CMD = '';
let WB_PENDING_AFTER_INSTALL = null;
const wbInputEl = document.getElementById('wb-input');
const wbRunBtn = document.getElementById('wb-run-btn');
const wbTermBtn = document.getElementById('wb-term-btn');
const wbCopyBtn = document.getElementById('wb-copy-btn');
const wbDestroyBtn = document.getElementById('wb-destroy-btn');

const fmCwdEl = document.getElementById('fm-cwd');
const fmTbodyEl = document.getElementById('fm-tbody');
const fmDebugBtn = document.getElementById('fm-debug-btn');
const fmBriefBtn = document.getElementById('fm-brief-btn');
const fmInstallBtn = document.getElementById('fm-install-btn');
const telEgressEl = document.getElementById('tel-egress');
const telReqEl = document.getElementById('tel-req');
const telViolEl = document.getElementById('tel-viol');
const telSpendEl = document.getElementById('tel-spend');
const fmUpBtn = document.getElementById('fm-up-btn');
const fmRefreshBtn = document.getElementById('fm-refresh-btn');
const fmSortNameBtn = document.getElementById('fm-sort-name');
const fmSortSizeBtn = document.getElementById('fm-sort-size');

function showPreflightMode() {
  hideDepsToast();
  workbenchView.classList.add('hidden');
  preflightView.classList.remove('hidden');
  document.getElementById('preflight-dock').classList.remove('hidden');
  const existing = SESSIONS.find(s => s.manifest_id === ACTIVE_ID);
  resumeWbBtn.classList.toggle('hidden', !existing);
}

function renderFileTable() {
  const sorted = [...FM_ENTRIES].sort((a, b) => {
    if (a.is_dir !== b.is_dir) return a.is_dir ? -1 : 1;
    if (FM_SORT === 'size') return b.size_bytes - a.size_bytes;
    return a.name.toLowerCase().localeCompare(b.name.toLowerCase());
  });
  fmTbodyEl.innerHTML = '';
  if (!sorted.length) {
    fmTbodyEl.innerHTML = '<tr><td colspan="4" style="color:#56636A;">(empty directory)</td></tr>';
    return;
  }
  for (const e of sorted) {
    const tr = document.createElement('tr');
    tr.className = 'fm-row';
    tr.tabIndex = 0;
    tr.innerHTML = `
      <td>${escHtml(e.permissions)}</td>
      <td>${escHtml(e.size_human)}</td>
      <td>${escHtml(e.modified)}</td>
      <td class="${e.is_dir ? 'fm-dir' : 'fm-file'}">${escHtml(e.name)}</td>
    `;
    const openEntry = () => {
      if (e.is_dir) {
        loadFileManager(e.rel_path);
      } else {
        readSandboxFile(e.rel_path);
      }
    };
    tr.addEventListener('click', openEntry);
    tr.addEventListener('keydown', ev => { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); openEntry(); } });
    fmTbodyEl.appendChild(tr);
  }
}

async function loadFileManager(relPath) {
  if (!ACTIVE_SESSION) return;
  const res = await fetch('/api/try/ls', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ session_id: ACTIVE_SESSION.session_id, path: relPath })
  });
  if (!res.ok) {
    setTerminalOutput('[FILE MANAGER ERROR]\n' + await res.text());
    return;
  }
  const data = await res.json();
  FM_CWD = data.cwd_rel || '';
  FM_PARENT = data.parent_rel;
  FM_ENTRIES = data.entries || [];
  fmCwdEl.textContent = '/' + FM_CWD;
  fmUpBtn.disabled = FM_PARENT === null || FM_PARENT === undefined;
  FM_HAS_RECIPE = Boolean(data.detected_recipe);
  FM_DEPS_INSTALLED = data.deps_installed !== false;
  if (FM_HAS_RECIPE) {
    fmInstallBtn.disabled = false;
    if (FM_DEPS_INSTALLED) {
      fmInstallBtn.classList.remove('recipe-ready');
      fmInstallBtn.textContent = '✓ DEPS READY';
      fmInstallBtn.title = data.detected_recipe + ' (installed — click to re-run)';
    } else {
      fmInstallBtn.classList.add('recipe-ready');
      fmInstallBtn.textContent = 'INSTALL DEPS';
      fmInstallBtn.title = 'REQUIRED FIRST: ' + data.detected_recipe;
    }
  } else {
    fmInstallBtn.disabled = true;
    fmInstallBtn.classList.remove('recipe-ready');
    fmInstallBtn.textContent = 'NO RECIPE';
    fmInstallBtn.title = 'No package.json, pyproject.toml, requirements.txt, Cargo.toml, or Dockerfile detected';
  }
  renderFileTable();
}

async function refreshTelemetry() {
  if (!ACTIVE_SESSION) return;
  try {
    const res = await fetch('/api/try/telemetry', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ session_id: ACTIVE_SESSION.session_id })
    });
    if (!res.ok) return;
    const t = await res.json();
    const doms = t.observed_domains && t.observed_domains.length
      ? t.observed_domains.join(', ')
      : (t.declared_egress_domains && t.declared_egress_domains.length ? t.declared_egress_domains.join(', ') + ' (declared)' : 'none');
    telEgressEl.textContent = doms;
    telReqEl.textContent = `${t.requests_allowed} conn · ${fmtBytes(t.bytes_transferred)}` + (t.requests_blocked ? ` (${t.requests_blocked} blk)` : '');
    const vCount = (t.egress_violations || []).length;
    telViolEl.textContent = String(vCount);
    telViolEl.className = vCount > 0 ? 'tel-err' : 'tel-ok';
    telSpendEl.textContent = `$${Number(t.measured_spend_usd || 0).toFixed(2)} / $${Number(t.budget_cap_usd || 0).toFixed(2)}`;
    telSpendEl.className = t.budget_exceeded ? 'tel-err' : 'tel-val';
  } catch (_) {}
}

function isLongRunningServerCmd(cmd) {
  return /\b(start|dev|serve|preview|watch|storybook|vite|uvicorn|flask\s+run|next\s+dev|nuxt\s+dev)\b/i.test(cmd || '');
}

function startOpStatus(label) {
  if (WB_TIMER_HANDLE) clearInterval(WB_TIMER_HANDLE);
  if (WB_TEL_POLL_HANDLE) clearInterval(WB_TEL_POLL_HANDLE);
  const started = Date.now();
  wbStatusBarEl.className = 'wb-status-bar chamfer-box st-running';
  wbStatusTextEl.textContent = `RUNNING · ${label}`;
  wbStatusTimerEl.textContent = '0.0s';
  WB_TIMER_HANDLE = setInterval(() => {
    wbStatusTimerEl.textContent = ((Date.now() - started) / 1000).toFixed(1) + 's';
  }, 100);
  WB_TEL_POLL_HANDLE = setInterval(() => { refreshTelemetry(); }, 2000);
}

function finishOpStatus(kind, msg, durationMs) {
  if (WB_TIMER_HANDLE) { clearInterval(WB_TIMER_HANDLE); WB_TIMER_HANDLE = null; }
  if (WB_TEL_POLL_HANDLE) { clearInterval(WB_TEL_POLL_HANDLE); WB_TEL_POLL_HANDLE = null; }
  const cls = kind === 'ok' ? 'st-ok' : (kind === 'warn' ? 'st-warn' : (kind === 'err' ? 'st-err' : ''));
  wbStatusBarEl.className = 'wb-status-bar chamfer-box' + (cls ? ' ' + cls : '');
  wbStatusTextEl.textContent = msg;
  wbStatusTimerEl.textContent = durationMs !== undefined && durationMs !== null ? fmtDur(durationMs) : 'READY';
}

function startPfStatus(label) {
  if (PF_TIMER_HANDLE) clearInterval(PF_TIMER_HANDLE);
  const started = Date.now();
  pfStatusBarEl.className = 'wb-status-bar chamfer-box st-running';
  pfStatusTextEl.textContent = `RUNNING · ${label}`;
  pfStatusTimerEl.textContent = '0.0s';
  PF_TIMER_HANDLE = setInterval(() => {
    pfStatusTimerEl.textContent = ((Date.now() - started) / 1000).toFixed(1) + 's';
  }, 100);
}

function finishPfStatus(kind, msg, durationMs) {
  if (PF_TIMER_HANDLE) { clearInterval(PF_TIMER_HANDLE); PF_TIMER_HANDLE = null; }
  const cls = kind === 'ok' ? 'st-ok' : (kind === 'warn' ? 'st-warn' : (kind === 'err' ? 'st-err' : ''));
  pfStatusBarEl.className = 'wb-status-bar chamfer-box' + (cls ? ' ' + cls : '');
  pfStatusTextEl.textContent = msg;
  pfStatusTimerEl.textContent = durationMs !== undefined && durationMs !== null ? fmtDur(durationMs) : 'READY';
}

function showCallout(msg, cmd, mode = 'server') {
  WB_CALLOUT_CMD = cmd || '';
  wbCalloutMsgEl.textContent = msg;
  const isDeps = mode === 'deps';
  wbCalloutInstallBtn.classList.toggle('hidden', !isDeps);
  wbCalloutInstallBtn.textContent = WB_PENDING_AFTER_INSTALL ? 'INSTALL DEPS & RUN' : 'INSTALL DEPS NOW';
  wbCalloutTermBtn.classList.toggle('hidden', isDeps);
  wbCalloutCopyBtn.classList.toggle('hidden', isDeps || !WB_CALLOUT_CMD);
  wbCalloutEl.classList.remove('hidden');
}

function hideCallout() {
  WB_PENDING_AFTER_INSTALL = null;
  wbCalloutEl.classList.add('hidden');
}

function repoShortTitle(manifestId) {
  const s = String(manifestId || '').trim();
  if (!s) return '';
  const idx = s.lastIndexOf('/');
  return idx >= 0 ? s.slice(idx + 1) : s;
}

function setHeaderActiveRepo(manifestId) {
  if (!headerActiveRepoEl) return;
  const title = repoShortTitle(manifestId);
  if (!title) {
    headerActiveRepoEl.textContent = 'SELECT A REPOSITORY SLOT';
    headerActiveRepoEl.classList.remove('has-repo');
    headerActiveRepoEl.title = '';
    return;
  }
  headerActiveRepoEl.innerHTML = `<span class="panel-slash">//</span> ${escHtml(title)} <span class="panel-slash">//</span>`;
  headerActiveRepoEl.classList.add('has-repo');
  headerActiveRepoEl.title = manifestId;
}

function hideDepsToast() {
  if (rfToastEl) rfToastEl.classList.add('hidden');
}

function inferFriendlyDepsList(manifest, recipeTitle) {
  const items = [];
  const add = (label) => {
    const up = String(label || '').toUpperCase();
    if (up && !items.includes(up)) items.push(up);
  };
  const adapter = (manifest && manifest.adapter) || '';
  const recipe = (recipeTitle || '').toLowerCase();
  if (adapter === 'uv_python' || recipe.includes('uv') || recipe.includes('python') || recipe.includes('pip')) {
    add('UV'); add('PIP'); add('PYTHON');
  } else if (adapter === 'node_ephemeral' || recipe.includes('npm') || recipe.includes('node')) {
    add('NODE.JS'); add('NPM');
  } else if (recipe.includes('cargo') || recipe.includes('rust')) {
    add('CARGO'); add('RUST');
  }
  if (manifest && Array.isArray(manifest.preflight_binaries)) {
    for (const b of manifest.preflight_binaries) {
      if (b !== 'git') add(b);
    }
  }
  if (!items.length) add('SANDBOX PACKAGES');
  return items;
}

function showDepsToast(manifest, recipeTitle, pendingCmd = null) {
  if (!rfToastEl) return;
  const deps = inferFriendlyDepsList(manifest, recipeTitle);
  rfToastTitleEl.textContent = pendingCmd
    ? 'ONE QUICK STEP BEFORE RUNNING'
    : 'SANDBOX DEPENDENCY SETUP';
  rfToastLeadEl.textContent =
    'The pre-flight scorecard was passed, and additional software is required for this repo to run:';
  rfToastDepsEl.textContent = deps.join('\n');
  rfToastTailEl.textContent = pendingCmd
    ? `RepoForge will safely gather these dependencies inside the isolated sandbox without touching your machine, then automatically run "${pendingCmd}".`
    : 'RepoForge will safely gather these dependencies for you inside the isolated sandbox without touching your machine. Click INSTALL DEPS to securely proceed with the available Repo Actions.';
  rfToastInstallBtn.textContent = pendingCmd ? 'INSTALL DEPS & RUN' : 'INSTALL DEPS';
  rfToastEl.classList.remove('hidden');
}

if (rfToastCloseBtn) rfToastCloseBtn.addEventListener('click', hideDepsToast);
if (rfToastDismissBtn) rfToastDismissBtn.addEventListener('click', hideDepsToast);
if (rfToastInstallBtn) {
  rfToastInstallBtn.addEventListener('click', async () => {
    const pending = WB_PENDING_AFTER_INSTALL;
    hideDepsToast();
    hideCallout();
    await runInstallDeps(pending);
  });
}

function renderRepoActionsBar(commands) {
  wbActionsListEl.innerHTML = '';
  const list = (commands || []).filter(Boolean);
  if (!list.length) {
    wbActionsListEl.innerHTML = '<span style="font-size:11px;color:var(--text-secondary);">No scripts detected — use the shell input below or OPEN TERMINAL.</span>';
    return;
  }
  for (const cmd of list) {
    const isSrv = isLongRunningServerCmd(cmd);
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'btn-ghost action-chip' + (isSrv ? ' is-server' : '');
    btn.title = isSrv
      ? 'Long-running server command — best launched inside OPEN TERMINAL'
      : 'Click to run this command inside the isolated sandbox';
    btn.innerHTML = escHtml(cmd) + (isSrv ? '<span class="chip-tag">⚡ TERM</span>' : '');
    btn.addEventListener('click', async () => {
      wbInputEl.value = cmd;
      if (FM_HAS_RECIPE && !FM_DEPS_INSTALLED) {
        WB_PENDING_AFTER_INSTALL = { cmd, isSrv };
        const activeManifest = ACTIVE_SESSION ? MANIFESTS.find(x => x.manifest_id === ACTIVE_SESSION.manifest_id) : null;
        showDepsToast(activeManifest, fmInstallBtn.title.replace(/^REQUIRED FIRST: /, ''), cmd);
        finishOpStatus('warn', `INSTALL DEPS FIRST · Click INSTALL DEPS & RUN in the notification to run "${cmd}"`, null);
        return;
      }
      if (isSrv) {
        showCallout(
          `"${cmd}" is a long-running server. Click OPEN NATIVE TERMINAL to launch an isolated sandbox shell and execute "${cmd}" automatically.`,
          cmd,
          'server'
        );
        finishOpStatus('warn', `SERVER CMD READY · Click OPEN NATIVE TERMINAL to launch "${cmd}"`, null);
      } else {
        hideCallout();
        await runWorkbenchCmd();
      }
    });
    wbActionsListEl.appendChild(btn);
  }
}

async function runRepoBrief(opts = {}) {
  if (!ACTIVE_SESSION) return;
  const silent = Boolean(opts.silent);
  fmBriefBtn.disabled = true;
  fmBriefBtn.textContent = 'SCANNING...';
  if (!silent) startOpStatus('Inspecting README & package metadata...');
  try {
    const res = await fetch('/api/try/brief', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ session_id: ACTIVE_SESSION.session_id })
    });
    if (!res.ok) {
      const err = await res.text();
      if (!silent) {
        finishOpStatus('err', `REPO ACTIONS FAILED · HTTP ${res.status}`, null);
        setTerminalOutput('[REPO ACTIONS ERROR]\n' + err);
      }
      return;
    }
    const b = await res.json();
    renderRepoActionsBar(b.suggested_commands || []);
    if (!silent) {
      const lines = [
        `[REPO ACTIONS] ${b.manifest_id}${b.ai_assisted ? ' (AI-ASSISTED: ' + (b.ai_provider || 'llm') + ')' : ' (DETERMINISTIC LOCAL)'}`,
        `SUMMARY   : ${b.summary}`,
        `STACK     : ${(b.detected_stack || []).join(', ') || 'unknown'}`,
        `SOURCES   : ${(b.source_files || []).join(', ') || 'manifest metadata'}`,
        `COMMANDS  : ${(b.suggested_commands || []).join('  |  ')}  (clickable in REPO ACTIONS bar below)`,
        `REPO URL  : ${b.repo_url}`
      ];
      setTerminalOutput(lines.join('\n'));
      finishOpStatus('ok', `REPO ACTIONS READY · ${(b.suggested_commands || []).length} command(s) populated below`, null);
    }
    if (b.suggested_commands && b.suggested_commands.length && b.suggested_commands[0] !== 'ls -la') {
      wbInputEl.value = b.suggested_commands[0];
    }
    await refreshTelemetry();
  } finally {
    fmBriefBtn.disabled = false;
    fmBriefBtn.textContent = 'REPO ACTIONS';
  }
}

async function showWorkbenchMode(session, initialBanner) {
  ACTIVE_SESSION = session;
  FM_CWD = '';
  hideCallout();
  preflightView.classList.add('hidden');
  workbenchView.classList.remove('hidden');
  document.getElementById('preflight-dock').classList.add('hidden');
  wbTargetTag.textContent = `${session.manifest_id} · ${session.proxy_url}`;
  if (initialBanner) {
    setTerminalOutput(initialBanner);
  }
  await loadFileManager('');
  await refreshTelemetry();
  setHeaderActiveRepo(session.manifest_id);
  const activeManifest = MANIFESTS.find(x => x.manifest_id === session.manifest_id);
  if (FM_HAS_RECIPE && !FM_DEPS_INSTALLED) {
    finishOpStatus('warn', 'READY FOR DEPENDENCIES · Click INSTALL DEPS to securely prepare this sandbox', null);
    showDepsToast(activeManifest, fmInstallBtn.title.replace(/^REQUIRED FIRST: /, ''), null);
  } else {
    hideDepsToast();
    finishOpStatus('idle', 'READY · Click any Repo Action below or browse files in FILE MANAGER', null);
  }
  await runRepoBrief({ silent: true });
  wbInputEl.focus();
}

function renderAnsiHtml(rawText) {
  const cleaned = String(rawText ?? '')
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '')
    .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, '')
    .replace(/\x1b\[[0-9;?]*[A-LN-Za-ln-z]/g, '');
  const sgrRe = /\x1b\[([0-9;]*)m/g;
  const fgMap = {
    30: 'ansi-black', 31: 'ansi-red', 32: 'ansi-green', 33: 'ansi-yellow',
    34: 'ansi-blue', 35: 'ansi-magenta', 36: 'ansi-cyan', 37: 'ansi-white',
    90: 'ansi-black', 91: 'ansi-red', 92: 'ansi-green', 93: 'ansi-yellow',
    94: 'ansi-blue', 95: 'ansi-magenta', 96: 'ansi-cyan', 97: 'ansi-white'
  };
  const bgMap = {
    41: 'ansi-bg-red', 42: 'ansi-bg-green', 43: 'ansi-bg-yellow', 46: 'ansi-bg-cyan'
  };
  let fg = '', bg = '', bold = false, dim = false;
  let out = '';
  let last = 0;
  let m;
  while ((m = sgrRe.exec(cleaned)) !== null) {
    const chunk = cleaned.slice(last, m.index).replace(/\x1b/g, '');
    if (chunk) {
      const cls = [fg, bg, bold ? 'ansi-bold' : '', dim ? 'ansi-dim' : ''].filter(Boolean).join(' ');
      out += cls ? `<span class="${cls}">${escHtml(chunk)}</span>` : escHtml(chunk);
    }
    const codes = (m[1] || '0').split(';').map(x => parseInt(x || '0', 10));
    for (const c of codes) {
      if (c === 0) { fg = ''; bg = ''; bold = false; dim = false; }
      else if (c === 1) bold = true;
      else if (c === 2) dim = true;
      else if (c === 22) { bold = false; dim = false; }
      else if (c === 39) fg = '';
      else if (c === 49) bg = '';
      else if (fgMap[c]) fg = fgMap[c];
      else if (bgMap[c]) bg = bgMap[c];
    }
    last = sgrRe.lastIndex;
  }
  const tail = cleaned.slice(last).replace(/\x1b/g, '');
  if (tail) {
    const cls = [fg, bg, bold ? 'ansi-bold' : '', dim ? 'ansi-dim' : ''].filter(Boolean).join(' ');
    out += cls ? `<span class="${cls}">${escHtml(tail)}</span>` : escHtml(tail);
  }
  return out;
}

function setTerminalOutput(text) {
  wbTermEl.innerHTML = renderAnsiHtml(text + '\n') + '<span class="wb-cursor"></span>';
  wbTermEl.scrollTop = wbTermEl.scrollHeight;
}

function renderGrid() {
  gridEl.innerHTML = '';
  for (const m of MANIFESTS) {
    const isActive = m.manifest_id === ACTIVE_ID;
    const hasLive = SESSIONS.some(s => s.manifest_id === m.manifest_id);
    const slot = document.createElement('div');
    slot.className = 'repo-slot chamfer-box' + (isActive ? ' active' : '');
    slot.tabIndex = 0;
    slot.setAttribute('role', 'option');
    slot.setAttribute('aria-selected', isActive ? 'true' : 'false');
    slot.innerHTML = `
      <div class="repo-id">${escHtml(m.manifest_id)}</div>
      ${m.notes ? `<div class="repo-desc">${escHtml(m.notes)}</div>` : ''}
      <div class="capsule-row">
        <span class="capsule chamfer-box">${escHtml(m.adapter)}</span>
        <span class="capsule chamfer-box">${escHtml(m.supported_oses.join('/'))}</span>
      </div>
      <div class="repo-price">$${Number(m.budget_cap_usd).toFixed(2)}</div>
      <div class="repo-meta-line">SHA ${escHtml(m.commit_sha.slice(0, 12))} · ${hasLive ? 'LIVE SESSION' : (ACKS.has(m.manifest_id) ? 'ACKED' : 'PRE-FLIGHT LOCKED')}</div>
    `;
    slot.addEventListener('click', () => selectManifest(m.manifest_id));
    slot.addEventListener('keydown', ev => { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); selectManifest(m.manifest_id); } });
    gridEl.appendChild(slot);
  }
}

const rubricHelpWrap = document.getElementById('rubric-help-wrap');
const rubricHelpBtn = document.getElementById('rubric-help-btn');
if (rubricHelpBtn && rubricHelpWrap) {
  rubricHelpBtn.addEventListener('click', (ev) => {
    ev.stopPropagation();
    rubricHelpWrap.classList.toggle('open');
  });
  document.addEventListener('click', () => rubricHelpWrap.classList.remove('open'));
}

let LAST_DEP_PROBES = {};

async function probeManifestDeps(manifestId) {
  try {
    const res = await fetch('/api/deps/probe', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ manifest_id: manifestId })
    });
    if (!res.ok) return;
    const probe = await res.json();
    LAST_DEP_PROBES[manifestId] = probe;
    if (ACTIVE_ID === manifestId) {
      renderDepProbe(probe);
    }
  } catch (_) {}
}

function renderDepProbe(probe) {
  const cell = document.getElementById('deps-live-cell');
  const alertRow = document.getElementById('deps-alert-row');
  const alertText = document.getElementById('deps-alert-text');
  if (!cell) return;
  const deps = probe.dependencies || [];
  if (!deps.length) {
    cell.textContent = 'none';
    if (alertRow) alertRow.classList.add('hidden');
    return;
  }
  const pillsHtml = deps.map(d => {
    let cls = 'dep-installed';
    let icon = '✓';
    let tip = d.resolved_via || 'Installed on host';
    if (d.status === 'auto_bootstrap') {
      cls = 'dep-auto';
      icon = '⬇ AUTO';
      tip = d.provision_summary || 'Auto-bootstrapped inside sandbox';
    } else if (d.status === 'provisionable') {
      cls = 'dep-missing';
      icon = '⚙ INSTALL';
      tip = d.provision_summary || 'Missing host binary — click INSTALL MISSING DEPS';
    } else if (d.status === 'unsupported') {
      cls = 'dep-unsupported';
      icon = '✗ N/A';
      tip = d.provision_summary || 'Unsupported on this OS';
    }
    return `<span class="dep-pill ${cls}" title="${escHtml(tip)}">${escHtml(d.binary)} <span>${icon}</span></span>`;
  }).join('');

  const needInstall = deps.some(d => d.status === 'provisionable');
  const pmLabel = (probe.host && probe.host.package_manager) ? ` (${probe.host.package_manager})` : '';
  const btnHtml = needInstall
    ? `<button type="button" id="provision-deps-btn" class="dep-provision-btn" title="Authoritatively install missing host dependencies via ${escHtml((probe.host && probe.host.package_manager) || 'system package manager')}">INSTALL MISSING DEPS${escHtml(pmLabel)}</button>`
    : '';

  cell.innerHTML = `<div class="dep-pills">${pillsHtml}${btnHtml}</div>`;
  if (alertRow && alertText) {
    if (needInstall) {
      alertRow.classList.remove('hidden');
      alertText.textContent = 'Additional Software Required · Ready to Auto-Provision';
    } else {
      alertRow.classList.add('hidden');
    }
  }
  const provBtn = document.getElementById('provision-deps-btn');
  if (provBtn) {
    provBtn.addEventListener('click', () => provisionMissingDeps(probe.manifest_id));
  }
}

async function provisionMissingDeps(manifestId) {
  const provBtn = document.getElementById('provision-deps-btn');
  if (provBtn) {
    provBtn.disabled = true;
    provBtn.textContent = 'PROVISIONING...';
  }
  const started = Date.now();
  startPfStatus(`Provisioning host dependencies for ${manifestId}...`);
  consoleEl.className = 'console-well chamfer-box';
  consoleEl.textContent = `[PROVISION] Detecting host package manager & installing missing dependencies for ${manifestId}...`;
  try {
    const res = await fetch('/api/deps/provision', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ manifest_id: manifestId })
    });
    const elapsed = Date.now() - started;
    if (!res.ok) {
      const errMsg = await res.text();
      finishPfStatus('err', `PROVISION ERROR · HTTP ${res.status}`, elapsed);
      consoleEl.className = 'console-well chamfer-box FAIL_PREFLIGHT';
      consoleEl.textContent = `[PROVISION ERROR] HTTP ${res.status}\n${errMsg}`;
      return;
    }
    const data = await res.json();
    if (data.probe) {
      LAST_DEP_PROBES[manifestId] = data.probe;
      if (ACTIVE_ID === manifestId) renderDepProbe(data.probe);
    }
    const allOk = (data.results || []).every(r => r.ok);
    const launchedTerm = (data.results || []).some(r => r.mode === 'terminal_launched');
    finishPfStatus(
      allOk ? (launchedTerm ? 'warn' : 'ok') : 'err',
      launchedTerm
        ? 'TERMINAL LAUNCHED · Finish auth prompt, then re-verify'
        : (allOk ? 'DEPENDENCIES PROVISIONED · READY TO VERIFY / TRY' : 'PROVISIONING INCOMPLETE'),
      elapsed
    );
    const lines = (data.results || []).map(r =>
      `[${r.ok ? 'OK' : 'FAIL'}] ${r.binary} (${r.mode}): ${r.message}` +
      (r.stdout ? `\n${r.stdout.trim()}` : '') +
      (r.stderr ? `\n${r.stderr.trim()}` : '')
    );
    consoleEl.className = 'console-well chamfer-box ' + (allOk ? 'Pass' : 'FAIL_PREFLIGHT');
    consoleEl.textContent = lines.join('\n\n') || 'All dependencies are already satisfied.';
  } catch (e) {
    finishPfStatus('err', 'PROVISION ERROR · network exception', Date.now() - started);
    consoleEl.className = 'console-well chamfer-box FAIL_INSTALL';
    consoleEl.textContent = 'Provision error: ' + e;
  } finally {
    const b = document.getElementById('provision-deps-btn');
    if (b) {
      b.disabled = false;
      if (b.textContent === 'PROVISIONING...') {
        if (LAST_DEP_PROBES[manifestId] && ACTIVE_ID === manifestId) {
          renderDepProbe(LAST_DEP_PROBES[manifestId]);
        } else {
          b.textContent = 'INSTALL MISSING DEPS';
        }
      }
    }
  }
}

function selectManifest(id) {
  ACTIVE_ID = id;
  const m = MANIFESTS.find(x => x.manifest_id === id);
  if (!m) return;
  renderGrid();
  activeIndEl.textContent = id;
  setHeaderActiveRepo(m.manifest_id);
  kvBodyEl.innerHTML = `
    <tr><td>Summary</td><td>${escHtml(m.notes || 'No summary in manifest')}</td></tr>
    <tr><td>Repository</td><td><div class="repo-url-cell"><button id="copy-clone-btn" class="copy-clone-btn" type="button" title="Click to copy: git clone ${escHtml(m.repo_url.endsWith('.git') ? m.repo_url : m.repo_url + '.git')}"><span>${escHtml(m.repo_url.endsWith('.git') ? m.repo_url : m.repo_url + '.git')}</span><span id="copy-clone-badge" class="copy-clone-badge">COPY CLONE</span></button><a class="repo-link" href="${escHtml(m.repo_url)}" target="_blank" rel="noopener noreferrer" title="Open repository in browser">OPEN ↗</a></div></td></tr>
    <tr><td>Adapter</td><td>${escHtml(m.adapter)}</td></tr>
    <tr><td>Commit SHA</td><td>${escHtml(m.commit_sha)}</td></tr>
    <tr><td>OS Matrix</td><td>${escHtml(m.supported_oses.join(', '))}</td></tr>
    <tr><td>Egress Allow</td><td>${escHtml((m.declared_egress_domains || []).join(', ') || 'none')}</td></tr>
    <tr><td>Env Keys</td><td>${escHtml((m.required_env_keys || []).join(', ') || 'none')}</td></tr>
    ${(m.preflight_binaries || []).length ? '<tr id="deps-alert-row" class="deps-alert-row"><td colspan="2" id="deps-alert-text" class="deps-alert-text">Additional Software Required</td></tr>' : ''}
    <tr><td>Dependencies</td><td id="deps-live-cell" class="${(m.preflight_binaries || []).length ? 'deps-val-cyan' : ''}">${escHtml((m.preflight_binaries || []).join(', ') || 'none')}</td></tr>
    <tr><td>Budget Cap</td><td>$${Number(m.budget_cap_usd).toFixed(2)} USD</td></tr>
  `;
  runBtnEl.disabled = false;
  tryBtnEl.disabled = false;
  cloneBtnEl.disabled = false;
  const repoSlug = (m.manifest_id.split('/').pop() || 'repo').replace(/[^a-zA-Z0-9._-]/g, '_');
  cloneDestInputEl.value = `~/repoforge-clones/${repoSlug}`;
  syncCloneDestWidth();
  const copyCloneBtn = document.getElementById('copy-clone-btn');
  const copyCloneBadge = document.getElementById('copy-clone-badge');
  if (copyCloneBtn) {
    const cloneUrl = m.repo_url.endsWith('.git') ? m.repo_url : m.repo_url + '.git';
    copyCloneBtn.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(`git clone ${cloneUrl}`);
        if (copyCloneBadge) {
          copyCloneBadge.textContent = 'COPIED ✓';
          setTimeout(() => { copyCloneBadge.textContent = 'COPY CLONE'; }, 1800);
        }
      } catch (_) {
        window.prompt('Copy git clone command:', `git clone ${cloneUrl}`);
      }
    });
  }
  exportBarEl.classList.toggle('hidden', !LAST_SCORECARDS[id]);
  probeManifestDeps(id);

  const live = SESSIONS.find(s => s.manifest_id === id);
  if (live) {
    showWorkbenchMode(live, `[LIVE SANDBOX READY] ${live.manifest_id} (${live.adapter})\nWork dir: ${live.work_dir}`);
  } else {
    showPreflightMode();
    consoleEl.className = 'console-well chamfer-box';
    consoleEl.textContent = 'Ready. Choose VERIFY (5-dimension scorecard + teardown) or START TRY SESSION (launches interactive sandbox workbench + File Manager).';
  }
}

async function ackActive(id) {
  await fetch('/api/acknowledge', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ manifest_id: id })
  });
  ACKS.add(id);
  renderGrid();
}

runBtnEl.addEventListener('click', async () => {
  if (!ACTIVE_ID) return;
  const targetId = ACTIVE_ID;
  const started = Date.now();
  runBtnEl.disabled = true; tryBtnEl.disabled = true; cloneBtnEl.disabled = true;
  startPfStatus(`Verifying ${targetId} (preflight, sandbox provision, smoke probe, teardown)...`);
  consoleEl.className = 'console-well chamfer-box';
  consoleEl.textContent = `[VERIFY] Provisioning isolated sandbox & egress proxy for ${targetId}...`;
  try {
    await ackActive(targetId);
    const res = await fetch('/api/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ manifest_id: targetId })
    });
    const elapsed = Date.now() - started;
    if (!res.ok) {
      const errMsg = await res.text();
      finishPfStatus('err', `VERIFY ERROR · HTTP ${res.status}`, elapsed);
      consoleEl.className = 'console-well chamfer-box FAIL_PREFLIGHT';
      consoleEl.textContent = `[VERIFY ERROR] HTTP ${res.status}\n${errMsg}`;
      return;
    }
    const d = await res.json();
    LAST_SCORECARDS[targetId] = d;
    exportBarEl.classList.remove('hidden');
    const r = d.rubric || {};
    const vUp = String(d.verdict || '').toUpperCase();
    const isHostPrereq = vUp === 'UNSUPPORTED_OS' || vUp === 'FAIL_PREFLIGHT';
    const pfKind = vUp === 'PASS' ? 'ok' : (isHostPrereq ? 'warn' : 'err');
    const gradeLabel = isHostPrereq
      ? `GRADE ${r.grade || 'N/A'} (HOST PREREQ)`
      : `GRADE ${r.grade || '?'} (${r.total ?? 0}/100)`;
    finishPfStatus(pfKind, `VERIFY ${d.verdict} · ${gradeLabel}`, elapsed);
    if (vUp === 'FAIL_PREFLIGHT') probeManifestDeps(targetId);
    consoleEl.className = 'console-well chamfer-box ' + (d.verdict || '');
    consoleEl.textContent =
      `VERDICT         : ${d.verdict}   |   ${gradeLabel}\n` +
      `RUBRIC          : Setup ${r.setup_friction}/25 · OS ${r.cross_platform_parity}/20 · Egress ${r.egress_hygiene}/25 · Cost ${r.cost_transparency}/15 · Teardown ${r.clean_teardown}/15\n` +
      `COLD SETUP      : ${d.cold_setup_ms} ms   |   TEARDOWN CLEAN: ${d.teardown_diff_clean}\n` +
      `OBSERVED EGRESS : ${(d.observed_egress_domains || []).join(', ') || 'none'}\n` +
      `VIOLATIONS      : ${(d.egress_violations || []).join(', ') || 'none'}\n` +
      `SUMMARY         : ${d.summary}`;
  } catch (e) {
    finishPfStatus('err', 'VERIFY ERROR · network or server exception', Date.now() - started);
    consoleEl.className = 'console-well chamfer-box FAIL_INSTALL';
    consoleEl.textContent = 'Verify error: ' + e;
  } finally {
    runBtnEl.disabled = false; tryBtnEl.disabled = false; cloneBtnEl.disabled = false;
  }
});

cloneBtnEl.addEventListener('click', async () => {
  if (!ACTIVE_ID) return;
  const targetId = ACTIVE_ID;
  const dest = (cloneDestInputEl.value || '').trim();
  const pinSha = !!clonePinShaEl.checked;
  const started = Date.now();
  runBtnEl.disabled = true; tryBtnEl.disabled = true; cloneBtnEl.disabled = true;
  startPfStatus(`Cloning ${targetId} to ${dest || '~/repoforge-clones/...'}...`);
  consoleEl.className = 'console-well chamfer-box';
  consoleEl.textContent = `[CLONE] Running git clone for ${targetId} -> ${dest || '(default ~/repoforge-clones)'}...`;
  try {
    const res = await fetch('/api/clone', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        manifest_id: targetId,
        destination: dest || null,
        checkout_pinned_sha: pinSha
      })
    });
    const elapsed = Date.now() - started;
    if (!res.ok) {
      const errMsg = await res.text();
      logClientDebug('CLONE', false, `${targetId} -> HTTP ${res.status}`);
      finishPfStatus('err', `CLONE FAILED · HTTP ${res.status}`, elapsed);
      consoleEl.className = 'console-well chamfer-box FAIL_INSTALL';
      consoleEl.textContent = `[CLONE FAILED] HTTP ${res.status}\n${errMsg}`;
    } else {
      const d = await res.json();
      logClientDebug('CLONE', true, `${targetId} -> ${d.destination} (${fmtDur(d.duration_ms)})`);
      finishPfStatus('ok', `CLONED OK · ${d.destination}`, d.duration_ms);
      consoleEl.className = 'console-well chamfer-box Pass';
      consoleEl.textContent =
        `[CLONE OK] ${d.manifest_id} (${fmtDur(d.duration_ms)})\n` +
        `CLONE URL   : ${d.clone_url}\n` +
        `LOCAL PATH  : ${d.destination}\n` +
        `PINNED SHA  : ${d.checked_out_sha || 'default branch (unpinned)'}\n` +
        `NEXT STEP   : cd "${d.destination}"\n` +
        (d.stderr ? `\n[git output]\n${d.stderr}` : '');
    }
  } catch (e) {
    logClientDebug('CLONE', false, String(e));
    finishPfStatus('err', 'CLONE ERROR · network or server exception', Date.now() - started);
    consoleEl.className = 'console-well chamfer-box FAIL_INSTALL';
    consoleEl.textContent = 'Clone error: ' + e;
  } finally {
    runBtnEl.disabled = false; tryBtnEl.disabled = false; cloneBtnEl.disabled = false;
  }
});

tryBtnEl.addEventListener('click', async () => {
  if (!ACTIVE_ID) return;
  const targetId = ACTIVE_ID;
  const started = Date.now();
  runBtnEl.disabled = true; tryBtnEl.disabled = true; cloneBtnEl.disabled = true;
  startPfStatus(`Provisioning live isolated workbench for ${targetId}...`);
  consoleEl.className = 'console-well chamfer-box';
  consoleEl.textContent = `[TRY] Provisioning live isolated workbench for ${targetId}...`;
  try {
    await ackActive(targetId);
    const res = await fetch('/api/try/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ manifest_id: targetId })
    });
    const elapsed = Date.now() - started;
    if (!res.ok) {
      const msg = await res.text();
      const isPreflight = msg.includes('FAIL_PREFLIGHT');
      finishPfStatus(
        isPreflight ? 'warn' : 'err',
        isPreflight ? 'HOST PREREQ MISSING · Click INSTALL MISSING DEPS above' : `TRY BLOCKED · HTTP ${res.status}`,
        elapsed
      );
      consoleEl.className = 'console-well chamfer-box FAIL_PREFLIGHT';
      consoleEl.textContent = isPreflight
        ? `[HOST PREREQ REQUIRED] ${targetId}\n${msg}\n\nClick "INSTALL MISSING DEPS" in the Dependencies row above to provision automatically across your OS.`
        : `[TRY BLOCKED] ${targetId} (HTTP ${res.status})\n${msg}`;
      if (isPreflight) probeManifestDeps(targetId);
    } else {
      const info = await res.json();
      finishPfStatus('ok', `SANDBOX READY · ${info.manifest_id}`, elapsed);
      await refreshSessions();
      await showWorkbenchMode(
        info,
        `[LIVE SANDBOX LAUNCHED] ${info.manifest_id} (${info.adapter})\n` +
        `WORK DIR : ${info.work_dir}\n` +
        `PROXY    : ${info.proxy_url} (HTTP_PROXY)\n` +
        `RECIPE   : ${info.detected_recipe || 'none (reference/manual)'}`
      );
    }
  } catch (e) {
    finishPfStatus('err', 'TRY ERROR · network or server exception', Date.now() - started);
    consoleEl.className = 'console-well chamfer-box FAIL_INSTALL';
    consoleEl.textContent = 'Try error: ' + e;
  } finally {
    runBtnEl.disabled = false; tryBtnEl.disabled = false; cloneBtnEl.disabled = false;
  }
});

async function readSandboxFile(rel) {
  if (!ACTIVE_SESSION) return;
  setTerminalOutput(`[READING /${rel}]...`);
  const res = await fetch('/api/try/file', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ session_id: ACTIVE_SESSION.session_id, path: rel })
  });
  if (!res.ok) {
    setTerminalOutput('[ERROR]\n' + await res.text());
  } else {
    const d = await res.json();
    setTerminalOutput(`=== ${ACTIVE_SESSION.manifest_id} :: /${d.path} ===\n\n${d.content}`);
  }
}

async function runWorkbenchCmd() {
  if (!ACTIVE_SESSION) return;
  const cmd = wbInputEl.value.trim();
  if (!cmd) return;
  wbRunBtn.disabled = true;
  hideCallout();
  startOpStatus(`Executing "${cmd}" inside isolated sandbox (60s limit)...`);
  setTerminalOutput(`/${FM_CWD} $ ${cmd}\n[executing inside isolated sandbox...]`);
  try {
    const res = await fetch('/api/try/exec', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ session_id: ACTIVE_SESSION.session_id, command: cmd, cwd: FM_CWD })
    });
    if (!res.ok) {
      const errText = await res.text();
      logClientDebug('RUN', false, `HTTP ${res.status}: ${errText}`);
      finishOpStatus('err', `RUN ERROR · HTTP ${res.status}`, null);
      setTerminalOutput(`[RUN ERROR · HTTP ${res.status}]\n${errText}`);
    } else {
      const d = await res.json();
      const statusTag = d.timed_out
        ? `TIMEOUT (exit ${d.exit_code} · ${fmtDur(d.duration_ms)})`
        : (d.exit_code === 0 ? `OK (exit 0 · ${fmtDur(d.duration_ms)})` : `FAILED (exit ${d.exit_code} · ${fmtDur(d.duration_ms)})`);
      const stderrHeader = d.exit_code === 0 && !d.timed_out
        ? '\n[stderr / warnings (exit 0)]\n'
        : '\n[stderr]\n';
      await refreshTelemetry();
      logClientDebug('RUN', d.exit_code === 0 && !d.timed_out, `${d.command} -> ${statusTag}`);
      setTerminalOutput(
        `[RUN: ${statusTag}] /${d.cwd_rel || ''} $ ${d.command}\n` +
        `[egress: ${(d.observed_egress_domains || []).join(', ') || 'none'} | req: ${telReqEl.textContent} | violations: ${(d.egress_violations || []).length}]\n\n` +
        `${d.stdout}${d.stderr ? stderrHeader + d.stderr : ''}`
      );
      if (d.timed_out) {
        const isSrv = isLongRunningServerCmd(d.command);
        finishOpStatus('warn', `TIMEOUT · "${d.command}" stopped at ${fmtDur(d.duration_ms)} — click OPEN NATIVE TERMINAL`, d.duration_ms);
        showCallout(
          isSrv
            ? `"${d.command}" timed out after ${fmtDur(d.duration_ms)} because it stays running as a server. Click OPEN NATIVE TERMINAL to run it interactively inside the isolated sandbox.`
            : `"${d.command}" exceeded the ${fmtDur(d.duration_ms)} one-shot limit (e.g., first-run download or large test suite). Click OPEN NATIVE TERMINAL to run it without a timeout inside the isolated sandbox.`,
          d.command
        );
      } else if (d.exit_code === 0) {
        finishOpStatus('ok', `DONE · "${d.command}" passed (exit 0) — run another action, click ← PRE-FLIGHT to CLONE TO MACHINE, or DESTROY SESSION`, d.duration_ms);
      } else {
        const combinedOut = `${d.stdout || ''}\n${d.stderr || ''}`;
        const isSelfUpdateRefusal =
          /installed via pip;\s*upgrade it with:|self-update|cannot self-update/i.test(combinedOut) &&
          /--update|upgrade/i.test(d.command || '');
        if (isSelfUpdateRefusal) {
          const pinSha = (ACTIVE_SESSION && ACTIVE_SESSION.commit_sha)
            ? ACTIVE_SESSION.commit_sha.slice(0, 12)
            : 'pinned SHA';
          finishOpStatus('warn', `PINNED SANDBOX · Self-update is disabled for editable sandbox installs`, d.duration_ms);
          showCallout(
            `"${d.command}" is intentionally blocked in a pinned RepoForge sandbox because this repo is installed in editable mode from commit ${pinSha}. Use CLONE TO MACHINE (under ← PRE-FLIGHT) for an independent host install.`,
            d.command
          );
        } else {
          finishOpStatus('err', `FAILED · "${d.command}" exited ${d.exit_code} — inspect output or click DEBUG`, d.duration_ms);
        }
      }
      await loadFileManager(FM_CWD);
    }
  } catch (e) {
    logClientDebug('RUN', false, String(e));
    finishOpStatus('err', 'RUN ERROR · network or server exception', null);
    setTerminalOutput('[RUN ERROR]\n' + e);
  } finally {
    await refreshTelemetry();
    wbRunBtn.disabled = false;
  }
}

wbRunBtn.addEventListener('click', runWorkbenchCmd);
wbInputEl.addEventListener('keydown', e => { if (e.key === 'Enter') runWorkbenchCmd(); });

async function runInstallDeps(pendingAfter = null) {
  if (!ACTIVE_SESSION || !FM_HAS_RECIPE) return;
  fmInstallBtn.disabled = true;
  fmInstallBtn.textContent = 'INSTALLING...';
  hideDepsToast();
  hideCallout();
  startOpStatus('Installing dependencies inside isolated sandbox (live proxy REQ counter updating above)...');
  setTerminalOutput('[INSTALL DEPS] Installing packages inside isolated sandbox + proxy (this can take 30–90s for large repos; watch REQ counter above)...');
  let installedOk = false;
  try {
    const res = await fetch('/api/try/install', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ session_id: ACTIVE_SESSION.session_id })
    });
    if (!res.ok) {
      const errText = await res.text();
      logClientDebug('INSTALL DEPS', false, `HTTP ${res.status}: ${errText}`);
      finishOpStatus('err', `INSTALL DEPS ERROR · HTTP ${res.status}`, null);
      setTerminalOutput(`[INSTALL DEPS ERROR · HTTP ${res.status}]\n${errText}`);
    } else {
      const d = await res.json();
      const statusTag = d.timed_out
        ? `TIMEOUT (exit ${d.exit_code} · ${fmtDur(d.duration_ms)})`
        : (d.exit_code === 0 ? `OK (exit 0 · ${fmtDur(d.duration_ms)})` : `FAILED (exit ${d.exit_code} · ${fmtDur(d.duration_ms)})`);
      const stderrHeader = d.exit_code === 0 && !d.timed_out
        ? '\n[stderr / warnings (exit 0 — install succeeded)]\n'
        : '\n[stderr]\n';
      installedOk = d.exit_code === 0 && !d.timed_out;
      await refreshTelemetry();
      logClientDebug('INSTALL DEPS', installedOk, `${d.command} -> ${statusTag}`);
      setTerminalOutput(
        `[INSTALL DEPS: ${statusTag}] $ ${d.command}\n` +
        `[egress: ${(d.observed_egress_domains || []).join(', ') || 'none'} | req: ${telReqEl.textContent} | violations: ${(d.egress_violations || []).length}]\n\n` +
        `${d.stdout}${d.stderr ? stderrHeader + d.stderr : ''}`
      );
      if (d.timed_out) {
        finishOpStatus('warn', `INSTALL DEPS TIMEOUT (${fmtDur(d.duration_ms)}) — use OPEN NATIVE TERMINAL`, d.duration_ms);
      } else if (installedOk) {
        finishOpStatus('ok', 'DEPENDENCIES INSTALLED · Click any Repo Action below to run tests or builds', d.duration_ms);
      } else {
        finishOpStatus('err', `INSTALL DEPS FAILED (exit ${d.exit_code}) — inspect output or click DEBUG`, d.duration_ms);
      }
      await loadFileManager(FM_CWD);
    }
  } catch (e) {
    logClientDebug('INSTALL DEPS', false, String(e));
    finishOpStatus('err', 'INSTALL DEPS ERROR · network or server exception', null);
    setTerminalOutput('[INSTALL DEPS ERROR]\n' + e);
  } finally {
    await refreshTelemetry();
    fmInstallBtn.disabled = !FM_HAS_RECIPE;
    fmInstallBtn.textContent = FM_HAS_RECIPE ? (FM_DEPS_INSTALLED ? '✓ DEPS READY' : 'INSTALL DEPS') : 'NO RECIPE';
  }
  if (installedOk && pendingAfter && pendingAfter.cmd) {
    wbInputEl.value = pendingAfter.cmd;
    if (pendingAfter.isSrv) {
      await openNativeTerminal(pendingAfter.cmd);
    } else {
      await runWorkbenchCmd();
    }
  }
}

fmInstallBtn.addEventListener('click', () => runInstallDeps(null));
fmUpBtn.addEventListener('click', () => {
  if (FM_PARENT !== null && FM_PARENT !== undefined) loadFileManager(FM_PARENT);
});
async function dumpDebugTrace() {
  fmDebugBtn.disabled = true;
  fmDebugBtn.textContent = 'TRACING...';
  try {
    const res = await fetch('/api/debug/events');
    const serverEvents = res.ok ? await res.json() : [{ error: `HTTP ${res.status}` }];
    const lines = [
      '[DEBUG TRACE — COPY & PASTE TO REPORT]',
      `SESSION : ${ACTIVE_SESSION ? `${ACTIVE_SESSION.manifest_id} (${ACTIVE_SESSION.session_id})` : 'none'}`,
      `CWD     : /${FM_CWD}   |   RECIPE: ${FM_HAS_RECIPE ? (fmInstallBtn.title || 'detected') : 'none'}`,
      `TELEM   : EGRESS=${telEgressEl.textContent} | REQ=${telReqEl.textContent} | VIOL=${telViolEl.textContent} | SPEND=${telSpendEl.textContent}`,
      '',
      '--- SERVER EVENTS (last 20) ---',
      ...serverEvents.slice(-20).map(ev =>
        ev.error
          ? `  [fetch error] ${ev.error}`
          : `  ${ev.ts}  ${ev.ok ? 'OK  ' : 'FAIL'}  HTTP ${ev.status}  ${fmtDur(ev.duration_ms)}  ${ev.route}  exit=${ev.exit_code ?? '-'}  ${ev.detail}`
      ),
      '',
      '--- CLIENT EVENTS (last 20) ---',
      ...(CLIENT_DEBUG_LOG.length
        ? CLIENT_DEBUG_LOG.slice(-20).map(ev => `  ${ev.ts}  ${ev.ok ? 'OK  ' : 'FAIL'}  ${ev.action}  ${ev.detail}`)
        : ['  (none)'])
    ];
    const report = lines.join('\n');
    setTerminalOutput(report);
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(report);
      }
    } catch (_) {}
  } catch (e) {
    setTerminalOutput('[DEBUG TRACE ERROR]\n' + e);
  } finally {
    fmDebugBtn.disabled = false;
    fmDebugBtn.textContent = 'DEBUG';
  }
}

fmDebugBtn.addEventListener('click', dumpDebugTrace);
fmBriefBtn.addEventListener('click', () => runRepoBrief({ silent: false }));
wbCalloutInstallBtn.addEventListener('click', async () => {
  const pending = WB_PENDING_AFTER_INSTALL;
  await runInstallDeps(pending);
});
wbCalloutTermBtn.addEventListener('click', () => openNativeTerminal(WB_CALLOUT_CMD || null));
wbCalloutCopyBtn.addEventListener('click', async () => {
  if (!WB_CALLOUT_CMD) return;
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(WB_CALLOUT_CMD);
      wbCalloutCopyBtn.textContent = 'COPIED';
      setTimeout(() => { wbCalloutCopyBtn.textContent = 'COPY CMD'; }, 1500);
    }
  } catch (_) {}
});
wbCalloutCloseBtn.addEventListener('click', hideCallout);
fmRefreshBtn.addEventListener('click', async () => { await loadFileManager(FM_CWD); await refreshTelemetry(); });
fmSortNameBtn.addEventListener('click', () => {
  FM_SORT = 'name';
  fmSortNameBtn.classList.add('active-sort');
  fmSortSizeBtn.classList.remove('active-sort');
  renderFileTable();
});
fmSortSizeBtn.addEventListener('click', () => {
  FM_SORT = 'size';
  fmSortSizeBtn.classList.add('active-sort');
  fmSortNameBtn.classList.remove('active-sort');
  renderFileTable();
});

async function openNativeTerminal(initialCmd = null) {
  if (!ACTIVE_SESSION) return;
  const payload = { session_id: ACTIVE_SESSION.session_id };
  if (initialCmd && initialCmd.trim()) payload.command = initialCmd.trim();
  const res = await fetch('/api/try/open-terminal', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload)
  });
  if (!res.ok) {
    const err = await res.text();
    logClientDebug('OPEN TERMINAL', false, `HTTP ${res.status}: ${err}`);
    finishOpStatus('err', `TERMINAL LAUNCH FAILED · HTTP ${res.status}`, null);
    setTerminalOutput('[DESKTOP TERMINAL]\n' + err);
  } else {
    const d = await res.json();
    hideCallout();
    logClientDebug('OPEN TERMINAL', true, `${d.message}${payload.command ? ' :: ' + payload.command : ''}`);
    finishOpStatus('ok', 'NATIVE TERMINAL LAUNCHED · Close terminal when done, then run another action, click ← PRE-FLIGHT to CLONE TO MACHINE, or DESTROY SESSION', null);
    setTerminalOutput(
      `[DESKTOP TERMINAL] ${d.message}${payload.command ? '\nExecuting: ' + payload.command : ''}\n\n` +
      `NEXT STEPS:\n` +
      `  1. Watch the native terminal for a Local URL (e.g. http://localhost:5173) and open it in your browser.\n` +
      `  2. A dev server stays running in that terminal window while you test -- this is normal.\n` +
      `  3. When finished, click DESTROY SESSION below: RepoForge will kill the server/terminal, shut down the proxy, and wipe the sandbox directory cleanly.`
    );
  }
}

wbTermBtn.addEventListener('click', () => openNativeTerminal(null));

wbCopyBtn.addEventListener('click', async () => {
  if (!ACTIVE_SESSION) return;
  const cmdText = ACTIVE_SESSION.isolated_shell_cmd || '';
  let copied = false;
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(cmdText);
      copied = true;
    }
  } catch (_) {}
  if (!copied) {
    try {
      const ta = document.createElement('textarea');
      ta.value = cmdText;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      copied = document.execCommand('copy');
      document.body.removeChild(ta);
    } catch (_) {}
  }
  if (copied) {
    wbCopyBtn.textContent = 'COPIED';
    setTimeout(() => { wbCopyBtn.textContent = 'COPY SHELL CMD'; }, 1500);
  } else {
    setTerminalOutput(`[ISOLATED SHELL CMD — COPY MANUALLY]\n${cmdText}`);
  }
});

wbDestroyBtn.addEventListener('click', async () => {
  if (!ACTIVE_SESSION) return;
  const sid = ACTIVE_SESSION.session_id;
  wbDestroyBtn.disabled = true;
  try {
    const res = await fetch('/api/try/stop', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ session_id: sid })
    });
    if (res.status === 404) {
      ACTIVE_SESSION = null;
      await refreshSessions();
      showPreflightMode();
      consoleEl.className = 'console-well chamfer-box';
      consoleEl.textContent = `[SESSION ALREADY CLOSED]\nSession ${sid} was no longer active on the server.`;
      return;
    }
    if (!res.ok) {
      setTerminalOutput(`[DESTROY ERROR] HTTP ${res.status}\n` + await res.text());
      return;
    }
    const rep = await res.json();
    ACTIVE_SESSION = null;
    await refreshSessions();
    showPreflightMode();
    consoleEl.className = 'console-well chamfer-box ' + (rep.teardown_diff_clean ? 'PASS' : 'FAIL_TEARDOWN');
    consoleEl.textContent =
      `[SESSION DESTROYED: ${rep.manifest_id}]\n` +
      `TEARDOWN CLEAN  : ${rep.teardown_diff_clean} (sandbox files, egress proxy, and tracked native terminals/servers terminated)\n` +
      `OBSERVED EGRESS : ${(rep.observed_egress_domains || []).join(', ') || 'none'}\n` +
      `VIOLATIONS      : ${(rep.egress_violations || []).join(', ') || 'none'}`;
  } catch (e) {
    setTerminalOutput('[DESTROY ERROR]\n' + e);
  } finally {
    wbDestroyBtn.disabled = false;
  }
});

backPreflightBtn.addEventListener('click', showPreflightMode);
resumeWbBtn.addEventListener('click', () => {
  const live = SESSIONS.find(s => s.manifest_id === ACTIVE_ID);
  if (live) showWorkbenchMode(live, null);
});

async function refreshSessions() {
  try {
    const r = await fetch('/api/sessions');
    if (!r.ok) {
      consoleEl.className = 'console-well chamfer-box FAIL_PREFLIGHT';
      consoleEl.textContent = `[SESSIONS ERROR] HTTP ${r.status}\n` + await r.text();
      return;
    }
    SESSIONS = await r.json();
    sessionCountEl.textContent = String(SESSIONS.length);
    renderGrid();
  } catch (e) {
    consoleEl.className = 'console-well chamfer-box FAIL_INSTALL';
    consoleEl.textContent = '[SESSIONS ERROR] ' + e;
  }
}

gcBtnEl.addEventListener('click', async () => {
  gcBtnEl.disabled = true;
  try {
    const res = await fetch('/api/gc', { method: 'POST' });
    if (!res.ok) {
      showPreflightMode();
      consoleEl.className = 'console-well chamfer-box FAIL_TEARDOWN';
      consoleEl.textContent = `[GC ORPHANS ERROR] HTTP ${res.status}\n` + await res.text();
      return;
    }
    const data = await res.json();
    await refreshSessions();
    showPreflightMode();
    consoleEl.className = 'console-well chamfer-box PASS';
    const anySwept = (data.journals_swept || 0) + (data.pids_terminated || 0) + (data.dirs_removed || 0) > 0;
    consoleEl.textContent = anySwept
      ? `[CLEANUP COMPLETE]\n` +
        `Crashed sessions swept : ${data.journals_swept}\n` +
        `Stray processes killed : ${data.pids_terminated}\n` +
        `Leftover folders wiped : ${data.dirs_removed}`
      : `[CLEANUP COMPLETE — SYSTEM CLEAN]\n` +
        `No crashed sandboxes, stray processes, or leftover folders found.\n` +
        `(Use CLEANUP only if RepoForge crashed or was force-closed while a sandbox was active.)`;
  } catch (e) {
    showPreflightMode();
    consoleEl.className = 'console-well chamfer-box FAIL_TEARDOWN';
    consoleEl.textContent = '[GC ORPHANS ERROR] ' + e;
  } finally { gcBtnEl.disabled = false; }
});

function buildScorecardHtml(d) {
  const r = d.rubric || {};
  const title = escHtml(d.manifest_id || 'repoforge');
  const vUp = String(d.verdict || '').toUpperCase();
  const isHostPrereq = vUp === 'UNSUPPORTED_OS' || vUp === 'FAIL_PREFLIGHT';
  const gradeBadge = isHostPrereq
    ? `GRADE ${escHtml(r.grade || 'N/A')} (HOST PREREQ)`
    : `GRADE ${escHtml(r.grade || '?')} (${r.total ?? 0}/100)`;
  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>RepoForge Evidence Card — ${title}</title>` +
    `<style>body{background:#080d11;color:#d6e0e3;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;padding:28px;max-width:860px;margin:0 auto;line-height:1.55}` +
    `.card{border:1px solid #15ffff;background:#0e171d;padding:22px;border-radius:6px}h1{color:#15ffff;margin:0 0 8px;font-size:20px}` +
    `.badge{display:inline-block;padding:3px 10px;border:1px solid #15ffff;color:#15ffff;font-weight:700;margin-bottom:14px}` +
    `table{width:100%;border-collapse:collapse;margin:14px 0}td,th{border-bottom:1px solid #24353f;padding:7px 8px;text-align:left}` +
    `th{color:#8fa3ad;font-size:12px;text-transform:uppercase}.foot{margin-top:16px;font-size:11px;color:#8fa3ad}</style></head><body>` +
    `<div class="card"><h1>RepoForge Verification Evidence Card</h1>` +
    `<div class="badge">${escHtml(d.verdict)} · ${gradeBadge}</div>` +
    `<table><tbody>` +
    `<tr><th>Repository</th><td>${title}</td></tr>` +
    `<tr><th>Commit SHA</th><td>${escHtml(d.repo_commit_sha || d.commit_sha || '')}</td></tr>` +
    `<tr><th>Cold Setup</th><td>${escHtml(d.cold_setup_ms)} ms</td></tr>` +
    `<tr><th>Teardown Clean</th><td>${escHtml(d.teardown_diff_clean)}</td></tr>` +
    `<tr><th>Observed Egress</th><td>${escHtml((d.observed_egress_domains || []).join(', ') || 'none')}</td></tr>` +
    `<tr><th>Egress Violations</th><td>${escHtml((d.egress_violations || []).join(', ') || 'none')}</td></tr>` +
    `<tr><th>Rubric Breakdown</th><td>Setup ${r.setup_friction}/25 · OS ${r.cross_platform_parity}/20 · Egress ${r.egress_hygiene}/25 · Cost ${r.cost_transparency}/15 · Teardown ${r.clean_teardown}/15</td></tr>` +
    `<tr><th>Summary</th><td>${escHtml(d.summary || '')}</td></tr>` +
    `</tbody></table>` +
    `<div class="foot">Generated by RepoForge (${escHtml(d.timestamp_utc || new Date().toISOString())}) · Deterministic sandbox verification harness (AI-assisted development disclosure).</div>` +
    `</div></body></html>`;
}

exportHtmlBtn.addEventListener('click', () => {
  const d = LAST_SCORECARDS[ACTIVE_ID];
  if (!d) return;
  const html = buildScorecardHtml(d);
  const blob = new Blob([html], { type: 'text/html;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `repoforge-scorecard-${String(ACTIVE_ID || 'repo').replace(/[^a-zA-Z0-9._-]+/g, '-')}.html`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
});

exportJsonBtn.addEventListener('click', async () => {
  const d = LAST_SCORECARDS[ACTIVE_ID];
  if (!d) return;
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(JSON.stringify(d, null, 2));
      exportJsonBtn.textContent = 'COPIED JSON';
      setTimeout(() => { exportJsonBtn.textContent = 'COPY JSON'; }, 1500);
    }
  } catch (_) {}
});

async function init() {
  try {
    const [mRes, aRes] = await Promise.all([
      fetch('/api/manifests'),
      fetch('/api/acknowledgements'),
    ]);
    if (!mRes.ok || !aRes.ok) {
      throw new Error(`HTTP ${mRes.status}/${aRes.status}`);
    }
    const [manifests, ackRes] = await Promise.all([mRes.json(), aRes.json()]);
    MANIFESTS = manifests;
    ACKS = new Set(ackRes.acknowledged || []);
    countEl.textContent = String(MANIFESTS.length);
    await refreshSessions();
  } catch (e) {
    consoleEl.className = 'console-well chamfer-box FAIL_INSTALL';
    consoleEl.textContent = '[BACKEND INIT ERROR] Failed to load manifests from 127.0.0.1: ' + e;
  }
}
init();
</script>
</body>
</html>
"##;

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    async fn http_exchange(addr: std::net::SocketAddr, req: &str) -> String {
        let mut s = TcpStream::connect(addr).await.expect("connect ui");
        s.write_all(req.as_bytes()).await.expect("write http");
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.expect("read http");
        String::from_utf8_lossy(&buf).to_string()
    }

    #[tokio::test]
    async fn ui_persists_preflight_acknowledgement_across_http_origin_reload() {
        let tmp = tempdir().unwrap();
        let state_dir = tmp.path().to_path_buf();

        let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a1 = l1.local_addr().unwrap();
        let s1 = UiState::load(vec![], state_dir.clone());
        let h1 = tokio::spawn(async move {
            let _ = axum::serve(l1, build_router(s1)).await;
        });

        let body = r#"{"manifest_id":"usestrix/strix"}"#;
        let post_req = format!(
            "POST /api/acknowledge HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let r1 = http_exchange(a1, &post_req).await;
        assert!(r1.starts_with("HTTP/1.1 200 OK"));
        assert!(r1.contains("usestrix/strix"));
        h1.abort();

        let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a2 = l2.local_addr().unwrap();
        let s2 = UiState::load(vec![], state_dir);
        let h2 = tokio::spawn(async move {
            let _ = axum::serve(l2, build_router(s2)).await;
        });

        let get_req =
            "GET /api/acknowledgements HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
        let r2 = http_exchange(a2, get_req).await;
        assert!(r2.starts_with("HTTP/1.1 200 OK"));
        assert!(r2.contains("usestrix/strix"));
        h2.abort();
    }

    #[tokio::test]
    async fn ui_clone_endpoint_fails_closed_and_html_exposes_verify_progress_and_clone_controls() {
        let tmp = tempdir().unwrap();
        let state = UiState::load(vec![], tmp.path().join("state"));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            axum::serve(listener, build_router(state)).await.unwrap();
        });

        let html_resp = http_exchange(
            addr,
            "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(html_resp.contains("200 OK"));
        assert!(html_resp.contains("pf-status-bar"));
        assert!(html_resp.contains("copy-clone-btn"));
        assert!(html_resp.contains("clone-btn"));
        assert!(html_resp.contains("header-active-repo"));
        assert!(html_resp.contains("OPEN LIVE SANDBOX"));
        assert!(html_resp.contains("rf-toast"));
        assert!(html_resp.contains("panel-slash"));
        assert!(html_resp.contains("Additional Software Required"));
        assert!(html_resp.contains("deps-val-cyan"));
        assert!(html_resp.contains("brand-title::after"));
        assert!(html_resp.contains("repoShortTitle"));
        assert!(html_resp.contains("rubric-popover"));
        assert!(html_resp.contains("dep-provision-btn"));
        assert!(html_resp.contains("/api/deps/probe"));
        assert!(html_resp.contains("/api/deps/provision"));

        let body = r#"{"manifest_id":"unknown/repo"}"#;
        let req = format!(
            "POST /api/clone HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let missing_resp = http_exchange(addr, &req).await;
        assert!(
            missing_resp.contains("404 Not Found"),
            "expected 404 on unknown manifest: {missing_resp}"
        );
        handle.abort();
    }

    #[tokio::test]
    async fn ui_exposes_manifest_notes_and_fails_closed_on_unknown_session_endpoints() {
        let tmp = tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let manifest_toml = r#"
schema_version = "1.0"
id = "demo/brief-ui"
name = "brief-ui"
category = "test"
subcategory = "reference_only"
episode = "2026-07-10"
repo_url = "https://github.com/demo/brief-ui"
commit_sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
adapter = "reference_only"
os_matrix = ["linux", "macos", "windows"]
required_env_keys = []
declared_egress_domains = ["github.com"]
budget_cap_usd = 0.0
preflight_binaries = []
notes = "Grounded UI description test"
"#;
        let parsed = RepoManifest::parse_and_validate(manifest_toml).unwrap();
        let loaded = vec![LoadedManifest {
            disclosure: parsed.preflight_disclosure(manifest_toml.as_bytes()),
            manifest: parsed,
            raw_bytes: manifest_toml.as_bytes().to_vec(),
        }];
        let state = UiState::load(loaded, state_dir);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            axum::serve(listener, build_router(state)).await.unwrap();
        });

        let list_resp = http_exchange(
            addr,
            "GET /api/manifests HTTP/1.1
Host: 127.0.0.1
Connection: close

",
        )
        .await;
        assert!(list_resp.contains("200 OK"), "manifests 200: {list_resp}");
        assert!(list_resp.contains("Grounded UI description test"));
        assert!(list_resp.contains("https://github.com/demo/brief-ui"));

        let bad_body = r#"{"session_id":"nonexistent-session"}"#;
        let tel_req = format!(
            "POST /api/try/telemetry HTTP/1.1
Host: 127.0.0.1
Content-Type: application/json
Content-Length: {}
Connection: close

{}",
            bad_body.len(),
            bad_body
        );
        let tel_resp = http_exchange(addr, &tel_req).await;
        assert!(
            tel_resp.contains("404 Not Found"),
            "telemetry 404: {tel_resp}"
        );

        let brief_req = format!(
            "POST /api/try/brief HTTP/1.1
Host: 127.0.0.1
Content-Type: application/json
Content-Length: {}
Connection: close

{}",
            bad_body.len(),
            bad_body
        );
        let brief_resp = http_exchange(addr, &brief_req).await;
        assert!(
            brief_resp.contains("404 Not Found"),
            "brief 404: {brief_resp}"
        );

        let exec_body = r#"{"session_id":"nonexistent-session","command":"echo hi"}"#;
        let exec_req = format!(
            "POST /api/try/exec HTTP/1.1
Host: 127.0.0.1
Content-Type: application/json
Content-Length: {}
Connection: close

{}",
            exec_body.len(),
            exec_body
        );
        let exec_resp = http_exchange(addr, &exec_req).await;
        assert!(exec_resp.contains("404 Not Found"), "exec 404: {exec_resp}");

        let dbg_resp = http_exchange(
            addr,
            "GET /api/debug/events HTTP/1.1
Host: 127.0.0.1
Connection: close

",
        )
        .await;
        assert!(dbg_resp.contains("200 OK"), "debug events 200: {dbg_resp}");
        assert!(
            dbg_resp.contains("POST /api/try/exec"),
            "debug events should record exec 404: {dbg_resp}"
        );

        handle.abort();
    }

    #[test]
    fn ui_embedded_html_css_js_and_routes_are_valid() {
        let script_start = INDEX_HTML
            .find("<script>")
            .expect("INDEX_HTML must contain <script>")
            + "<script>".len();
        let script_end = INDEX_HTML[script_start..]
            .find("</script>")
            .expect("INDEX_HTML must contain </script>")
            + script_start;
        let script = &INDEX_HTML[script_start..script_end];

        // 1. Pure-Rust guard: single- and double-quoted JS strings (and regexes) must never span raw newlines.
        let mut chars = script.chars().peekable();
        let mut line_no = 1usize;
        let mut in_single = false;
        let mut in_double = false;
        let mut in_template = false;
        let mut in_regex = false;
        let mut in_regex_class = false;
        let mut in_line_comment = false;
        let mut in_block_comment = false;
        let mut escaped = false;
        let mut prev_non_ws = '\0';
        while let Some(c) = chars.next() {
            if c == '\n' {
                assert!(
                    !in_single && !in_double && !in_regex,
                    "unescaped raw newline inside JS string/regex literal at script line {line_no}"
                );
                line_no += 1;
                in_line_comment = false;
                escaped = false;
                continue;
            }
            if in_line_comment {
                continue;
            }
            if in_block_comment {
                if c == '*' && chars.peek() == Some(&'/') {
                    chars.next();
                    in_block_comment = false;
                }
                continue;
            }
            if in_single || in_double || in_template || in_regex {
                if escaped {
                    escaped = false;
                    continue;
                }
                if c == '\\' {
                    escaped = true;
                    continue;
                }
                if in_single && c == '\'' {
                    in_single = false;
                    prev_non_ws = '\'';
                } else if in_double && c == '"' {
                    in_double = false;
                    prev_non_ws = '"';
                } else if in_template && c == '`' {
                    in_template = false;
                    prev_non_ws = '`';
                } else if in_regex {
                    if c == '[' {
                        in_regex_class = true;
                    } else if c == ']' {
                        in_regex_class = false;
                    } else if c == '/' && !in_regex_class {
                        in_regex = false;
                        prev_non_ws = '/';
                    }
                }
                continue;
            }
            if c == '/' && chars.peek() == Some(&'/') {
                chars.next();
                in_line_comment = true;
            } else if c == '/' && chars.peek() == Some(&'*') {
                chars.next();
                in_block_comment = true;
            } else if c == '/'
                && matches!(
                    prev_non_ws,
                    '\0' | '('
                        | ','
                        | '='
                        | ':'
                        | '['
                        | '!'
                        | '&'
                        | '|'
                        | '?'
                        | '{'
                        | '}'
                        | ';'
                        | '+'
                        | '-'
                        | '*'
                        | '%'
                )
            {
                in_regex = true;
                in_regex_class = false;
            } else if c == '\'' {
                in_single = true;
            } else if c == '"' {
                in_double = true;
            } else if c == '`' {
                in_template = true;
            } else if !c.is_whitespace() {
                prev_non_ws = c;
            }
        }
        assert!(
            !in_single && !in_double && !in_template && !in_regex,
            "unterminated JS string/template/regex literal in INDEX_HTML"
        );

        // 2. If `node` is installed, run V8 syntax check (`node --check`) on the embedded <script>.
        if let Ok(ver) = std::process::Command::new("node").arg("--version").output() {
            if ver.status.success() {
                let tmp = tempdir().unwrap();
                let js_file = tmp.path().join("repoforge_index_check.js");
                std::fs::write(&js_file, script).unwrap();
                let check = std::process::Command::new("node")
                    .arg("--check")
                    .arg(&js_file)
                    .output()
                    .expect("run node --check");
                assert!(
                    check.status.success(),
                    "node --check failed on embedded INDEX_HTML <script>:\n{}",
                    String::from_utf8_lossy(&check.stderr)
                );
            }
        }

        // 3. No undefined --font-mono token; all CSS var(--...) usages must be defined in <style>.
        assert!(
            !INDEX_HTML.contains("var(--font-mono)"),
            "INDEX_HTML must use var(--font-data), not undefined var(--font-mono)"
        );
        let style_start = INDEX_HTML.find("<style>").unwrap() + "<style>".len();
        let style_end = INDEX_HTML[style_start..].find("</style>").unwrap() + style_start;
        let style = &INDEX_HTML[style_start..style_end];
        let mut defined_vars = std::collections::HashSet::new();
        for seg in style.split("--").skip(1) {
            let name: String = seg
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                .collect();
            let rest = &seg[name.len()..].trim_start();
            if !name.is_empty() && rest.starts_with(':') {
                defined_vars.insert(format!("--{name}"));
            }
        }
        for seg in INDEX_HTML.split("var(--").skip(1) {
            let name: String = seg
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                .collect();
            let var_name = format!("--{name}");
            assert!(
                defined_vars.contains(&var_name),
                "undefined CSS custom property {var_name} referenced in INDEX_HTML"
            );
        }

        // 4. Scorecard HTML export must read `repo_commit_sha`.
        assert!(
            script.contains("d.repo_commit_sha"),
            "buildScorecardHtml must read Scorecard.repo_commit_sha"
        );

        // 5. Workbench layout order: wb-runbar above fm-drawer, fm-brief-btn inside wb-toolbar.
        let pos_runbar = INDEX_HTML
            .find(r#"class="wb-runbar""#)
            .expect("wb-runbar present");
        let pos_fm = INDEX_HTML
            .find(r#"class="fm-drawer"#)
            .expect("fm-drawer present");
        let pos_toolbar = INDEX_HTML
            .find(r#"class="wb-toolbar""#)
            .expect("wb-toolbar present");
        let pos_brief_btn = INDEX_HTML
            .find(r#"id="fm-brief-btn""#)
            .expect("fm-brief-btn present");
        assert!(pos_runbar < pos_fm, "wb-runbar must appear above fm-drawer");
        assert!(
            pos_fm < pos_toolbar,
            "fm-drawer must appear above wb-toolbar"
        );
        assert!(
            pos_brief_btn > pos_toolbar,
            "REPO ACTIONS button (#fm-brief-btn) must be placed in bottom wb-toolbar"
        );

        // 6. Section 02 pre-flight order: kv-table -> pf-status-bar -> console-well -> action-pair.
        let pos_kv = INDEX_HTML
            .find(r#"id="kv-table""#)
            .expect("kv-table present");
        let pos_pf_status = INDEX_HTML
            .find(r#"id="pf-status-bar""#)
            .expect("pf-status-bar present");
        let pos_console = INDEX_HTML
            .find(r#"id="console-well""#)
            .expect("console-well present");
        let pos_action_pair = INDEX_HTML
            .find(r#"class="action-pair""#)
            .expect("action-pair present");
        assert!(
            pos_kv < pos_pf_status,
            "kv-table must appear above pf-status-bar"
        );
        assert!(
            pos_pf_status < pos_console,
            "pf-status-bar must appear above console-well"
        );
        assert!(
            pos_console < pos_action_pair,
            "console-well must appear above action-pair (VERIFY / START TRY SESSION)"
        );

        // 7. Section 03 preflight-dock order: clone-dest-input inline with dock-cmd-preview, PIN SHA + CLONE TO MACHINE in dock-btns.
        let pos_dock = INDEX_HTML
            .find(r#"id="preflight-dock""#)
            .expect("preflight-dock present");
        let pos_clone_dest = INDEX_HTML
            .find(r#"id="clone-dest-input""#)
            .expect("clone-dest-input present");
        let pos_dock_cmd = INDEX_HTML
            .find(r#"id="dock-cmd-preview""#)
            .expect("dock-cmd-preview present");
        let pos_clone_pin = INDEX_HTML
            .find(r#"id="clone-pin-sha""#)
            .expect("clone-pin-sha present");
        let pos_clone_btn = INDEX_HTML
            .find(r#"id="clone-btn""#)
            .expect("clone-btn present");
        assert!(
            pos_dock < pos_clone_dest
                && pos_clone_dest < pos_dock_cmd
                && pos_dock_cmd < pos_clone_pin
                && pos_clone_pin < pos_clone_btn,
            "clone destination, PIN SHA, and CLONE TO MACHINE must live inside #preflight-dock in order"
        );
        assert!(
            !INDEX_HTML.contains("clone-bar"),
            "legacy #clone-bar / .clone-bar must be removed with zero dead code"
        );
        assert!(
            !INDEX_HTML.contains("insp-title"),
            "unused .insp-title CSS rule must remain removed with zero dead code"
        );
    }

    #[tokio::test]
    async fn ui_deps_probe_and_provision_endpoints_work_and_fail_closed() {
        let tmp = tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let manifest_toml = r#"
schema_version = "1.0"
id = "demo/deps-ui"
name = "deps-ui"
category = "test"
subcategory = "reference_only"
episode = "2026-07-10"
repo_url = "https://github.com/demo/deps-ui"
commit_sha = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
adapter = "reference_only"
os_matrix = ["linux", "macos", "windows"]
required_env_keys = []
declared_egress_domains = ["github.com"]
budget_cap_usd = 0.0
preflight_binaries = ["git"]
notes = "Dependency probe & provision UI test"
"#;
        let parsed = RepoManifest::parse_and_validate(manifest_toml).unwrap();
        let loaded = vec![LoadedManifest {
            disclosure: parsed.preflight_disclosure(manifest_toml.as_bytes()),
            manifest: parsed,
            raw_bytes: manifest_toml.as_bytes().to_vec(),
        }];
        let state = UiState::load(loaded, state_dir);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            axum::serve(listener, build_router(state)).await.unwrap();
        });

        // Probe valid manifest
        let ok_body = r#"{"manifest_id":"demo/deps-ui"}"#;
        let probe_req = format!(
            "POST /api/deps/probe HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            ok_body.len(),
            ok_body
        );
        let probe_resp = http_exchange(addr, &probe_req).await;
        assert!(probe_resp.contains("200 OK"), "probe 200: {probe_resp}");
        assert!(
            probe_resp.contains("\"binary\":\"git\""),
            "probe git: {probe_resp}"
        );

        // Probe unknown manifest -> 404
        let bad_body = r#"{"manifest_id":"unknown/missing"}"#;
        let bad_probe_req = format!(
            "POST /api/deps/probe HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            bad_body.len(),
            bad_body
        );
        let bad_probe_resp = http_exchange(addr, &bad_probe_req).await;
        assert!(
            bad_probe_resp.contains("404 Not Found"),
            "probe 404: {bad_probe_resp}"
        );

        // Provision unknown manifest -> 404
        let bad_prov_req = format!(
            "POST /api/deps/provision HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            bad_body.len(),
            bad_body
        );
        let bad_prov_resp = http_exchange(addr, &bad_prov_req).await;
        assert!(
            bad_prov_resp.contains("404 Not Found"),
            "provision 404: {bad_prov_resp}"
        );

        // Provision already-satisfied manifest -> 200 OK with probe
        let ok_prov_req = format!(
            "POST /api/deps/provision HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            ok_body.len(),
            ok_body
        );
        let ok_prov_resp = http_exchange(addr, &ok_prov_req).await;
        assert!(
            ok_prov_resp.contains("200 OK"),
            "provision 200: {ok_prov_resp}"
        );
        assert!(
            ok_prov_resp.contains("\"probe\""),
            "provision probe: {ok_prov_resp}"
        );

        handle.abort();
    }
}
