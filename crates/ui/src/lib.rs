//! repoforge-ui: localhost 127.0.0.1 Axum web UI bound strictly to repoforge-core & repoforge-adapters.
//! Implements 3lectric 6lass (3LG-UI-001 v1.0): brushed charcoal alloy plate, debossed flush geometry,
//! recessed #15FFFF groove emitter, cold inactive states, Cinzel Decorative wordmark-only,
//! Orbitron structural display, JetBrains Mono operational data, and navigable FILE MANAGER drawer.

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Html;
use axum::routing::{get, post};
use axum::{Json, Router};
use repoforge_adapters::brief::{generate_repo_brief_with_config, LlmBriefConfig, RepoBrief};
use repoforge_adapters::execute_manifest_with_active;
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

#[derive(Deserialize)]
pub struct BriefRequest {
    pub manifest_id: String,
    #[serde(default)]
    pub llm_url: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub api_key: Option<String>,
}

impl std::fmt::Debug for BriefRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BriefRequest")
            .field("manifest_id", &self.manifest_id)
            .field("llm_url", &self.llm_url)
            .field("model", &self.model)
            .field("api_key", &self.api_key.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

#[derive(Deserialize)]
pub struct TryBriefRequest {
    pub session_id: String,
    #[serde(default)]
    pub llm_url: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub api_key: Option<String>,
}

impl std::fmt::Debug for TryBriefRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TryBriefRequest")
            .field("session_id", &self.session_id)
            .field("llm_url", &self.llm_url)
            .field("model", &self.model)
            .field("api_key", &self.api_key.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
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
    let key_path = {
        let local = dir.join("signing-key.pub");
        if local.is_file() {
            Some(local)
        } else {
            dir.parent()
                .map(|p| p.join("signing-key.pub"))
                .filter(|p| p.is_file())
        }
    };
    let Some(key_path) = key_path else {
        return loaded;
    };
    let Ok(hex_str) = fs::read_to_string(&key_path) else {
        return loaded;
    };
    let Ok(vk) = repoforge_core::manifest::parse_verifying_key_hex(&hex_str) else {
        return loaded;
    };
    let Ok(entries) = fs::read_dir(dir) else {
        return loaded;
    };

    let mut paths: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|x| x.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("toml"))
        .collect();
    paths.sort();

    for path in paths {
        let Some(sig_file) = repoforge_core::manifest::resolve_detached_sig_path(&path) else {
            continue;
        };
        let Ok(raw_bytes) = fs::read(&path) else {
            continue;
        };
        let Ok(sig_hex) = fs::read_to_string(&sig_file) else {
            continue;
        };
        if repoforge_core::manifest::verify_manifest_bytes(&vk, &raw_bytes, &sig_hex).is_err() {
            continue;
        }
        let Ok(text) = String::from_utf8(raw_bytes.clone()) else {
            continue;
        };
        let Ok(manifest) = RepoManifest::parse_and_validate(&text) else {
            continue;
        };
        let disclosure = manifest.preflight_disclosure(&raw_bytes);
        loaded.push(LoadedManifest {
            manifest,
            raw_bytes,
            disclosure,
        });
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

    async fn active_session_ids(&self) -> BTreeSet<String> {
        self.sessions.lock().await.keys().cloned().collect()
    }

    /// Gracefully tear down all live interactive sandbox sessions, egress proxies, and tracked PIDs.
    pub async fn shutdown_all_sessions(&self) -> usize {
        let sessions: Vec<LiveTrySession> = {
            let mut guard = self.sessions.lock().await;
            std::mem::take(&mut *guard).into_values().collect()
        };
        {
            let mut th = self
                .telemetry_handles
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            th.clear();
        }
        let count = sessions.len();
        for session in sessions {
            let _ = session.destroy();
        }
        count
    }
}

pub fn build_router(state: UiState) -> Router {
    Router::new()
        .route("/", get(index_html))
        .route("/favicon.ico", get(favicon_svg))
        .route("/api/manifests", get(list_manifests))
        .route("/api/acknowledgements", get(list_acks))
        .route("/api/acknowledge", post(post_ack))
        .route("/api/brief", post(post_brief))
        .route("/api/verify", post(post_verify))
        .route("/api/deps/probe", post(post_deps_probe))
        .route("/api/deps/provision", post(post_deps_provision))
        .route("/api/clone", post(post_clone))
        .route("/api/sessions", get(list_sessions))
        .route("/api/try/start", post(post_try_start))
        .route("/api/try/ls", post(post_try_ls))
        .route("/api/try/install", post(post_try_install))
        .route("/api/try/exec", post(post_try_exec))
        .route("/api/try/exec/stream", post(post_try_exec_stream))
        .route("/api/try/file", post(post_try_file))
        .route("/api/try/telemetry", post(post_try_telemetry))
        .route("/api/try/brief", post(post_try_brief))
        .route("/api/try/open-terminal", post(post_try_open_terminal))
        .route("/api/try/stop", post(post_try_stop))
        .route("/api/gc", post(post_gc))
        .route("/api/debug/events", get(list_debug_events))
        .layer(axum::extract::DefaultBodyLimit::max(256 * 1024))
        .layer(axum::middleware::from_fn(localhost_security_middleware))
        .with_state(state)
}

fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim();
    if trimmed.starts_with("[::1]") {
        return trimmed == "[::1]" || trimmed.starts_with("[::1]:");
    }
    let bare = trimmed.split(':').next().unwrap_or(trimmed);
    matches!(
        bare.to_ascii_lowercase().as_str(),
        "127.0.0.1" | "localhost"
    )
}

fn is_loopback_origin(origin: &str) -> bool {
    let lower = origin.trim().to_ascii_lowercase();
    let rest = lower
        .strip_prefix("http://")
        .or_else(|| lower.strip_prefix("https://"));
    match rest {
        Some(authority) => {
            let host_port = authority.split('/').next().unwrap_or("");
            is_loopback_host(host_port)
        }
        None => false,
    }
}

async fn localhost_security_middleware(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::http::{header, HeaderValue, Method};
    use axum::response::IntoResponse;

    if let Some(host) = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
    {
        if !is_loopback_host(host) {
            return (
                StatusCode::FORBIDDEN,
                format!("Forbidden: non-loopback Host header '{host}' rejected"),
            )
                .into_response();
        }
    }

    let is_mutating = !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);
    if is_mutating {
        if let Some(origin) = req
            .headers()
            .get(header::ORIGIN)
            .and_then(|v| v.to_str().ok())
        {
            if !is_loopback_origin(origin) {
                return (
                    StatusCode::FORBIDDEN,
                    format!("Forbidden: cross-origin request from '{origin}' rejected"),
                )
                    .into_response();
            }
        }
        if let Some(sfs) = req
            .headers()
            .get("sec-fetch-site")
            .and_then(|v| v.to_str().ok())
        {
            if !matches!(sfs.to_ascii_lowercase().as_str(), "same-origin" | "none") {
                return (
                    StatusCode::FORBIDDEN,
                    format!("Forbidden: cross-site Sec-Fetch-Site '{sfs}' rejected"),
                )
                    .into_response();
            }
        }
    }

    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    resp
}

struct NdjsonReceiverStream {
    rx: tokio::sync::mpsc::UnboundedReceiver<Result<String, std::io::Error>>,
}

impl futures_core::Stream for NdjsonReceiverStream {
    type Item = Result<String, std::io::Error>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        self.rx.poll_recv(cx)
    }
}

async fn post_try_exec_stream(
    State(state): State<UiState>,
    Json(req): Json<ExecRequest>,
) -> Result<axum::response::Response, (StatusCode, String)> {
    use axum::http::{header, HeaderValue};
    use axum::response::IntoResponse;

    {
        let guard = state.sessions.lock().await;
        if !guard.contains_key(&req.session_id) {
            return Err((
                StatusCode::NOT_FOUND,
                format!("session '{}' not found", req.session_id),
            ));
        }
    }

    let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<Result<String, std::io::Error>>();
    let state_bg = state.clone();
    tokio::spawn(async move {
        let started = std::time::Instant::now();
        let mut guard = state_bg.sessions.lock().await;
        let Some(session) = guard.get_mut(&req.session_id) else {
            let err_json = serde_json::json!({
                "type": "error",
                "message": format!("session '{}' not found", req.session_id),
            });
            let _ = tx.send(Ok(format!("{err_json}\n")));
            return;
        };
        let tx_line = tx.clone();
        let res = session
            .exec_command_streaming(
                &req.command,
                req.cwd.as_deref(),
                std::time::Duration::from_secs(120),
                move |is_stderr, line| {
                    let ev = serde_json::json!({
                        "type": if is_stderr { "stderr" } else { "stdout" },
                        "line": line,
                    });
                    let _ = tx_line.send(Ok(format!("{ev}\n")));
                },
            )
            .await;

        match res {
            Ok(out) => {
                state_bg.record_debug(
                    "POST /api/try/exec/stream",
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
                let done_ev = serde_json::json!({ "type": "done", "result": out });
                let _ = tx.send(Ok(format!("{done_ev}\n")));
            }
            Err(e) => {
                state_bg.record_debug(
                    "POST /api/try/exec/stream",
                    Some(req.session_id),
                    false,
                    StatusCode::BAD_REQUEST,
                    started.elapsed().as_millis() as u64,
                    None,
                    e.clone(),
                );
                let err_ev = serde_json::json!({ "type": "error", "message": e });
                let _ = tx.send(Ok(format!("{err_ev}\n")));
            }
        }
    });

    let body = axum::body::Body::from_stream(NdjsonReceiverStream { rx });
    let mut resp = body.into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-ndjson"),
    );
    Ok(resp)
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
    let active = state.active_session_ids().await;
    let card = execute_manifest_with_active(
        &entry.manifest,
        &entry.raw_bytes,
        &state.state_dir,
        HostOs::current(),
        &active,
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
    let active = state.active_session_ids().await;
    let session = match LiveTrySession::start_with_active(
        &entry.manifest,
        &state.state_dir,
        HostOs::current(),
        &active,
    )
    .await
    {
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

async fn post_brief(
    State(state): State<UiState>,
    Json(req): Json<BriefRequest>,
) -> Result<Json<RepoBrief>, (StatusCode, String)> {
    let loaded = state
        .manifests
        .iter()
        .find(|m| m.manifest.id == req.manifest_id)
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                format!("unknown manifest {}", req.manifest_id),
            )
        })?;
    let active_work_dir = {
        let sessions = state.sessions.lock().await;
        sessions
            .values()
            .find(|s| s.info.manifest_id == req.manifest_id)
            .map(|s| s.info.work_dir.clone())
    };
    let llm_cfg = LlmBriefConfig {
        llm_url: req.llm_url,
        model: req.model,
        api_key: req.api_key,
    };
    let started = std::time::Instant::now();
    let brief = generate_repo_brief_with_config(
        &loaded.manifest,
        active_work_dir.as_deref(),
        Some(&llm_cfg),
    )
    .await;
    state.record_debug(
        "POST /api/brief",
        None,
        true,
        StatusCode::OK,
        started.elapsed().as_millis() as u64,
        Some(0),
        format!("{} ai_assisted={}", req.manifest_id, brief.ai_assisted),
    );
    Ok(Json(brief))
}

async fn post_try_brief(
    State(state): State<UiState>,
    Json(req): Json<TryBriefRequest>,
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
    let llm_cfg = LlmBriefConfig {
        llm_url: req.llm_url,
        model: req.model,
        api_key: req.api_key,
    };
    let started = std::time::Instant::now();
    let brief =
        generate_repo_brief_with_config(&loaded.manifest, Some(&work_dir), Some(&llm_cfg)).await;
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
    match session
        .launch_desktop_terminal(req.command.as_deref())
        .await
    {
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
    let active = state.active_session_ids().await;
    match SandboxRun::gc_orphans_excluding(&state.state_dir, &active) {
        Ok(rep) => {
            state.record_debug(
                "POST /api/gc",
                None,
                true,
                StatusCode::OK,
                started.elapsed().as_millis() as u64,
                Some(0),
                format!(
                    "journals={} pids={} containers={} dirs={}",
                    rep.journals_swept,
                    rep.pids_terminated,
                    rep.containers_removed,
                    rep.dirs_removed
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
            if r.contains('\0') {
                return Err("Clone destination must not contain NUL bytes".to_string());
            }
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
    if path.as_os_str().to_string_lossy().contains('\0') {
        return Err("Clone destination must not contain NUL bytes".to_string());
    }
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(
            "Clone destination must not contain '..' parent directory components".to_string(),
        );
    }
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

const INDEX_HTML: &str = include_str!("web/index.html");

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
        assert!(html_resp.contains("id=\"wb-next-bar\""));
        assert!(html_resp.contains("function syncDepsButton()"));
        assert!(html_resp.contains("function computeNextGuidance()"));
        assert!(html_resp.contains("function syncWorkbenchGuidance("));
        assert!(html_resp.contains("function setTerminalResult("));
        assert!(html_resp.contains("wb-notices"));
        assert!(html_resp.contains("wb-outcome"));
        assert!(!html_resp.contains("✓ DEPS READY"));
        assert!(!html_resp.contains("[stderr / warnings (exit 0)]"));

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

        let pf_brief_body = r#"{"manifest_id":"demo/brief-ui"}"#;
        let pf_brief_req = format!(
            "POST /api/brief HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{pf_brief_body}",
            pf_brief_body.len()
        );
        let pf_brief_resp = http_exchange(addr, &pf_brief_req).await;
        assert!(
            pf_brief_resp.contains("200 OK"),
            "preflight brief 200: {pf_brief_resp}"
        );
        assert!(
            pf_brief_resp.contains("Grounded UI description test"),
            "preflight brief plain_english: {pf_brief_resp}"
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

    #[tokio::test]
    async fn ui_localhost_security_middleware_blocks_dns_rebinding_and_cross_site_csrf() {
        let tmp = tempdir().unwrap();
        let state = UiState::load(vec![], tmp.path().join("state"));
        let app = build_router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let evil_host = http_exchange(
            addr,
            "GET /api/manifests HTTP/1.1\r\nHost: evil.attacker.example\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            evil_host.contains("HTTP/1.1 403"),
            "expected 403 on evil Host, got: {evil_host}"
        );

        let evil_origin = http_exchange(
            addr,
            &format!(
                "POST /api/gc HTTP/1.1\r\nHost: {addr}\r\nOrigin: https://evil.example.com\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(
            evil_origin.contains("HTTP/1.1 403"),
            "expected 403 on cross-origin POST, got: {evil_origin}"
        );

        let evil_sfs = http_exchange(
            addr,
            &format!(
                "POST /api/gc HTTP/1.1\r\nHost: {addr}\r\nSec-Fetch-Site: cross-site\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(
            evil_sfs.contains("HTTP/1.1 403"),
            "expected 403 on cross-site Sec-Fetch-Site, got: {evil_sfs}"
        );

        let ok_resp = http_exchange(
            addr,
            &format!("GET / HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(ok_resp.contains("HTTP/1.1 200"));
        assert!(ok_resp
            .to_ascii_lowercase()
            .contains("x-frame-options: deny"));
        assert!(ok_resp
            .to_ascii_lowercase()
            .contains("x-content-type-options: nosniff"));
        handle.abort();
    }

    #[tokio::test]
    async fn ui_shutdown_all_sessions_destroys_active_sandboxes() {
        let tmp = tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let raw_toml = r#"
schema_version = "1.0"
id = "demo/shutdown-test"
name = "shutdown-test"
category = "test"
subcategory = "agent_skill"
episode = "2026-07-10"
repo_url = "https://github.com/demo/shutdown-test"
commit_sha = "dddddddddddddddddddddddddddddddddddddddd"
adapter = "agent_skill"
os_matrix = ["linux", "macos", "windows"]
"#;
        let mut manifest = RepoManifest::parse_and_validate(raw_toml).unwrap();
        manifest.provision_cmd = Some(if cfg!(windows) {
            vec!["cmd".into(), "/C".into(), "echo ready > ready.txt".into()]
        } else {
            vec!["sh".into(), "-c".into(), "printf ready > ready.txt".into()]
        });
        let state = UiState::load(vec![], state_dir.clone());
        let session = LiveTrySession::start(&manifest, &state_dir, HostOs::current())
            .await
            .expect("start offline session");
        let sid = session.info.session_id.clone();
        let work_dir = session.info.work_dir.clone();
        state.sessions.lock().await.insert(sid.clone(), session);
        assert!(work_dir.exists());

        // Exercise /api/try/exec/stream live NDJSON endpoint before shutdown
        let app = build_router(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let body = serde_json::json!({
            "session_id": sid,
            "command": "echo stream-ok",
            "cwd": ""
        })
        .to_string();
        let stream_resp = http_exchange(
            addr,
            &format!(
                "POST /api/try/exec/stream HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
        )
        .await;
        assert!(
            stream_resp.contains("HTTP/1.1 200"),
            "stream 200: {stream_resp}"
        );
        assert!(
            stream_resp.contains("stream-ok"),
            "stream stdout line: {stream_resp}"
        );
        assert!(
            stream_resp.contains("\"type\":\"done\""),
            "stream done frame: {stream_resp}"
        );
        handle.abort();

        let cleaned = state.shutdown_all_sessions().await;
        assert_eq!(cleaned, 1);
        assert!(state.sessions.lock().await.is_empty());
        assert!(!work_dir.exists());
    }

    #[test]
    fn load_manifests_from_dir_fails_closed_and_loads_curated_registry() {
        let seed = [7u8; 32];
        let manifest_toml = r#"
schema_version = "1.0"
id = "demo/signed-ui"
name = "signed-ui"
category = "test"
subcategory = "reference_only"
episode = "2026-07-10"
repo_url = "https://github.com/demo/signed-ui"
commit_sha = "1111111111111111111111111111111111111111"
adapter = "reference_only"
os_matrix = ["linux", "macos", "windows"]
"#;
        let (pubkey_hex, sig_hex) =
            repoforge_core::manifest::sign_manifest_with_seed(seed, manifest_toml.as_bytes());

        // Missing signing-key.pub fails closed even when .toml and .toml.sig exist.
        let tmp_no_key = tempdir().unwrap();
        let dir_no_key = tmp_no_key.path().join("manifests");
        fs::create_dir_all(&dir_no_key).unwrap();
        fs::write(dir_no_key.join("signed.toml"), manifest_toml).unwrap();
        fs::write(dir_no_key.join("signed.toml.sig"), &sig_hex).unwrap();
        assert!(load_manifests_from_dir(&dir_no_key).is_empty());

        // Valid key in parent dir loads signed manifest and rejects unsigned and tampered entries.
        let tmp = tempdir().unwrap();
        let dir = tmp.path().join("manifests");
        fs::create_dir_all(&dir).unwrap();
        fs::write(tmp.path().join("signing-key.pub"), &pubkey_hex).unwrap();

        fs::write(dir.join("valid.toml"), manifest_toml).unwrap();
        fs::write(dir.join("valid.toml.sig"), &sig_hex).unwrap();

        let unsigned_toml = manifest_toml.replace("demo/signed-ui", "demo/unsigned-ui");
        fs::write(dir.join("unsigned.toml"), unsigned_toml).unwrap();

        let tampered_toml = manifest_toml.replace("demo/signed-ui", "demo/tampered-ui");
        fs::write(dir.join("tampered.toml"), tampered_toml).unwrap();
        fs::write(dir.join("tampered.toml.sig"), &sig_hex).unwrap();

        let loaded = load_manifests_from_dir(&dir);
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].manifest.id, "demo/signed-ui");

        // Invalid key inside dir itself fails closed rather than falling back to parent key.
        fs::write(dir.join("signing-key.pub"), "not-valid-ed25519-hex").unwrap();
        assert!(load_manifests_from_dir(&dir).is_empty());

        // All 23 curated registry manifests verify and load cleanly.
        let registry_dir =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../registry/manifests");
        let curated = load_manifests_from_dir(&registry_dir);
        assert_eq!(curated.len(), 23);
    }

    #[tokio::test]
    async fn ui_post_gc_preserves_active_session_and_sweeps_orphan_journal() {
        let tmp = tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let raw_toml = r#"
schema_version = "1.0"
id = "demo/gc-keep-active"
name = "gc-keep-active"
category = "test"
subcategory = "agent_skill"
episode = "2026-07-10"
repo_url = "https://github.com/demo/gc-keep-active"
commit_sha = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
adapter = "agent_skill"
os_matrix = ["linux", "macos", "windows"]
"#;
        let mut manifest = RepoManifest::parse_and_validate(raw_toml).unwrap();
        manifest.provision_cmd = Some(if cfg!(windows) {
            vec!["cmd".into(), "/C".into(), "echo alive > alive.txt".into()]
        } else {
            vec!["sh".into(), "-c".into(), "printf alive > alive.txt".into()]
        });

        let state = UiState::load(vec![], state_dir.clone());
        let session = LiveTrySession::start(&manifest, &state_dir, HostOs::current())
            .await
            .expect("start active session");
        let sid = session.info.session_id.clone();
        let active_work_dir = session.info.work_dir.clone();
        let active_journal = state_dir.join("journals").join(format!("{sid}.json"));
        state.sessions.lock().await.insert(sid.clone(), session);
        assert!(active_work_dir.exists());
        assert!(active_journal.is_file());

        let orphan_id = "orphan-run-001";
        let orphan_root = state_dir.join("runs").join(orphan_id);
        fs::create_dir_all(&orphan_root).unwrap();
        fs::write(orphan_root.join("stale.txt"), "stale").unwrap();
        let orphan_journal_path = state_dir.join("journals").join(format!("{orphan_id}.json"));
        let orphan_journal = repoforge_core::sandbox::RunJournal {
            run_id: orphan_id.to_string(),
            manifest_id: "demo/orphan".to_string(),
            sandbox_root: orphan_root.clone(),
            pids: Vec::new(),
            container_ids: Vec::new(),
            started_at: chrono::Utc::now(),
        };
        fs::write(
            &orphan_journal_path,
            serde_json::to_vec_pretty(&orphan_journal).unwrap(),
        )
        .unwrap();

        let app = build_router(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let gc_resp = http_exchange(
            addr,
            &format!(
                "POST /api/gc HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        handle.abort();

        assert!(gc_resp.contains("HTTP/1.1 200"), "gc 200: {gc_resp}");
        let body = gc_resp.split("\r\n\r\n").nth(1).unwrap_or("");
        let rep: GcReport = serde_json::from_str(body).expect("parse GcReport");
        assert_eq!(rep.journals_swept, 1);
        assert_eq!(rep.dirs_removed, 1);
        assert!(!orphan_root.exists());
        assert!(!orphan_journal_path.exists());
        assert!(active_work_dir.exists());
        assert!(active_journal.is_file());
        assert!(state.sessions.lock().await.contains_key(&sid));

        let cleaned = state.shutdown_all_sessions().await;
        assert_eq!(cleaned, 1);
        assert!(!active_work_dir.exists());
    }

    #[test]
    fn resolve_clone_destination_rejects_parent_dir_and_nul() {
        assert!(resolve_clone_destination("demo/repo", Some("../escape")).is_err());
        assert!(resolve_clone_destination("demo/repo", Some("~/../escape")).is_err());
        assert!(resolve_clone_destination("demo/repo", Some("/tmp/foo/../bar")).is_err());
        assert!(resolve_clone_destination("demo/repo", Some("safe/path\0bad")).is_err());
        assert!(resolve_clone_destination("demo/..", None).is_err());
        assert!(resolve_clone_destination("demo/bad\0repo", None).is_err());
        assert!(resolve_clone_destination("demo/repo", Some("/tmp/repoforge-safe-dest")).is_ok());
    }

    #[test]
    fn brief_requests_redact_api_key_and_ui_clears_dom_password_input() {
        let secret = "sk-super-secret-token-9988";
        let req = BriefRequest {
            manifest_id: "demo/repo".to_string(),
            llm_url: Some("https://api.openai.com/v1/chat/completions".to_string()),
            model: Some("gpt-4o-mini".to_string()),
            api_key: Some(secret.to_string()),
        };
        let dbg = format!("{req:?}");
        assert!(dbg.contains("[REDACTED]"), "expected redaction in {dbg}");
        assert!(!dbg.contains(secret), "secret leaked in {dbg}");

        let try_req = TryBriefRequest {
            session_id: "sess-1".to_string(),
            llm_url: Some("https://api.openai.com/v1/chat/completions".to_string()),
            model: Some("gpt-4o-mini".to_string()),
            api_key: Some(secret.to_string()),
        };
        let try_dbg = format!("{try_req:?}");
        assert!(
            try_dbg.contains("[REDACTED]"),
            "expected redaction in {try_dbg}"
        );
        assert!(!try_dbg.contains(secret), "secret leaked in {try_dbg}");

        let none_req = BriefRequest {
            manifest_id: "demo/repo".to_string(),
            llm_url: None,
            model: None,
            api_key: None,
        };
        assert!(format!("{none_req:?}").contains("api_key: None"));

        assert!(INDEX_HTML.contains("briefAiKeyEl.value = '';"));
        assert!(INDEX_HTML.contains("BRIEF_KEY_PLACEHOLDER_ACTIVE"));
        assert!(INDEX_HTML.contains("Key loaded in memory"));
    }
}
