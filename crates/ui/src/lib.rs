//! repoforge-ui: localhost 127.0.0.1 Axum web UI bound strictly to repoforge-core & repoforge-adapters.
//! Implements 3lectric 6lass (3LG-UI-001 v1.0): brushed charcoal alloy plate, debossed flush geometry,
//! recessed #15FFFF groove emitter, cold inactive states, Cinzel Decorative wordmark-only,
//! Orbitron structural display, JetBrains Mono operational data, and navigable FILE MANAGER drawer.

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Html;
use axum::routing::{get, post};
use axum::{Json, Router};
use repoforge_adapters::execute_manifest;
use repoforge_adapters::recipes::{
    DestroyReport, DirListing, ExecOutput, LiveTrySession, TrySessionInfo,
};
use repoforge_core::manifest::{PreflightDisclosure, RepoManifest};
use repoforge_core::sandbox::{GcReport, SandboxRun};
use repoforge_core::scorecard::Scorecard;
use repoforge_core::verdict::HostOs;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

pub const UI_VERSION: &str = repoforge_core::CRATE_VERSION;

#[derive(Clone)]
pub struct LoadedManifest {
    pub manifest: RepoManifest,
    pub raw_bytes: Vec<u8>,
    pub disclosure: PreflightDisclosure,
}

#[derive(Clone)]
pub struct UiState {
    pub manifests: Arc<Vec<LoadedManifest>>,
    pub state_dir: PathBuf,
    pub ack_file: PathBuf,
    pub acks: Arc<Mutex<BTreeSet<String>>>,
    pub sessions: Arc<tokio::sync::Mutex<BTreeMap<String, LiveTrySession>>>,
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
pub struct TerminalLaunchResponse {
    pub message: String,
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
        }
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
        .route("/api/sessions", get(list_sessions))
        .route("/api/try/start", post(post_try_start))
        .route("/api/try/ls", post(post_try_ls))
        .route("/api/try/install", post(post_try_install))
        .route("/api/try/exec", post(post_try_exec))
        .route("/api/try/file", post(post_try_file))
        .route("/api/try/open-terminal", post(post_try_open_terminal))
        .route("/api/try/stop", post(post_try_stop))
        .route("/api/gc", post(post_gc))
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
    let guard = state.acks.lock().expect("ack lock");
    Json(AckResponse {
        acknowledged: guard.iter().cloned().collect(),
    })
}

async fn post_ack(State(state): State<UiState>, Json(req): Json<AckRequest>) -> Json<AckResponse> {
    let mut guard = state.acks.lock().expect("ack lock");
    guard.insert(req.manifest_id);
    state.persist(&guard);
    Json(AckResponse {
        acknowledged: guard.iter().cloned().collect(),
    })
}

async fn post_verify(
    State(state): State<UiState>,
    Json(req): Json<VerifyRequest>,
) -> Result<Json<Scorecard>, (StatusCode, String)> {
    let acknowledged = {
        let guard = state.acks.lock().expect("ack lock");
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

    let card = execute_manifest(
        &entry.manifest,
        &entry.raw_bytes,
        &state.state_dir,
        HostOs::current(),
    )
    .await;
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
        let guard = state.acks.lock().expect("ack lock");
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

    let session = LiveTrySession::start(&entry.manifest, &state.state_dir, HostOs::current())
        .await
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    let info = session.info.clone();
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
    let mut guard = state.sessions.lock().await;
    let Some(session) = guard.get_mut(&req.session_id) else {
        return Err((
            StatusCode::NOT_FOUND,
            format!("session '{}' not found", req.session_id),
        ));
    };
    session
        .install_deps()
        .await
        .map(Json)
        .map_err(|e| (StatusCode::BAD_REQUEST, e))
}

async fn post_try_exec(
    State(state): State<UiState>,
    Json(req): Json<ExecRequest>,
) -> Result<Json<ExecOutput>, (StatusCode, String)> {
    let mut guard = state.sessions.lock().await;
    let Some(session) = guard.get_mut(&req.session_id) else {
        return Err((
            StatusCode::NOT_FOUND,
            format!("session '{}' not found", req.session_id),
        ));
    };
    session
        .exec_command_in(&req.command, req.cwd.as_deref())
        .await
        .map(Json)
        .map_err(|e| (StatusCode::BAD_REQUEST, e))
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

async fn post_try_open_terminal(
    State(state): State<UiState>,
    Json(req): Json<StopSessionRequest>,
) -> Result<Json<TerminalLaunchResponse>, (StatusCode, String)> {
    let guard = state.sessions.lock().await;
    let Some(session) = guard.get(&req.session_id) else {
        return Err((
            StatusCode::NOT_FOUND,
            format!("session '{}' not found", req.session_id),
        ));
    };
    let message = session
        .launch_desktop_terminal()
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    Ok(Json(TerminalLaunchResponse { message }))
}

async fn post_try_stop(
    State(state): State<UiState>,
    Json(req): Json<StopSessionRequest>,
) -> Result<Json<DestroyReport>, (StatusCode, String)> {
    let session = state.sessions.lock().await.remove(&req.session_id);
    let Some(live) = session else {
        return Err((
            StatusCode::NOT_FOUND,
            format!("session '{}' not found", req.session_id),
        ));
    };
    Ok(Json(live.destroy()))
}

async fn post_gc(State(state): State<UiState>) -> Result<Json<GcReport>, (StatusCode, String)> {
    SandboxRun::gc_orphans(&state.state_dir)
        .map(Json)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

const INDEX_HTML: &str = r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>REPOFORGE · 3lectric 6lass Verification Plate</title>
<link rel="icon" type="image/svg+xml" href="/favicon.ico">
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
    --font-brand: "Cinzel Decorative", Georgia, serif;
    --font-display: "Orbitron", "JetBrains Mono", sans-serif;
    --font-data: "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  }

  * {
    box-sizing: border-box;
    transition: color 130ms ease-in-out, border-color 130ms ease-in-out,
                background-color 130ms ease-in-out, box-shadow 130ms ease-in-out,
                opacity 130ms ease-in-out;
  }

  @media (prefers-reduced-motion: reduce) {
    *, *::before, *::after { animation: none !important; transition: none !important; }
  }

  html, body {
    margin: 0;
    min-height: 100vh;
    background-color: var(--metal-900);
    /* Continuous horizontal brushed alloy substrate (2-5% luminance variance, subordinate to content) */
    background-image:
      repeating-linear-gradient(
        0deg,
        rgba(214, 224, 227, 0.018) 0px,
        rgba(214, 224, 227, 0.018) 1px,
        transparent 1px,
        transparent 3px
      ),
      repeating-linear-gradient(
        0deg,
        rgba(0, 0, 0, 0.14) 0px,
        transparent 2px,
        transparent 7px
      ),
      linear-gradient(180deg, #101920 0%, var(--metal-900) 42%, #0a1014 100%);
    color: var(--text-primary);
    font-family: var(--font-data);
    font-size: 13px;
    line-height: 1.5;
  }

  /* Main chassis plate — 14px chamfer, 1px cut edge */
  .chassis {
    max-width: 1380px;
    margin: 14px auto 28px;
    padding: 18px 22px 24px;
    background: rgba(13, 20, 25, 0.72);
    border: 1px solid var(--metal-700);
    box-shadow:
      inset 0 1px 0 rgba(154, 167, 172, 0.10),
      inset 0 -1px 0 rgba(0, 0, 0, 0.85);
    clip-path: polygon(14px 0, calc(100% - 14px) 0, 100% 14px, 100% calc(100% - 14px), calc(100% - 14px) 100%, 14px 100%, 0 calc(100% - 14px), 0 14px);
  }

  /* 1. Header Rail */
  .header-plate {
    display: flex; align-items: center; justify-content: space-between; gap: 16px;
    padding: 12px 18px; margin-bottom: 18px;
    background: var(--metal-950);
    border: 1px solid var(--metal-700);
    box-shadow:
      inset 0 2px 6px rgba(0, 0, 0, 0.9),
      inset 0 -1px 0 rgba(154, 167, 172, 0.08);
    clip-path: polygon(10px 0, calc(100% - 10px) 0, 100% 10px, 100% calc(100% - 10px), calc(100% - 10px) 100%, 10px 100%, 0 calc(100% - 10px), 0 10px);
  }

  .brand { display: flex; align-items: center; gap: 14px; }

  .glyph-well {
    width: 48px; height: 48px; display: grid; place-items: center;
    background: var(--metal-950);
    border: 1px solid var(--emitter-shadow);
    box-shadow:
      inset 0 2px 8px rgba(0, 0, 0, 0.95),
      inset 0 0 10px rgba(21, 255, 255, 0.16);
    clip-path: polygon(6px 0, calc(100% - 6px) 0, 100% 6px, 100% calc(100% - 6px), calc(100% - 6px) 100%, 6px 100%, 0 calc(100% - 6px), 0 6px);
  }

  .glyph-svg { width: 38px; height: 38px; filter: drop-shadow(0 0 2px rgba(21, 255, 255, 0.45)); }
  .glyph-ring-1 { transform-origin: 64px 64px; animation: slow-spin 30s linear infinite; }
  .glyph-ring-2 { transform-origin: 64px 64px; animation: slow-spin 20s linear infinite reverse; }
  @keyframes slow-spin { from { transform: rotate(0deg); } to { transform: rotate(360deg); } }

  /* Brand wordmark ONLY: Cinzel Decorative */
  .brand-title {
    font-family: var(--font-brand);
    font-size: 22px;
    font-weight: 700;
    letter-spacing: 0.14em;
    color: var(--emitter);
    text-shadow: 0 0 8px rgba(0, 102, 107, 0.85);
    margin: 0;
    line-height: 1.1;
  }
  .brand-sub {
    font-family: var(--font-data);
    font-size: 11px;
    letter-spacing: 0.08em;
    color: var(--text-secondary);
    margin-top: 3px;
  }

  .header-actions { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }

  .telemetry-chip {
    padding: 6px 12px;
    background: var(--metal-850);
    border: 1px solid var(--metal-700);
    box-shadow: inset 0 2px 5px rgba(0, 0, 0, 0.85);
    font-family: var(--font-display);
    font-size: 11px;
    letter-spacing: 0.1em;
    color: var(--text-secondary);
    clip-path: polygon(5px 0, calc(100% - 5px) 0, 100% 5px, 100% calc(100% - 5px), calc(100% - 5px) 100%, 5px 100%, 0 calc(100% - 5px), 0 5px);
  }
  .telemetry-chip strong { color: var(--emitter); font-weight: 700; }

  /* Two-column layout */
  .workstation { display: grid; grid-template-columns: 0.96fr 1.04fr; gap: 18px; align-items: stretch; }
  @media (max-width: 1024px) { .workstation { grid-template-columns: 1fr; } }

  /* Structural display headers: Orbitron */
  .panel-label {
    font-family: var(--font-display);
    font-size: 11px;
    font-weight: 600;
    letter-spacing: 0.16em;
    text-transform: uppercase;
    color: var(--text-secondary);
    margin: 0 0 10px 2px;
    display: flex; align-items: center; justify-content: space-between; gap: 12px;
  }
  .panel-label .active-tag {
    font-family: var(--font-data);
    color: var(--emitter);
    letter-spacing: 0.04em;
    white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
  }

  /* 2. Asset Region — Repository Grid (Data Card: 7px chamfer, 1px border, cold inactive) */
  .repo-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; }
  @media (max-width: 640px) { .repo-grid { grid-template-columns: 1fr; } }

  .repo-slot {
    position: relative;
    cursor: pointer;
    padding: 12px 14px;
    background: var(--metal-950);
    border: 1px solid var(--groove-cold);
    box-shadow:
      inset 0 2px 6px rgba(0, 0, 0, 0.92),
      inset 0 -1px 0 rgba(154, 167, 172, 0.05);
    clip-path: polygon(7px 0, calc(100% - 7px) 0, 100% 7px, 100% calc(100% - 7px), calc(100% - 7px) 100%, 7px 100%, 0 calc(100% - 7px), 0 7px);
    color: var(--text-secondary);
    user-select: none;
    outline: none;
  }

  .repo-slot:hover,
  .repo-slot:focus-visible {
    border-color: var(--emitter-shadow);
    box-shadow:
      inset 0 2px 8px rgba(0, 0, 0, 0.94),
      inset 0 0 10px rgba(0, 102, 107, 0.35);
    color: var(--text-primary);
  }
  .repo-slot:hover .repo-id,
  .repo-slot:focus-visible .repo-id {
    color: var(--emitter-hi);
  }

  /* Single active item in selection group carries the recessed #15FFFF groove emitter */
  .repo-slot.active {
    background: #071015;
    border-color: var(--emitter);
    box-shadow:
      inset 0 2px 10px rgba(0, 0, 0, 0.95),
      inset 0 0 12px rgba(21, 255, 255, 0.22),
      inset 0 1px 0 rgba(143, 255, 255, 0.45);
    color: var(--text-primary);
  }

  .repo-id {
    font-family: var(--font-data);
    font-size: 13px;
    font-weight: 700;
    color: var(--text-primary);
    margin-bottom: 6px;
    word-break: break-word;
  }
  .repo-slot.active .repo-id {
    color: var(--emitter);
    text-shadow: 0 0 4px rgba(0, 102, 107, 0.9);
  }

  .capsule-row { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 6px; }
  /* Badge: 3px chamfer, hairline border, cold when inactive */
  .capsule {
    font-family: var(--font-data);
    font-size: 10px;
    letter-spacing: 0.05em;
    text-transform: uppercase;
    padding: 2px 7px;
    background: var(--metal-900);
    border: 1px solid var(--metal-700);
    color: var(--text-secondary);
    clip-path: polygon(3px 0, calc(100% - 3px) 0, 100% 3px, 100% calc(100% - 3px), calc(100% - 3px) 100%, 3px 100%, 0 calc(100% - 3px), 0 3px);
  }
  .repo-slot.active .capsule {
    border-color: var(--emitter-shadow);
    color: var(--emitter-hi);
    box-shadow: inset 0 0 5px rgba(21, 255, 255, 0.14);
  }

  .repo-meta-line { font-size: 11px; color: var(--text-disabled); }
  .repo-slot.active .repo-meta-line { color: var(--text-secondary); }

  /* 3. Right Column — Major Panel (10px chamfer, 1px border) */
  .right-column { display: flex; flex-direction: column; min-height: 760px; }

  .inspector-plate {
    flex: 1; display: flex; flex-direction: column; padding: 16px 18px;
    background: var(--metal-850);
    border: 1px solid var(--metal-700);
    box-shadow:
      inset 0 2px 8px rgba(0, 0, 0, 0.9),
      inset 0 -1px 0 rgba(154, 167, 172, 0.07);
    clip-path: polygon(10px 0, calc(100% - 10px) 0, 100% 10px, 100% calc(100% - 10px), calc(100% - 10px) 100%, 10px 100%, 0 calc(100% - 10px), 0 10px);
  }

  .mode-view { display: flex; flex-direction: column; flex: 1; min-height: 0; }
  .hidden { display: none !important; }

  /* Selected repository name: JetBrains Mono (Cinzel is wordmark-only per 3LG-UI-001 §5) */
  .insp-title {
    font-family: var(--font-data);
    font-size: 15px;
    font-weight: 700;
    letter-spacing: 0.04em;
    color: var(--emitter);
    margin: 0 0 12px;
  }

  .kv-table { width: 100%; border-collapse: collapse; margin-bottom: 14px; font-size: 12px; }
  .kv-table tr { border-bottom: 1px solid rgba(38, 52, 59, 0.45); }
  .kv-table td { padding: 5px 4px; vertical-align: top; }
  .kv-table td:first-child {
    color: var(--text-secondary);
    text-transform: uppercase;
    font-size: 10px;
    letter-spacing: 0.12em;
    width: 132px;
  }
  .kv-table td:last-child { color: var(--metal-100); word-break: break-all; }

  .action-pair { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }

  /* Debossed Chamfered Buttons (5px chamfer, 1px groove, cold default, recessed cyan on active/hover) */
  .btn-chamfer {
    display: inline-flex; align-items: center; justify-content: center; gap: 6px;
    padding: 9px 14px;
    background: var(--metal-950);
    color: var(--text-primary);
    font-family: var(--font-data);
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 0.1em;
    text-transform: uppercase;
    border: 1px solid var(--metal-700);
    box-shadow:
      inset 0 2px 6px rgba(0, 0, 0, 0.9),
      inset 0 -1px 0 rgba(154, 167, 172, 0.08);
    clip-path: polygon(5px 0, calc(100% - 5px) 0, 100% 5px, 100% calc(100% - 5px), calc(100% - 5px) 100%, 5px 100%, 0 calc(100% - 5px), 0 5px);
    cursor: pointer;
    white-space: nowrap;
    outline: none;
  }
  .btn-chamfer:hover:not(:disabled),
  .btn-chamfer:focus-visible:not(:disabled) {
    border-color: var(--emitter);
    color: var(--emitter-hi);
    box-shadow:
      inset 0 2px 8px rgba(0, 0, 0, 0.92),
      inset 0 0 12px rgba(21, 255, 255, 0.22);
  }
  .btn-chamfer.btn-primary {
    border-color: var(--emitter-shadow);
    color: var(--emitter);
    box-shadow:
      inset 0 2px 8px rgba(0, 0, 0, 0.92),
      inset 0 0 10px rgba(21, 255, 255, 0.14);
  }
  .btn-chamfer:disabled {
    color: var(--text-disabled);
    border-color: var(--groove-cold);
    opacity: 0.55;
    cursor: not-allowed;
  }

  .btn-sm { padding: 6px 10px; font-size: 10px; letter-spacing: 0.08em; }

  .btn-ghost {
    background: var(--metal-950);
    border: 1px solid var(--metal-700);
    color: var(--text-secondary);
    padding: 3px 8px;
    font-size: 10px;
    cursor: pointer;
    font-family: var(--font-data);
    text-transform: uppercase;
    letter-spacing: 0.08em;
    clip-path: polygon(3px 0, calc(100% - 3px) 0, 100% 3px, 100% calc(100% - 3px), calc(100% - 3px) 100%, 3px 100%, 0 calc(100% - 3px), 0 3px);
  }
  .btn-ghost:hover:not(:disabled),
  .btn-ghost:focus-visible:not(:disabled) { border-color: var(--emitter); color: var(--emitter); outline: none; }
  .btn-ghost.active-sort { border-color: var(--emitter); color: var(--emitter); box-shadow: inset 0 0 8px rgba(21, 255, 255, 0.16); }
  .btn-ghost:disabled { color: var(--text-disabled); opacity: 0.45; cursor: not-allowed; }

  .btn-destructive {
    background: var(--metal-950);
    color: var(--danger);
    border-color: rgba(227, 38, 85, 0.65);
    box-shadow: inset 0 2px 6px rgba(0, 0, 0, 0.92), inset 0 0 8px rgba(227, 38, 85, 0.12);
  }
  .btn-destructive:hover:not(:disabled),
  .btn-destructive:focus-visible:not(:disabled) {
    border-color: var(--danger);
    color: var(--metal-100);
    box-shadow: inset 0 0 12px rgba(227, 38, 85, 0.35);
  }

  /* 4. Output Region — Recessed stdout well */
  .console-well {
    margin-top: 14px; flex: 1; padding: 12px 14px;
    background: var(--metal-950);
    border: 1px solid var(--groove-cold);
    box-shadow: inset 0 3px 10px rgba(0, 0, 0, 0.95);
    font-family: var(--font-data);
    font-size: 12px;
    white-space: pre-wrap;
    color: var(--text-primary);
    overflow-y: auto;
    user-select: text;
    clip-path: polygon(6px 0, calc(100% - 6px) 0, 100% 6px, 100% calc(100% - 6px), calc(100% - 6px) 100%, 6px 100%, 0 calc(100% - 6px), 0 6px);
  }
  .console-well.PASS { border-color: var(--success); color: var(--success); }
  .console-well.UNSUPPORTED_OS, .console-well.FAIL_PREFLIGHT { border-color: var(--warning); color: var(--warning); }
  .console-well.FAIL_INSTALL, .console-well.FAIL_SMOKE_PROBE, .console-well.FAIL_TEARDOWN,
  .console-well.EGRESS_VIOLATION, .console-well.BUDGET_EXCEEDED { border-color: var(--danger); color: var(--danger); }

  /* 5. Workbench Region (Mode B) */
  .wb-header {
    display: flex; align-items: center; justify-content: space-between; gap: 10px;
    margin-bottom: 10px;
  }

  .wb-terminal {
    flex: 1; min-height: 360px; max-height: 440px; overflow-y: auto;
    padding: 14px 16px;
    background: var(--metal-950);
    border: 1px solid var(--emitter-shadow);
    box-shadow: inset 0 3px 12px rgba(0, 0, 0, 0.96), inset 0 0 12px rgba(0, 102, 107, 0.22);
    font-family: var(--font-data);
    font-size: 12px;
    white-space: pre-wrap;
    color: var(--text-primary);
    user-select: text;
    clip-path: polygon(6px 0, calc(100% - 6px) 0, 100% 6px, 100% calc(100% - 6px), calc(100% - 6px) 100%, 6px 100%, 0 calc(100% - 6px), 0 6px);
  }
  .wb-cursor {
    display: inline-block; width: 8px; height: 15px; background: var(--emitter);
    vertical-align: text-bottom; animation: blink 1.1s steps(1) infinite;
  }
  @keyframes blink { 50% { opacity: 0; } }

  /* Structured FILE MANAGER drawer (aligned columns, faint row separators, no boxed cells) */
  .fm-drawer {
    margin-top: 10px;
    background: var(--metal-950);
    border: 1px solid var(--metal-700);
    box-shadow: inset 0 2px 10px rgba(0, 0, 0, 0.95);
    padding: 10px 12px;
    clip-path: polygon(6px 0, calc(100% - 6px) 0, 100% 6px, 100% calc(100% - 6px), calc(100% - 6px) 100%, 6px 100%, 0 calc(100% - 6px), 0 6px);
  }
  .fm-bar {
    display: flex; align-items: center; justify-content: space-between; gap: 8px;
    margin-bottom: 8px; flex-wrap: wrap;
  }
  .fm-left, .fm-right { display: flex; align-items: center; gap: 6px; }
  .fm-title {
    font-family: var(--font-display);
    font-size: 11px; letter-spacing: 0.14em; text-transform: uppercase;
    color: var(--text-primary); font-weight: 600;
  }
  .fm-cwd { font-size: 11px; color: var(--emitter); }
  .fm-scroll { max-height: 195px; overflow-y: auto; }
  .fm-table { width: 100%; border-collapse: collapse; font-size: 11px; }
  .fm-table th {
    text-align: left; font-size: 10px; letter-spacing: 0.12em; text-transform: uppercase;
    color: var(--text-secondary); padding: 4px 6px;
    border-bottom: 1px solid var(--metal-700);
    position: sticky; top: 0; background: var(--metal-950);
  }
  .fm-table td {
    padding: 4px 6px;
    border-bottom: 1px solid rgba(38, 52, 59, 0.35);
    color: var(--text-secondary);
  }
  .fm-table tr.fm-row { cursor: pointer; }
  .fm-table tr.fm-row:hover td { background: rgba(21, 255, 255, 0.05); color: var(--metal-100); }
  .fm-dir { color: var(--emitter) !important; font-weight: 600; }
  .fm-file { color: var(--text-primary) !important; }

  /* Single docked bottom toolbar */
  .wb-toolbar {
    display: flex; align-items: center; gap: 8px; margin-top: 12px; flex-wrap: wrap;
  }
  /* Input: 4px chamfer, cut into plate, narrow cyan focus */
  .shell-input {
    flex: 1; min-width: 140px;
    background: var(--metal-950);
    border: 1px solid var(--metal-700);
    box-shadow: inset 0 2px 6px rgba(0, 0, 0, 0.95);
    color: var(--metal-100);
    padding: 7px 10px;
    font-family: var(--font-data);
    font-size: 12px;
    outline: none;
    clip-path: polygon(4px 0, calc(100% - 4px) 0, 100% 4px, 100% calc(100% - 4px), calc(100% - 4px) 100%, 4px 100%, 0 calc(100% - 4px), 0 4px);
  }
  .shell-input::placeholder { color: var(--text-disabled); }
  .shell-input:focus { border-color: var(--emitter); box-shadow: inset 0 2px 6px rgba(0, 0, 0, 0.95), inset 0 0 8px rgba(21, 255, 255, 0.18); }

  /* Narrow recessed scrollbars */
  ::-webkit-scrollbar { width: 6px; height: 6px; }
  ::-webkit-scrollbar-track { background: var(--metal-950); }
  ::-webkit-scrollbar-thumb { background: var(--metal-700); }
  ::-webkit-scrollbar-thumb:hover { background: var(--emitter); }
</style>
</head>
<body>
  <div class="chassis">
    <header class="header-plate">
      <div class="brand">
        <div class="glyph-well" aria-hidden="true">
          <svg viewBox="0 0 128 128" xmlns="http://www.w3.org/2000/svg" class="glyph-svg" fill="none" stroke="var(--emitter)" stroke-width="3" stroke-linecap="round" stroke-linejoin="round">
            <path class="glyph-ring-1" d="M 64,12 A 52,52 0 1 1 63.9,12 Z" stroke-dasharray="21.78 21.78" stroke-width="2" />
            <path class="glyph-ring-2" d="M 64,20 A 44,44 0 1 1 63.9,20 Z" stroke-dasharray="10 10" stroke-width="1.5" opacity="0.7" />
            <path class="glyph-hex" d="M64 30 L91.3 47 L91.3 81 L64 98 L36.7 81 L36.7 47 Z" />
            <text x="64" y="67" text-anchor="middle" dominant-baseline="middle" fill="var(--emitter)" stroke="none" font-size="56" font-weight="700" font-family="'Cinzel Decorative', Georgia, serif">Ψ</text>
          </svg>
        </div>
        <div>
          <h1 class="brand-title">REPOFORGE</h1>
          <div class="brand-sub">INTERACTIVE SANDBOX TRY WORKBENCH &amp; 5-DIMENSION EVIDENCE HARNESS · 127.0.0.1</div>
        </div>
      </div>
      <div class="header-actions">
        <div class="telemetry-chip">MANIFESTS: <strong id="manifest-count">0</strong></div>
        <div class="telemetry-chip">LIVE SESSIONS: <strong id="session-count">0</strong></div>
        <button id="gc-btn" class="btn-chamfer btn-sm btn-destructive" type="button" aria-label="Garbage collect orphaned sandboxes">GC ORPHANS</button>
      </div>
    </header>

    <div class="workstation">
      <section aria-label="Pinned Repository Slots">
        <div class="panel-label">
          <span>01 // PINNED REPOSITORY SLOTS</span>
          <span id="active-indicator" class="active-tag">IDLE</span>
        </div>
        <div id="repo-grid" class="repo-grid" role="listbox" aria-label="Repositories">Loading manifests...</div>
      </section>

      <aside class="right-column">
        <div id="inspector" class="inspector-plate">
          <!-- MODE A: Pre-Flight Disclosure & Evidence Console -->
          <div id="preflight-view" class="mode-view">
            <div class="panel-label">
              <span>02 // PRE-FLIGHT DISCLOSURE &amp; EVIDENCE CONSOLE</span>
              <button id="resume-wb-btn" class="btn-ghost hidden" type="button">OPEN LIVE WORKBENCH →</button>
            </div>
            <h2 id="insp-title" class="insp-title">SELECT A REPOSITORY SLOT</h2>
            <table class="kv-table" id="kv-table">
              <tbody>
                <tr><td>Status</td><td>All slots cold. Select a repository slot to inspect pre-flight permissions, run a 5-dimension Scorecard Verify, or start an isolated Try session.</td></tr>
              </tbody>
            </table>
            <div class="action-pair">
              <button id="run-btn" class="btn-chamfer btn-primary" type="button" disabled>VERIFY (SCORECARD)</button>
              <button id="try-btn" class="btn-chamfer" type="button" disabled>START TRY SESSION</button>
            </div>
            <div id="console-well" class="console-well">Awaiting operator target selection...</div>
          </div>

          <!-- MODE B: Live Sandbox Workbench + Navigable FILE MANAGER Drawer -->
          <div id="workbench-view" class="mode-view hidden">
            <div class="wb-header">
              <div class="panel-label" style="margin:0;">
                <span>03 // LIVE SANDBOX WORKBENCH</span>
                <span id="wb-target-tag" class="active-tag"></span>
              </div>
              <button id="back-preflight-btn" class="btn-ghost" type="button">← PRE-FLIGHT</button>
            </div>
            <div id="wb-terminal" class="wb-terminal"></div>
            <div class="fm-drawer">
              <div class="fm-bar">
                <div class="fm-left">
                  <button id="fm-sort-name" class="btn-ghost active-sort" type="button">NAME</button>
                  <button id="fm-sort-size" class="btn-ghost" type="button">SIZE</button>
                  <span class="fm-title">FILE MANAGER</span>
                  <span id="fm-cwd" class="fm-cwd">/</span>
                </div>
                <div class="fm-right">
                  <button id="fm-install-btn" class="btn-ghost" type="button" disabled>INSTALL DEPS</button>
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
              <button id="wb-term-btn" class="btn-chamfer btn-sm" type="button">OPEN TERMINAL</button>
              <button id="wb-copy-btn" class="btn-chamfer btn-sm" type="button">COPY SHELL CMD</button>
              <button id="wb-destroy-btn" class="btn-chamfer btn-destructive btn-sm" type="button">DESTROY SESSION</button>
              <button id="wb-run-btn" class="btn-chamfer btn-primary btn-sm" type="button">RUN</button>
              <input id="wb-input" class="shell-input" type="text" value="ls -la" placeholder="command inside sandbox..." aria-label="Sandbox command" />
            </div>
          </div>
        </div>
      </aside>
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

const gridEl = document.getElementById('repo-grid');
const countEl = document.getElementById('manifest-count');
const sessionCountEl = document.getElementById('session-count');
const activeIndEl = document.getElementById('active-indicator');

const preflightView = document.getElementById('preflight-view');
const workbenchView = document.getElementById('workbench-view');
const resumeWbBtn = document.getElementById('resume-wb-btn');
const backPreflightBtn = document.getElementById('back-preflight-btn');

const inspTitleEl = document.getElementById('insp-title');
const kvBodyEl = document.querySelector('#kv-table tbody');
const runBtnEl = document.getElementById('run-btn');
const tryBtnEl = document.getElementById('try-btn');
const consoleEl = document.getElementById('console-well');
const gcBtnEl = document.getElementById('gc-btn');

const wbTargetTag = document.getElementById('wb-target-tag');
const wbTermEl = document.getElementById('wb-terminal');
const wbInputEl = document.getElementById('wb-input');
const wbRunBtn = document.getElementById('wb-run-btn');
const wbTermBtn = document.getElementById('wb-term-btn');
const wbCopyBtn = document.getElementById('wb-copy-btn');
const wbDestroyBtn = document.getElementById('wb-destroy-btn');

const fmCwdEl = document.getElementById('fm-cwd');
const fmTbodyEl = document.getElementById('fm-tbody');
const fmInstallBtn = document.getElementById('fm-install-btn');
const fmUpBtn = document.getElementById('fm-up-btn');
const fmRefreshBtn = document.getElementById('fm-refresh-btn');
const fmSortNameBtn = document.getElementById('fm-sort-name');
const fmSortSizeBtn = document.getElementById('fm-sort-size');

function showPreflightMode() {
  workbenchView.classList.add('hidden');
  preflightView.classList.remove('hidden');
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
      <td>${e.permissions}</td>
      <td>${e.size_human}</td>
      <td>${e.modified}</td>
      <td class="${e.is_dir ? 'fm-dir' : 'fm-file'}">${e.name}</td>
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
  if (data.detected_recipe) {
    fmInstallBtn.disabled = false;
    fmInstallBtn.textContent = 'INSTALL DEPS';
    fmInstallBtn.title = data.detected_recipe;
  } else {
    fmInstallBtn.disabled = true;
    fmInstallBtn.textContent = 'NO RECIPE';
    fmInstallBtn.title = 'No package.json, pyproject.toml, requirements.txt, Cargo.toml, or Dockerfile detected';
  }
  renderFileTable();
}

async function showWorkbenchMode(session, initialBanner) {
  ACTIVE_SESSION = session;
  FM_CWD = '';
  preflightView.classList.add('hidden');
  workbenchView.classList.remove('hidden');
  wbTargetTag.textContent = `${session.manifest_id} · ${session.proxy_url}`;
  if (initialBanner) {
    setTerminalOutput(initialBanner);
  }
  await loadFileManager('');
  wbInputEl.focus();
}

function setTerminalOutput(text) {
  wbTermEl.textContent = text + '\n';
  const cursor = document.createElement('span');
  cursor.className = 'wb-cursor';
  wbTermEl.appendChild(cursor);
  wbTermEl.scrollTop = wbTermEl.scrollHeight;
}

function renderGrid() {
  gridEl.innerHTML = '';
  for (const m of MANIFESTS) {
    const isActive = m.manifest_id === ACTIVE_ID;
    const hasLive = SESSIONS.some(s => s.manifest_id === m.manifest_id);
    const slot = document.createElement('div');
    slot.className = 'repo-slot' + (isActive ? ' active' : '');
    slot.tabIndex = 0;
    slot.setAttribute('role', 'option');
    slot.setAttribute('aria-selected', isActive ? 'true' : 'false');
    slot.innerHTML = `
      <div class="repo-id">${m.manifest_id}</div>
      <div class="capsule-row">
        <span class="capsule">${m.adapter}</span>
        <span class="capsule">${m.supported_oses.join('/')}</span>
        <span class="capsule">$${Number(m.budget_cap_usd).toFixed(2)}</span>
      </div>
      <div class="repo-meta-line">SHA ${m.commit_sha.slice(0, 12)} · ${hasLive ? 'LIVE SESSION' : (ACKS.has(m.manifest_id) ? 'ACKED' : 'PRE-FLIGHT LOCKED')}</div>
    `;
    slot.addEventListener('click', () => selectManifest(m.manifest_id));
    slot.addEventListener('keydown', ev => { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); selectManifest(m.manifest_id); } });
    gridEl.appendChild(slot);
  }
}

function selectManifest(id) {
  ACTIVE_ID = id;
  const m = MANIFESTS.find(x => x.manifest_id === id);
  if (!m) return;
  renderGrid();
  activeIndEl.textContent = id;
  inspTitleEl.textContent = m.manifest_id;
  kvBodyEl.innerHTML = `
    <tr><td>Adapter</td><td>${m.adapter}</td></tr>
    <tr><td>Commit SHA</td><td>${m.commit_sha}</td></tr>
    <tr><td>OS Matrix</td><td>${m.supported_oses.join(', ')}</td></tr>
    <tr><td>Egress Allow</td><td>${(m.declared_egress_domains || []).join(', ') || 'none'}</td></tr>
    <tr><td>Env Keys</td><td>${(m.required_env_keys || []).join(', ') || 'none'}</td></tr>
    <tr><td>Preflight Bins</td><td>${(m.preflight_binaries || []).join(', ') || 'none'}</td></tr>
    <tr><td>Budget Cap</td><td>$${Number(m.budget_cap_usd).toFixed(2)} USD</td></tr>
  `;
  runBtnEl.disabled = false;
  tryBtnEl.disabled = false;

  const live = SESSIONS.find(s => s.manifest_id === id);
  if (live) {
    showWorkbenchMode(live, `[LIVE SANDBOX READY] ${live.manifest_id} (${live.adapter})\nWork dir: ${live.work_dir}`);
  } else {
    showPreflightMode();
    consoleEl.className = 'console-well';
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
  runBtnEl.disabled = true; tryBtnEl.disabled = true;
  consoleEl.className = 'console-well';
  consoleEl.textContent = `[VERIFY] Provisioning isolated sandbox & egress proxy for ${targetId}...`;
  try {
    await ackActive(targetId);
    const res = await fetch('/api/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ manifest_id: targetId })
    });
    const d = await res.json();
    const r = d.rubric || {};
    consoleEl.className = 'console-well ' + (d.verdict || '');
    consoleEl.textContent =
      `VERDICT         : ${d.verdict}   |   GRADE: ${r.grade || '?'} (${r.total ?? 0}/100)\n` +
      `RUBRIC          : Setup ${r.setup_friction}/25 · OS ${r.cross_platform_parity}/20 · Egress ${r.egress_hygiene}/25 · Cost ${r.cost_transparency}/15 · Teardown ${r.clean_teardown}/15\n` +
      `COLD SETUP      : ${d.cold_setup_ms} ms   |   TEARDOWN CLEAN: ${d.teardown_diff_clean}\n` +
      `OBSERVED EGRESS : ${(d.observed_egress_domains || []).join(', ') || 'none'}\n` +
      `VIOLATIONS      : ${(d.egress_violations || []).join(', ') || 'none'}\n` +
      `SUMMARY         : ${d.summary}`;
  } catch (e) {
    consoleEl.className = 'console-well FAIL_INSTALL';
    consoleEl.textContent = 'Verify error: ' + e;
  } finally {
    runBtnEl.disabled = false; tryBtnEl.disabled = false;
  }
});

tryBtnEl.addEventListener('click', async () => {
  if (!ACTIVE_ID) return;
  const targetId = ACTIVE_ID;
  runBtnEl.disabled = true; tryBtnEl.disabled = true;
  consoleEl.className = 'console-well';
  consoleEl.textContent = `[TRY] Provisioning live isolated workbench for ${targetId}...`;
  try {
    await ackActive(targetId);
    const res = await fetch('/api/try/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ manifest_id: targetId })
    });
    if (!res.ok) {
      const msg = await res.text();
      consoleEl.className = 'console-well FAIL_PREFLIGHT';
      consoleEl.textContent = msg;
    } else {
      const info = await res.json();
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
    consoleEl.className = 'console-well FAIL_INSTALL';
    consoleEl.textContent = 'Try error: ' + e;
  } finally {
    runBtnEl.disabled = false; tryBtnEl.disabled = false;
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
  setTerminalOutput(`/${FM_CWD} $ ${cmd}\n[executing inside isolated sandbox...]`);
  try {
    const res = await fetch('/api/try/exec', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ session_id: ACTIVE_SESSION.session_id, command: cmd, cwd: FM_CWD })
    });
    if (!res.ok) {
      setTerminalOutput('[ERROR]\n' + await res.text());
    } else {
      const d = await res.json();
      setTerminalOutput(
        `/${d.cwd_rel || ''} $ ${d.command}   (exit ${d.exit_code})\n` +
        `[egress: ${(d.observed_egress_domains || []).join(', ') || 'none'} | violations: ${(d.egress_violations || []).length}]\n\n` +
        `${d.stdout}${d.stderr ? '\n[stderr]\n' + d.stderr : ''}`
      );
      await loadFileManager(FM_CWD);
    }
  } finally {
    wbRunBtn.disabled = false;
  }
}

wbRunBtn.addEventListener('click', runWorkbenchCmd);
wbInputEl.addEventListener('keydown', e => { if (e.key === 'Enter') runWorkbenchCmd(); });

fmInstallBtn.addEventListener('click', async () => {
  if (!ACTIVE_SESSION) return;
  fmInstallBtn.disabled = true;
  setTerminalOutput('[INSTALL DEPS] Running detected recipe inside isolated sandbox + proxy...');
  try {
    const res = await fetch('/api/try/install', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ session_id: ACTIVE_SESSION.session_id })
    });
    if (!res.ok) {
      setTerminalOutput('[INSTALL DEPS]\n' + await res.text());
    } else {
      const d = await res.json();
      setTerminalOutput(
        `[INSTALL DEPS] $ ${d.command}   (exit ${d.exit_code})\n` +
        `[egress: ${(d.observed_egress_domains || []).join(', ') || 'none'} | violations: ${(d.egress_violations || []).length}]\n\n` +
        `${d.stdout}${d.stderr ? '\n[stderr]\n' + d.stderr : ''}`
      );
      await loadFileManager(FM_CWD);
    }
  } finally {
    fmInstallBtn.disabled = false;
  }
});
fmUpBtn.addEventListener('click', () => {
  if (FM_PARENT !== null && FM_PARENT !== undefined) loadFileManager(FM_PARENT);
});
fmRefreshBtn.addEventListener('click', () => loadFileManager(FM_CWD));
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

wbTermBtn.addEventListener('click', async () => {
  if (!ACTIVE_SESSION) return;
  const res = await fetch('/api/try/open-terminal', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ session_id: ACTIVE_SESSION.session_id })
  });
  if (!res.ok) {
    setTerminalOutput('[DESKTOP TERMINAL]\n' + await res.text());
  } else {
    const d = await res.json();
    setTerminalOutput(`[DESKTOP TERMINAL] ${d.message}`);
  }
});

wbCopyBtn.addEventListener('click', async () => {
  if (!ACTIVE_SESSION) return;
  try {
    await navigator.clipboard.writeText(ACTIVE_SESSION.isolated_shell_cmd);
    wbCopyBtn.textContent = 'COPIED';
    setTimeout(() => { wbCopyBtn.textContent = 'COPY SHELL CMD'; }, 1500);
  } catch (e) {}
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
    const rep = await res.json();
    ACTIVE_SESSION = null;
    await refreshSessions();
    showPreflightMode();
    consoleEl.className = 'console-well ' + (rep.teardown_diff_clean ? 'PASS' : 'FAIL_TEARDOWN');
    consoleEl.textContent =
      `[SESSION DESTROYED: ${rep.manifest_id}]\n` +
      `TEARDOWN CLEAN  : ${rep.teardown_diff_clean}\n` +
      `OBSERVED EGRESS : ${(rep.observed_egress_domains || []).join(', ') || 'none'}\n` +
      `VIOLATIONS      : ${(rep.egress_violations || []).join(', ') || 'none'}`;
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
  SESSIONS = await fetch('/api/sessions').then(r => r.json());
  sessionCountEl.textContent = String(SESSIONS.length);
  renderGrid();
}

gcBtnEl.addEventListener('click', async () => {
  gcBtnEl.disabled = true;
  try {
    const res = await fetch('/api/gc', { method: 'POST' });
    const data = await res.json();
    showPreflightMode();
    consoleEl.className = 'console-well PASS';
    consoleEl.textContent =
      `[GC ORPHANS COMPLETE]\n` +
      `Journals swept  : ${data.journals_swept}\n` +
      `PIDs terminated : ${data.pids_terminated}\n` +
      `Dirs removed    : ${data.dirs_removed}`;
  } finally { gcBtnEl.disabled = false; }
});

async function init() {
  const [manifests, ackRes] = await Promise.all([
    fetch('/api/manifests').then(r => r.json()),
    fetch('/api/acknowledgements').then(r => r.json()),
  ]);
  MANIFESTS = manifests;
  ACKS = new Set(ackRes.acknowledged || []);
  countEl.textContent = String(MANIFESTS.length);
  await refreshSessions();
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
}
