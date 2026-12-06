//! repoforge-ui: localhost 127.0.0.1 Axum web UI bound strictly to repoforge-core & repoforge-adapters.
//! Aesthetic: Debossed Cyber-Industrial UI (brushed dark metal plating, recessed #15FFFF filament glow,
//! cold charcoal-gray inactive state, chamfered corners, embedded 4ndr0666 Ψ glyph).

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Html;
use axum::routing::{get, post};
use axum::{Json, Router};
use repoforge_adapters::execute_manifest;
use repoforge_adapters::recipes::{DestroyReport, ExecOutput, LiveTrySession, TrySessionInfo};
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
    pub sessions: Arc<Mutex<BTreeMap<String, LiveTrySession>>>,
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
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ReadFileRequest {
    pub session_id: String,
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
            sessions: Arc::new(Mutex::new(BTreeMap::new())),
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
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" fill="none"><rect width="128" height="128" rx="18" fill="#070a0e"/><path d="M 64,12 A 52,52 0 1 1 63.9,12 Z" stroke="#15FFFF" stroke-dasharray="21.78 21.78" stroke-width="3"/><path d="M64 30 L91.3 47 L91.3 81 L64 98 L36.7 81 L36.7 47 Z" stroke="#15FFFF" stroke-width="3.5"/><text x="64" y="69" text-anchor="middle" dominant-baseline="middle" fill="#15FFFF" font-size="56" font-weight="700" font-family="Georgia,serif">Ψ</text></svg>"##,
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
    let guard = state.sessions.lock().expect("sessions lock");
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
        .expect("sessions lock")
        .insert(info.session_id.clone(), session);
    Ok(Json(info))
}

async fn post_try_exec(
    State(state): State<UiState>,
    Json(req): Json<ExecRequest>,
) -> Result<Json<ExecOutput>, (StatusCode, String)> {
    let mut guard = state.sessions.lock().expect("sessions lock");
    let Some(session) = guard.get_mut(&req.session_id) else {
        return Err((
            StatusCode::NOT_FOUND,
            format!("session '{}' not found", req.session_id),
        ));
    };
    session
        .exec_command(&req.command)
        .map(Json)
        .map_err(|e| (StatusCode::BAD_REQUEST, e))
}

async fn post_try_file(
    State(state): State<UiState>,
    Json(req): Json<ReadFileRequest>,
) -> Result<Json<ReadFileResponse>, (StatusCode, String)> {
    let guard = state.sessions.lock().expect("sessions lock");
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
    let guard = state.sessions.lock().expect("sessions lock");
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
    let session = state
        .sessions
        .lock()
        .expect("sessions lock")
        .remove(&req.session_id);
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
<title>REPOFORGE · Debossed Cyber-Industrial Verification Plate</title>
<link rel="icon" type="image/svg+xml" href="/favicon.ico">
<style>
  :root {
    --plate-bg: #0b0f14;
    --trench-bg: #070a0e;
    --trench-cold: #0c1015;
    --cut-glint: rgba(180, 210, 225, 0.09);
    --cut-shadow: rgba(0, 0, 0, 0.88);
    --accent-cyan: #15FFFF;
    --cyan-edge: rgba(21, 255, 255, 0.55);
    --cold-border: #232a32;
    --cold-text: #59636e;
    --cold-muted: #3c444d;
    --alert-red: #ff0055;
    --ok-green: #22e5a8;
    --warn-amber: #e5a922;
    --font-mono: "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    --font-display: "Orbitron", "JetBrains Mono", sans-serif;
  }

  * {
    box-sizing: border-box;
    transition: color 150ms ease-in-out, border-color 150ms ease-in-out,
                background-color 150ms ease-in-out, box-shadow 150ms ease-in-out,
                opacity 150ms ease-in-out;
  }

  html, body {
    margin: 0;
    min-height: 100vh;
    background-color: var(--plate-bg);
    background-image:
      repeating-linear-gradient(
        0deg,
        rgba(255,255,255,0.012) 0px,
        rgba(255,255,255,0.012) 1px,
        transparent 1px,
        transparent 3px
      ),
      linear-gradient(90deg, rgba(21,255,255,0.025) 1px, transparent 1px),
      linear-gradient(0deg, rgba(21,255,255,0.025) 1px, transparent 1px),
      radial-gradient(circle at 50% 0%, #141c25 0%, #090c10 75%);
    background-size: 100% 3px, 48px 48px, 48px 48px, 100% 100%;
    color: var(--cold-text);
    font-family: var(--font-mono);
    font-size: 13px;
    line-height: 1.5;
  }

  .chassis { max-width: 1280px; margin: 0 auto; padding: 20px 24px 36px; }

  .header-plate {
    display: flex; align-items: center; justify-content: space-between; gap: 16px;
    padding: 14px 20px; margin-bottom: 20px;
    background: var(--trench-bg); border: 1px solid var(--cold-border);
    box-shadow: inset 0 2px 6px var(--cut-shadow), inset 0 -1px 0 var(--cut-glint);
    clip-path: polygon(0 0, calc(100% - 14px) 0, 100% 14px, 100% 100%, 14px 100%, 0 calc(100% - 14px));
  }

  .brand { display: flex; align-items: center; gap: 14px; }

  .glyph-well {
    width: 48px; height: 48px; display: grid; place-items: center;
    background: #05080b; border: 1px solid rgba(21, 255, 255, 0.35);
    box-shadow: inset 0 2px 8px rgba(0, 0, 0, 0.95), inset 0 0 12px rgba(21, 255, 255, 0.18);
    clip-path: polygon(0 0, calc(100% - 8px) 0, 100% 8px, 100% 100%, 8px 100%, 0 calc(100% - 8px));
  }

  .glyph-svg { width: 38px; height: 38px; filter: drop-shadow(0 0 3px rgba(21, 255, 255, 0.55)); }
  .glyph-ring-1 { transform-origin: 64px 64px; animation: slow-spin 28s linear infinite; }
  .glyph-ring-2 { transform-origin: 64px 64px; animation: slow-spin 18s linear infinite reverse; }
  @keyframes slow-spin { from { transform: rotate(0deg); } to { transform: rotate(360deg); } }

  .brand-title {
    font-family: var(--font-display); font-size: 18px; font-weight: 700;
    letter-spacing: 0.18em; color: var(--accent-cyan);
    text-shadow: 0 0 6px rgba(21, 255, 255, 0.35); margin: 0;
  }
  .brand-sub { font-size: 11px; letter-spacing: 0.08em; color: var(--cold-text); margin-top: 2px; }
  .header-actions { display: flex; align-items: center; gap: 10px; }

  .telemetry-chip {
    padding: 5px 10px; background: var(--trench-cold); border: 1px solid var(--cold-border);
    box-shadow: inset 0 1px 4px var(--cut-shadow); font-size: 11px; color: var(--cold-text);
  }
  .telemetry-chip strong { color: var(--accent-cyan); font-weight: 600; }

  .workstation { display: grid; grid-template-columns: 1.05fr 0.95fr; gap: 18px; align-items: start; }
  @media (max-width: 960px) { .workstation { grid-template-columns: 1fr; } }

  .panel-label {
    font-size: 11px; letter-spacing: 0.22em; text-transform: uppercase;
    color: var(--cold-muted); margin: 0 0 10px 2px; display: flex; justify-content: space-between;
  }

  .repo-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(255px, 1fr)); gap: 10px; }

  .repo-slot {
    position: relative; cursor: pointer; padding: 12px 14px;
    background: var(--trench-cold); border: 1px solid var(--cold-border);
    box-shadow: inset 0 2px 6px rgba(0, 0, 0, 0.9), inset 0 -1px 0 rgba(255, 255, 255, 0.035);
    clip-path: polygon(0 0, calc(100% - 10px) 0, 100% 10px, 100% 100%, 10px 100%, 0 calc(100% - 10px));
    color: var(--cold-text); user-select: none;
  }
  .repo-slot::before { content: ""; position: absolute; top: 0; left: 0; right: 10px; height: 1px; background: #1b222a; }
  .repo-slot:hover { border-color: #36424f; color: #828f9c; }

  .repo-slot.active {
    background: #060b10; border-color: var(--cyan-edge);
    box-shadow: inset 0 2px 10px rgba(0, 0, 0, 0.95), inset 0 0 14px rgba(21, 255, 255, 0.16), inset 0 1px 0 rgba(21, 255, 255, 0.45);
    color: #b7d7de;
  }
  .repo-slot.active::before { background: var(--accent-cyan); box-shadow: 0 0 6px var(--accent-cyan); }

  .repo-id { font-size: 13px; font-weight: 700; color: #6a7581; margin-bottom: 6px; word-break: break-word; }
  .repo-slot.active .repo-id { color: var(--accent-cyan); text-shadow: 0 0 5px rgba(21, 255, 255, 0.4); }

  .capsule-row { display: flex; flex-wrap: wrap; gap: 5px; margin-bottom: 6px; }
  .capsule {
    font-size: 10px; letter-spacing: 0.06em; text-transform: uppercase; padding: 2px 6px;
    background: #080b0f; border: 1px solid #1d242c; color: #4f5963;
    clip-path: polygon(0 0, calc(100% - 4px) 0, 100% 4px, 100% 100%, 4px 100%, 0 calc(100% - 4px));
  }
  .repo-slot.active .capsule { border-color: rgba(21, 255, 255, 0.32); color: #8fe8ee; box-shadow: inset 0 0 6px rgba(21, 255, 255, 0.12); }

  .repo-meta-line { font-size: 11px; color: #414a54; }
  .repo-slot.active .repo-meta-line { color: #7ea3ac; }

  .inspector-plate {
    position: sticky; top: 18px; padding: 18px;
    background: var(--trench-bg); border: 1px solid var(--cold-border);
    box-shadow: inset 0 3px 10px rgba(0, 0, 0, 0.95), inset 0 -1px 0 var(--cut-glint);
    clip-path: polygon(0 0, calc(100% - 14px) 0, 100% 14px, 100% 100%, 14px 100%, 0 calc(100% - 14px));
  }
  .inspector-plate.energized {
    border-color: rgba(21, 255, 255, 0.35);
    box-shadow: inset 0 3px 12px rgba(0, 0, 0, 0.95), inset 0 0 18px rgba(21, 255, 255, 0.08);
  }

  .insp-title { font-family: var(--font-display); font-size: 15px; font-weight: 700; letter-spacing: 0.1em; color: var(--accent-cyan); margin: 0 0 12px; }

  .kv-table { width: 100%; border-collapse: collapse; margin-bottom: 14px; font-size: 12px; }
  .kv-table tr { border-bottom: 1px solid rgba(255, 255, 255, 0.04); }
  .kv-table td { padding: 5px 4px; vertical-align: top; }
  .kv-table td:first-child { color: #525d68; text-transform: uppercase; font-size: 10px; letter-spacing: 0.12em; width: 125px; }
  .kv-table td:last-child { color: #b7c4ce; word-break: break-all; }

  .action-pair { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }

  .btn-chamfer {
    display: inline-flex; align-items: center; justify-content: center; gap: 8px;
    padding: 10px 14px; background: rgba(8, 22, 29, 0.85); color: var(--accent-cyan);
    font-family: var(--font-mono); font-size: 11px; font-weight: 700; letter-spacing: 0.12em;
    text-transform: uppercase; border: 1px solid var(--accent-cyan);
    box-shadow: inset 0 2px 8px rgba(0, 0, 0, 0.85), inset 0 0 12px rgba(21, 255, 255, 0.18);
    clip-path: polygon(0 0, calc(100% - 10px) 0, 100% 10px, 100% 100%, 10px 100%, 0 calc(100% - 10px));
    cursor: pointer; width: 100%;
  }
  .btn-chamfer:hover:not(:disabled) {
    background: rgba(21, 255, 255, 0.14);
    box-shadow: inset 0 0 18px rgba(21, 255, 255, 0.34), inset 0 1px 0 rgba(21, 255, 255, 0.8);
    color: #e6ffff;
  }
  .btn-chamfer:disabled { opacity: 0.38; cursor: not-allowed; }

  .btn-try {
    border-color: rgba(34, 229, 168, 0.7); color: var(--ok-green);
    background: rgba(6, 24, 19, 0.85);
    box-shadow: inset 0 2px 8px rgba(0, 0, 0, 0.85), inset 0 0 10px rgba(34, 229, 168, 0.15);
  }
  .btn-try:hover:not(:disabled) { background: rgba(34, 229, 168, 0.16); color: #eafff7; }

  .btn-sm { width: auto; padding: 6px 10px; font-size: 10px; letter-spacing: 0.1em; }

  .btn-destructive {
    width: auto; padding: 6px 12px; font-size: 11px;
    background: rgba(24, 6, 14, 0.85); color: var(--alert-red);
    border-color: rgba(255, 0, 85, 0.65);
    box-shadow: inset 0 2px 6px rgba(0, 0, 0, 0.9), inset 0 0 8px rgba(255, 0, 85, 0.14);
  }
  .btn-destructive:hover:not(:disabled) { background: rgba(255, 0, 85, 0.18); color: #ffffff; }

  .console-well {
    margin-top: 14px; padding: 12px 14px; background: #04070a;
    border: 1px solid #1a2129; box-shadow: inset 0 3px 10px rgba(0, 0, 0, 0.95);
    font-size: 12px; white-space: pre-wrap; color: #7c8996; min-height: 115px;
    max-height: 300px; overflow-y: auto;
  }
  .console-well.PASS { border-color: rgba(34, 229, 168, 0.5); color: var(--ok-green); }
  .console-well.UNSUPPORTED_OS, .console-well.FAIL_PREFLIGHT { border-color: rgba(229, 169, 34, 0.5); color: var(--warn-amber); }
  .console-well.FAIL_INSTALL, .console-well.FAIL_SMOKE_PROBE, .console-well.FAIL_TEARDOWN,
  .console-well.EGRESS_VIOLATION, .console-well.BUDGET_EXCEEDED { border-color: rgba(255, 0, 85, 0.55); color: var(--alert-red); }

  .sessions-box { margin-top: 16px; border-top: 1px solid #1a2129; padding-top: 12px; }
  .session-item {
    padding: 12px; margin-top: 8px; background: #05090d; border: 1px solid rgba(34, 229, 168, 0.4);
    box-shadow: inset 0 2px 8px rgba(0, 0, 0, 0.95), inset 0 0 12px rgba(34, 229, 168, 0.08);
    font-size: 11px; color: #b7d7de;
  }
  .file-chips { display: flex; flex-wrap: wrap; gap: 5px; margin: 8px 0; }
  .file-chip {
    background: #081118; border: 1px solid #1d323d; color: #8fe8ee;
    padding: 3px 7px; font-size: 10px; cursor: pointer; font-family: var(--font-mono);
  }
  .file-chip:hover { border-color: var(--accent-cyan); color: #ffffff; }
  .shell-row { display: flex; gap: 6px; margin: 8px 0; }
  .shell-input {
    flex: 1; background: #020406; border: 1px solid #1f2e38; color: var(--accent-cyan);
    padding: 7px 10px; font-family: var(--font-mono); font-size: 11px; outline: none;
  }
  .shell-input:focus { border-color: var(--accent-cyan); box-shadow: inset 0 0 8px rgba(21, 255, 255, 0.16); }
  .session-actions { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 8px; }
</style>
</head>
<body>
  <div class="chassis">
    <header class="header-plate">
      <div class="brand">
        <div class="glyph-well" aria-hidden="true">
          <svg viewBox="0 0 128 128" xmlns="http://www.w3.org/2000/svg" class="glyph-svg" fill="none" stroke="var(--accent-cyan)" stroke-width="3" stroke-linecap="round" stroke-linejoin="round">
            <path class="glyph-ring-1" d="M 64,12 A 52,52 0 1 1 63.9,12 Z" stroke-dasharray="21.78 21.78" stroke-width="2" />
            <path class="glyph-ring-2" d="M 64,20 A 44,44 0 1 1 63.9,20 Z" stroke-dasharray="10 10" stroke-width="1.5" opacity="0.7" />
            <path class="glyph-hex" d="M64 30 L91.3 47 L91.3 81 L64 98 L36.7 81 L36.7 47 Z" />
            <text x="64" y="67" text-anchor="middle" dominant-baseline="middle" fill="var(--accent-cyan)" stroke="none" font-size="56" font-weight="700" font-family="Georgia, serif">Ψ</text>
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
        <button id="gc-btn" class="btn-chamfer btn-destructive" type="button">GC ORPHANS</button>
      </div>
    </header>

    <div class="workstation">
      <section>
        <div class="panel-label">
          <span>01 // PINNED REPOSITORY SLOTS (SELECT ONE TO ENERGIZE)</span>
          <span id="active-indicator">IDLE</span>
        </div>
        <div id="repo-grid" class="repo-grid">Loading manifests...</div>
      </section>

      <aside id="inspector" class="inspector-plate">
        <div class="panel-label"><span>02 // PRE-FLIGHT DISCLOSURE, TRY &amp; EVIDENCE CONSOLE</span></div>
        <h2 id="insp-title" class="insp-title">SELECT A REPOSITORY SLOT</h2>
        <table class="kv-table" id="kv-table">
          <tbody>
            <tr><td>Status</td><td>All slots cold. Click any debossed slot to inspect permissions, run a 5-dimension Scorecard Verify, or launch an interactive Sandbox Try Workbench.</td></tr>
          </tbody>
        </table>
        <div class="action-pair">
          <button id="run-btn" class="btn-chamfer" type="button" disabled>VERIFY (SCORECARD)</button>
          <button id="try-btn" class="btn-chamfer btn-try" type="button" disabled>START TRY SESSION</button>
        </div>
        <div id="console-well" class="console-well">Awaiting operator target selection...</div>
        <div class="sessions-box">
          <div class="panel-label"><span>03 // LIVE SANDBOX WORKBENCH (INTERACTIVE TRY SESSIONS)</span></div>
          <div id="sessions-list" style="font-size:11px;color:#414a54;">No active Try sessions. Click START TRY SESSION above to launch an interactive sandbox.</div>
        </div>
      </aside>
    </div>
  </div>

<script>
let MANIFESTS = [];
let ACKS = new Set();
let ACTIVE_ID = null;

const gridEl = document.getElementById('repo-grid');
const countEl = document.getElementById('manifest-count');
const sessionCountEl = document.getElementById('session-count');
const activeIndEl = document.getElementById('active-indicator');
const inspEl = document.getElementById('inspector');
const inspTitleEl = document.getElementById('insp-title');
const kvBodyEl = document.querySelector('#kv-table tbody');
const runBtnEl = document.getElementById('run-btn');
const tryBtnEl = document.getElementById('try-btn');
const consoleEl = document.getElementById('console-well');
const sessionsListEl = document.getElementById('sessions-list');
const gcBtnEl = document.getElementById('gc-btn');

function renderGrid() {
  gridEl.innerHTML = '';
  for (const m of MANIFESTS) {
    const isActive = m.manifest_id === ACTIVE_ID;
    const slot = document.createElement('div');
    slot.className = 'repo-slot' + (isActive ? ' active' : '');
    slot.innerHTML = `
      <div class="repo-id">${m.manifest_id}</div>
      <div class="capsule-row">
        <span class="capsule">${m.adapter}</span>
        <span class="capsule">${m.supported_oses.join('/')}</span>
        <span class="capsule">$${Number(m.budget_cap_usd).toFixed(2)}</span>
      </div>
      <div class="repo-meta-line">SHA ${m.commit_sha.slice(0, 12)} · ${ACKS.has(m.manifest_id) ? 'ACKED' : 'PRE-FLIGHT LOCKED'}</div>
    `;
    slot.addEventListener('click', () => selectManifest(m.manifest_id));
    gridEl.appendChild(slot);
  }
}

function selectManifest(id) {
  ACTIVE_ID = id;
  const m = MANIFESTS.find(x => x.manifest_id === id);
  if (!m) return;
  renderGrid();
  activeIndEl.textContent = id;
  inspEl.classList.add('energized');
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
  consoleEl.className = 'console-well';
  consoleEl.textContent = 'Ready. Choose VERIFY (automated scorecard + teardown) or START TRY SESSION (launches live interactive sandbox workbench below).';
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
      consoleEl.className = 'console-well PASS';
      consoleEl.textContent =
        `[TRY WORKBENCH LAUNCHED]\n` +
        `TARGET    : ${info.manifest_id} (${info.adapter})\n` +
        `FILES     : ${(info.top_level_files || []).length} top-level entries ready in sandbox\n` +
        `Use the interactive shell or file chips below, or click OPEN TERMINAL to pop a native desktop terminal.`;
      await refreshSessions();
    }
  } catch (e) {
    consoleEl.className = 'console-well FAIL_INSTALL';
    consoleEl.textContent = 'Try error: ' + e;
  } finally {
    runBtnEl.disabled = false; tryBtnEl.disabled = false;
  }
});

async function refreshSessions() {
  const list = await fetch('/api/sessions').then(r => r.json());
  sessionCountEl.textContent = String(list.length);
  if (!list.length) {
    sessionsListEl.textContent = 'No active Try sessions. Click START TRY SESSION above to launch an interactive sandbox.';
    return;
  }
  sessionsListEl.innerHTML = '';
  for (const s of list) {
    const div = document.createElement('div');
    div.className = 'session-item';
    const filesHtml = (s.top_level_files || [])
      .slice(0, 18)
      .map(f => `<button type="button" class="file-chip" data-file="${f}">${f}</button>`)
      .join('');
    div.innerHTML = `
      <div><strong>${s.manifest_id}</strong> (${s.adapter}) · Egress Proxy: <code>${s.proxy_url}</code></div>
      <div class="file-chips">${filesHtml || '<span style="color:#525d68">(empty work dir)</span>'}</div>
      <div class="shell-row">
        <input type="text" class="shell-input" placeholder="Run command inside isolated sandbox (e.g. ls -la, git status, cat README.md)" value="ls -la" />
        <button type="button" class="btn-chamfer btn-sm exec-btn">RUN</button>
      </div>
      <div class="session-actions">
        <button type="button" class="btn-chamfer btn-try btn-sm term-btn">OPEN TERMINAL</button>
        <button type="button" class="btn-chamfer btn-sm copy-cmd-btn">COPY SHELL CMD</button>
        <button type="button" class="btn-chamfer btn-destructive destroy-btn">DESTROY SESSION</button>
      </div>
    `;

    // Clickable sandbox file viewer
    div.querySelectorAll('.file-chip').forEach(chip => {
      chip.addEventListener('click', async () => {
        const rel = chip.getAttribute('data-file');
        consoleEl.className = 'console-well';
        consoleEl.textContent = `[READING ${rel}]...`;
        const res = await fetch('/api/try/file', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ session_id: s.session_id, path: rel })
        });
        if (!res.ok) {
          consoleEl.className = 'console-well FAIL_INSTALL';
          consoleEl.textContent = await res.text();
        } else {
          const d = await res.json();
          consoleEl.className = 'console-well PASS';
          consoleEl.textContent = `=== ${s.manifest_id} :: ${d.path} ===\n\n${d.content}`;
        }
      });
    });

    // Interactive in-sandbox command execution
    const input = div.querySelector('.shell-input');
    const runCmd = async () => {
      const cmd = input.value.trim();
      if (!cmd) return;
      consoleEl.className = 'console-well';
      consoleEl.textContent = `$ ${cmd}\n[executing inside isolated sandbox...]`;
      const res = await fetch('/api/try/exec', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ session_id: s.session_id, command: cmd })
      });
      if (!res.ok) {
        consoleEl.className = 'console-well FAIL_INSTALL';
        consoleEl.textContent = await res.text();
      } else {
        const d = await res.json();
        consoleEl.className = 'console-well ' + (d.exit_code === 0 ? 'PASS' : 'FAIL_SMOKE_PROBE');
        consoleEl.textContent =
          `$ ${d.command}   (exit ${d.exit_code})\n` +
          `[egress: ${(d.observed_egress_domains || []).join(', ') || 'none'} | violations: ${(d.egress_violations || []).length}]\n\n` +
          `${d.stdout}${d.stderr ? '\n[stderr]\n' + d.stderr : ''}`;
      }
    };
    div.querySelector('.exec-btn').addEventListener('click', runCmd);
    input.addEventListener('keydown', e => { if (e.key === 'Enter') runCmd(); });

    // Launch native desktop terminal emulator on host
    div.querySelector('.term-btn').addEventListener('click', async () => {
      const res = await fetch('/api/try/open-terminal', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ session_id: s.session_id })
      });
      if (!res.ok) {
        consoleEl.className = 'console-well FAIL_PREFLIGHT';
        consoleEl.textContent = await res.text();
      } else {
        const d = await res.json();
        consoleEl.className = 'console-well PASS';
        consoleEl.textContent = `[DESKTOP TERMINAL] ${d.message}`;
      }
    });

    // Copy isolated shell command
    const copyBtn = div.querySelector('.copy-cmd-btn');
    copyBtn.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(s.isolated_shell_cmd);
        copyBtn.textContent = 'COPIED';
        setTimeout(() => { copyBtn.textContent = 'COPY SHELL CMD'; }, 1500);
      } catch (e) {}
    });

    // Destroy session cleanly
    div.querySelector('.destroy-btn').addEventListener('click', async () => {
      const res = await fetch('/api/try/stop', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ session_id: s.session_id })
      });
      const rep = await res.json();
      consoleEl.className = 'console-well ' + (rep.teardown_diff_clean ? 'PASS' : 'FAIL_TEARDOWN');
      consoleEl.textContent =
        `[SESSION DESTROYED: ${rep.manifest_id}]\n` +
        `TEARDOWN CLEAN  : ${rep.teardown_diff_clean}\n` +
        `OBSERVED EGRESS : ${(rep.observed_egress_domains || []).join(', ') || 'none'}\n` +
        `VIOLATIONS      : ${(rep.egress_violations || []).join(', ') || 'none'}`;
      await refreshSessions();
    });

    sessionsListEl.appendChild(div);
  }
}

gcBtnEl.addEventListener('click', async () => {
  gcBtnEl.disabled = true;
  try {
    const res = await fetch('/api/gc', { method: 'POST' });
    const data = await res.json();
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
  renderGrid();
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
