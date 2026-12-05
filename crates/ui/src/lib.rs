//! repoforge-ui: localhost 127.0.0.1 Axum web UI bound strictly to repoforge-core & repoforge-adapters.

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Html;
use axum::routing::{get, post};
use axum::{Json, Router};
use repoforge_adapters::execute_manifest;
use repoforge_core::manifest::{PreflightDisclosure, RepoManifest};
use repoforge_core::scorecard::Scorecard;
use repoforge_core::verdict::HostOs;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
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
        .route("/api/manifests", get(list_manifests))
        .route("/api/acknowledgements", get(list_acks))
        .route("/api/acknowledge", post(post_ack))
        .route("/api/verify", post(post_verify))
        .with_state(state)
}

async fn index_html() -> Html<&'static str> {
    Html(INDEX_HTML)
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

const INDEX_HTML: &str = r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>repoforge · Ephemeral Sandbox &amp; Verification UI</title>
<style>
  :root { --bg:#09090b; --card:#111318; --border:#27272a; --cyan:#67e8f9; --green:#34d399; --amber:#fbbf24; --red:#f87171; --text:#f4f4f5; --muted:#a1a1aa; }
  * { box-sizing:border-box; }
  body { margin:0; background:var(--bg); color:var(--text); font-family:ui-monospace,SFMono-Regular,Menlo,monospace; padding:24px; max-width:1100px; margin:0 auto; }
  h1 { color:var(--cyan); margin:0 0 6px; font-size:22px; }
  p.sub { color:var(--muted); margin:0 0 20px; font-size:13px; }
  .grid { display:grid; grid-template-columns:repeat(auto-fill,minmax(320px,1fr)); gap:14px; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:6px; padding:14px; display:flex; flex-direction:column; gap:8px; }
  .title { color:var(--cyan); font-weight:700; font-size:14px; }
  .meta { color:var(--muted); font-size:12px; line-height:1.45; }
  .badges { display:flex; flex-wrap:wrap; gap:6px; }
  .badge { font-size:11px; padding:2px 7px; border-radius:3px; border:1px solid var(--border); color:#e4e4e7; }
  button { background:#0e7490; color:#fff; border:none; border-radius:4px; padding:8px 12px; cursor:pointer; font-family:inherit; font-size:12px; font-weight:700; }
  button:hover { background:#0891b2; }
  button:disabled { opacity:0.5; cursor:wait; }
  .result { margin-top:8px; padding:10px; border-radius:4px; background:#09090b; border:1px solid var(--border); font-size:12px; white-space:pre-wrap; }
  .PASS { border-color:var(--green); color:var(--green); }
  .UNSUPPORTED_OS, .FAIL_PREFLIGHT { border-color:var(--amber); color:var(--amber); }
  .FAIL_INSTALL, .FAIL_SMOKE_PROBE, .FAIL_TEARDOWN, .EGRESS_VIOLATION, .BUDGET_EXCEEDED { border-color:var(--red); color:var(--red); }
</style>
</head>
<body>
  <h1>repoforge · Ephemeral Sandbox &amp; Verification Dashboard</h1>
  <p class="sub">Localhost 127.0.0.1 UI backed directly by repoforge-core. Every run enforces env_clear(), isolated HOME/XDG, local egress/budget proxy, independent smoke probe, and deterministic teardown.</p>
  <div id="grid" class="grid">Loading manifests...</div>
<script>
async function load() {
  const [manifests, ackRes] = await Promise.all([
    fetch('/api/manifests').then(r => r.json()),
    fetch('/api/acknowledgements').then(r => r.json()),
  ]);
  const acks = new Set(ackRes.acknowledged || []);
  const grid = document.getElementById('grid');
  grid.innerHTML = '';
  for (const m of manifests) {
    const card = document.createElement('div');
    card.className = 'card';
    const isAck = acks.has(m.manifest_id);
    card.innerHTML = `
      <div class="title">${m.manifest_id}</div>
      <div class="badges">
        <span class="badge">${m.adapter}</span>
        <span class="badge">OS: ${m.supported_oses.join(', ')}</span>
        <span class="badge">cap: $${m.budget_cap_usd.toFixed(2)}</span>
      </div>
      <div class="meta">
        SHA: <code>${m.commit_sha.slice(0,12)}</code><br>
        Egress: ${m.declared_egress_domains.join(', ') || 'none'}<br>
        Env keys: ${m.required_env_keys.join(', ') || 'none'}<br>
        Prereqs: ${m.preflight_binaries.join(', ') || 'none'}
      </div>
      <button data-id="${m.manifest_id}">${isAck ? 'Run Verification' : 'Acknowledge Pre-Flight & Verify'}</button>
      <div class="result" style="display:none"></div>
    `;
    const btn = card.querySelector('button');
    const out = card.querySelector('.result');
    btn.addEventListener('click', async () => {
      btn.disabled = true;
      out.style.display = 'block';
      out.className = 'result';
      out.textContent = 'Running isolated sandbox verification...';
      try {
        await fetch('/api/acknowledge', {
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({manifest_id: m.manifest_id})
        });
        const res = await fetch('/api/verify', {
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({manifest_id: m.manifest_id})
        });
        const data = await res.json();
        out.className = 'result ' + (data.verdict || '');
        out.textContent =
          `VERDICT: ${data.verdict}\n` +
          `Setup: ${data.cold_setup_ms} ms | Teardown clean: ${data.teardown_diff_clean}\n` +
          `Observed egress: ${(data.observed_egress_domains || []).join(', ') || 'none'}\n` +
          `Spend: $${Number(data.measured_token_spend_usd || 0).toFixed(4)}\n` +
          `Summary: ${data.summary}`;
        btn.textContent = 'Re-run Verification';
      } catch (e) {
        out.textContent = 'Error: ' + e;
      } finally {
        btn.disabled = false;
      }
    });
    grid.appendChild(card);
  }
}
load();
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
