//! repoforge-ui: localhost 127.0.0.1 Axum web UI bound strictly to repoforge-core.

use axum::extract::State;
use axum::response::Html;
use axum::routing::{get, post};
use axum::{Json, Router};
use repoforge_core::manifest::PreflightDisclosure;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

pub const UI_VERSION: &str = repoforge_core::CRATE_VERSION;

#[derive(Clone)]
pub struct UiState {
    pub disclosures: Arc<Vec<PreflightDisclosure>>,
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

impl UiState {
    pub fn load(disclosures: Vec<PreflightDisclosure>, state_dir: PathBuf) -> Self {
        let ack_file = state_dir.join("ui_acks.json");
        let existing: BTreeSet<String> = fs::read_to_string(&ack_file)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        Self {
            disclosures: Arc::new(disclosures),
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
        .with_state(state)
}

async fn index_html() -> Html<&'static str> {
    Html(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <title>repoforge · Local Verification UI</title>\
         <style>body{background:#09090b;color:#f4f4f5;font-family:ui-monospace,monospace;padding:24px}\
         h1{color:#67e8f9}</style></head>\
         <body><h1>repoforge Local UI</h1>\
         <p>Pre-flight permission &amp; budget disclosure required before sandbox execution.</p>\
         <div id=\"app\"></div></body></html>",
    )
}

async fn list_manifests(State(state): State<UiState>) -> Json<Vec<PreflightDisclosure>> {
    Json((*state.disclosures).clone())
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

    /// GUP-C03 real HTTP-origin reload persistence test (no file:// mock).
    #[tokio::test]
    async fn ui_persists_preflight_acknowledgement_across_http_origin_reload() {
        let tmp = tempdir().unwrap();
        let state_dir = tmp.path().to_path_buf();

        // Server #1: accept POST /api/acknowledge over real HTTP on 127.0.0.1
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

        // Server #2 (fresh process/reload): GET /api/acknowledgements must still return usestrix/strix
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
