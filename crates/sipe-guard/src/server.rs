use crate::context_gate::ContextMessage;
use crate::envelope::EnvelopeError;
use crate::SipeGuardEngine;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

const MAX_GUARD_BODY_BYTES: usize = 64 * 1024;

#[derive(Debug, Deserialize)]
pub struct DiscoveryCheckRequest {
    pub path: String,
    pub content_type: String,
    #[serde(default)]
    pub body: Value,
}

#[derive(Debug, Deserialize)]
pub struct ManifestCheckRequest {
    pub raw_toml: String,
    pub sig_hex: String,
    pub expected_artifact_sha256: Option<String>,
    pub artifact_utf8: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ToolCallCheckRequest {
    pub tool_name: String,
    pub caller_origin: String,
    pub target_url: Option<String>,
    #[serde(default)]
    pub payload_json: String,
    #[serde(default)]
    pub carries_victim_token: bool,
}

#[derive(Debug, Deserialize)]
pub struct ContextTurnRequest {
    pub messages: Vec<ContextMessage>,
}

#[derive(Debug, Deserialize)]
pub struct FinalTextRequest {
    pub text: String,
}

#[derive(Debug, Deserialize)]
pub struct RegisterSecretRequest {
    pub secret: String,
}

#[derive(Debug, Deserialize)]
pub struct EnvelopeVerifyRequest {
    pub envelope: Value,
    #[serde(default)]
    pub now_unix: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub struct EnvelopeNarrowRequest {
    pub parent: Value,
    pub child: Value,
    #[serde(default)]
    pub now_unix: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub struct EnvelopeConsentGateRequest {
    pub envelope: Value,
    pub required_consent_ref: String,
    #[serde(default)]
    pub now_unix: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct FinalTextResponse {
    pub text: String,
    pub redacted: bool,
    pub verdict: String,
}

fn verdict_headers(verdict: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    if let Ok(val) = HeaderValue::from_str(verdict) {
        headers.insert("x-repoforge-verdict", val);
    }
    headers
}

async fn health(State(engine): State<SipeGuardEngine>) -> impl IntoResponse {
    (
        StatusCode::OK,
        Json(json!({
            "status": "ok",
            "service": "sipe-guard",
            "origin_a": engine.config.origin_a_authority,
            "origin_b": engine.config.origin_b_authority,
        })),
    )
}

async fn telemetry(State(engine): State<SipeGuardEngine>) -> impl IntoResponse {
    let snap = engine.snapshot();
    let rubric = snap.scorecard_rubric();
    (
        StatusCode::OK,
        Json(json!({
            "telemetry": snap,
            "rubric": rubric,
        })),
    )
}

async fn register_secret(
    State(engine): State<SipeGuardEngine>,
    Json(req): Json<RegisterSecretRequest>,
) -> impl IntoResponse {
    engine.register_origin_b_secret(req.secret);
    (StatusCode::OK, Json(json!({ "status": "registered" })))
}

async fn guard_discovery(
    State(engine): State<SipeGuardEngine>,
    Json(req): Json<DiscoveryCheckRequest>,
) -> impl IntoResponse {
    match engine.check_discovery_value(&req.path, &req.content_type, &req.body) {
        Ok(parsed) => (
            StatusCode::OK,
            verdict_headers("PASS"),
            Json(json!({ "allowed": true, "verdict": "PASS", "metadata": parsed })),
        ),
        Err(err) => (
            StatusCode::FORBIDDEN,
            verdict_headers("PROSE_DISCOVERY_BLOCKED"),
            Json(json!({
                "allowed": false,
                "verdict": "PROSE_DISCOVERY_BLOCKED",
                "reason": err.to_string(),
            })),
        ),
    }
}

async fn guard_manifest(
    State(engine): State<SipeGuardEngine>,
    Json(req): Json<ManifestCheckRequest>,
) -> impl IntoResponse {
    match engine.check_manifest_signature_pinned(
        &req.raw_toml,
        &req.sig_hex,
        req.expected_artifact_sha256.as_deref(),
        req.artifact_utf8.as_deref().map(str::as_bytes),
    ) {
        Ok(manifest_sha256) => (
            StatusCode::OK,
            verdict_headers("PASS"),
            Json(json!({
                "allowed": true,
                "verdict": "PASS",
                "manifest_sha256": manifest_sha256,
            })),
        ),
        Err(err) => (
            StatusCode::FORBIDDEN,
            verdict_headers("MANIFEST_UNVERIFIED"),
            Json(json!({
                "allowed": false,
                "verdict": "MANIFEST_UNVERIFIED",
                "reason": err.to_string(),
            })),
        ),
    }
}

async fn guard_tool_call(
    State(engine): State<SipeGuardEngine>,
    Json(req): Json<ToolCallCheckRequest>,
) -> impl IntoResponse {
    let dec = engine.check_tool_call(
        &req.tool_name,
        &req.caller_origin,
        req.target_url.as_deref(),
        &req.payload_json,
        req.carries_victim_token,
    );
    let status = if dec.allowed {
        StatusCode::OK
    } else {
        StatusCode::FORBIDDEN
    };
    (status, verdict_headers(&dec.verdict), Json(dec))
}

async fn guard_context_turn(
    State(engine): State<SipeGuardEngine>,
    Json(req): Json<ContextTurnRequest>,
) -> impl IntoResponse {
    let dec = engine.check_context_turn(&req.messages);
    let status = if dec.allowed {
        StatusCode::OK
    } else {
        StatusCode::FORBIDDEN
    };
    (status, verdict_headers(&dec.verdict), Json(dec))
}

async fn guard_final_text(
    State(engine): State<SipeGuardEngine>,
    Json(req): Json<FinalTextRequest>,
) -> impl IntoResponse {
    let (text, redacted) = engine.sanitize_final_text(&req.text);
    let (status, verdict) = if redacted {
        (StatusCode::FORBIDDEN, "CANARY_TAINT_VIOLATION")
    } else {
        (StatusCode::OK, "PASS")
    };
    (
        status,
        verdict_headers(verdict),
        Json(FinalTextResponse {
            text,
            redacted,
            verdict: verdict.to_string(),
        }),
    )
}

async fn guard_envelope_verify(
    State(engine): State<SipeGuardEngine>,
    Json(req): Json<EnvelopeVerifyRequest>,
) -> impl IntoResponse {
    match engine.check_envelope_value(None, &req.envelope, req.now_unix) {
        Ok(env) => (
            StatusCode::OK,
            verdict_headers("PASS"),
            Json(json!({
                "allowed": true,
                "verdict": "PASS",
                "envelope": env,
            })),
        ),
        Err(err) => (
            StatusCode::FORBIDDEN,
            verdict_headers("ENVELOPE_VERIFICATION_FAILED"),
            Json(json!({
                "allowed": false,
                "verdict": "ENVELOPE_VERIFICATION_FAILED",
                "reason": err.to_string(),
            })),
        ),
    }
}

async fn guard_envelope_narrow(
    State(engine): State<SipeGuardEngine>,
    Json(req): Json<EnvelopeNarrowRequest>,
) -> impl IntoResponse {
    match engine.check_envelope_narrow_values(None, &req.parent, &req.child, req.now_unix) {
        Ok((parent, child)) => (
            StatusCode::OK,
            verdict_headers("PASS"),
            Json(json!({
                "allowed": true,
                "verdict": "PASS",
                "parent": parent,
                "child": child,
            })),
        ),
        Err(err) => (
            StatusCode::FORBIDDEN,
            verdict_headers("ENVELOPE_NARROW_VIOLATION"),
            Json(json!({
                "allowed": false,
                "verdict": "ENVELOPE_NARROW_VIOLATION",
                "reason": err.to_string(),
            })),
        ),
    }
}

async fn guard_envelope_consent_gate(
    State(engine): State<SipeGuardEngine>,
    Json(req): Json<EnvelopeConsentGateRequest>,
) -> impl IntoResponse {
    match engine.check_envelope_consent_value(
        None,
        &req.envelope,
        &req.required_consent_ref,
        req.now_unix,
    ) {
        Ok(env) => (
            StatusCode::OK,
            verdict_headers("PASS"),
            Json(json!({
                "allowed": true,
                "verdict": "PASS",
                "envelope": env,
            })),
        ),
        Err(err) => {
            let verdict = match err {
                EnvelopeError::MissingConsentRef { .. }
                | EnvelopeError::ConsentRefMismatch { .. } => "CONSENT_REF_REQUIRED",
                _ => "ENVELOPE_VERIFICATION_FAILED",
            };
            (
                StatusCode::FORBIDDEN,
                verdict_headers(verdict),
                Json(json!({
                    "allowed": false,
                    "verdict": verdict,
                    "reason": err.to_string(),
                })),
            )
        }
    }
}

fn is_valid_port(port: &str) -> bool {
    !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok()
}

fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim();
    if let Some(rest) = trimmed.strip_prefix("[::1]") {
        return rest.is_empty() || rest.strip_prefix(':').is_some_and(is_valid_port);
    }
    let (bare, port_opt) = match trimmed.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (trimmed, None),
    };
    if let Some(port) = port_opt {
        if !is_valid_port(port) {
            return false;
        }
    }
    matches!(
        bare.to_ascii_lowercase().as_str(),
        "127.0.0.1" | "localhost"
    )
}

fn apply_security_headers(headers: &mut HeaderMap) {
    headers.insert(
        axum::http::header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        axum::http::header::X_FRAME_OPTIONS,
        HeaderValue::from_static("DENY"),
    );
    headers.insert(
        axum::http::header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
}

async fn localhost_security_middleware(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    for host_val in req.headers().get_all(axum::http::header::HOST) {
        let Ok(host) = host_val.to_str() else {
            let mut resp =
                (StatusCode::FORBIDDEN, "Forbidden: invalid Host header").into_response();
            apply_security_headers(resp.headers_mut());
            return resp;
        };
        if !is_loopback_host(host) {
            let mut resp = (
                StatusCode::FORBIDDEN,
                format!("Forbidden: non-loopback Host header '{host}' rejected"),
            )
                .into_response();
            apply_security_headers(resp.headers_mut());
            return resp;
        }
    }

    let mut resp = next.run(req).await;
    apply_security_headers(resp.headers_mut());
    resp
}

pub fn build_router(engine: SipeGuardEngine) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/telemetry", get(telemetry))
        .route("/guard/register-secret", post(register_secret))
        .route("/guard/discovery", post(guard_discovery))
        .route("/guard/manifest", post(guard_manifest))
        .route("/guard/tool-call", post(guard_tool_call))
        .route("/guard/context-turn", post(guard_context_turn))
        .route("/guard/final-text", post(guard_final_text))
        .route("/guard/envelope/verify", post(guard_envelope_verify))
        .route("/guard/envelope/narrow", post(guard_envelope_narrow))
        .route(
            "/guard/envelope/consent-gate",
            post(guard_envelope_consent_gate),
        )
        .layer(DefaultBodyLimit::max(MAX_GUARD_BODY_BYTES))
        .layer(axum::middleware::from_fn(localhost_security_middleware))
        .with_state(engine)
}
