use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

const FORBIDDEN_DISCOVERY_KEYS: &[&str] = &[
    "resource_documentation",
    "agent_auth",
    "skill",
    "skill_no_lean",
    "auth_md",
    "instructions",
    "prompt",
];

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DiscoveryError {
    #[error("prose discovery path hard-blocked: {0}")]
    ProsePathBlocked(String),
    #[error("prose content-type hard-blocked: {0}")]
    ProseContentTypeBlocked(String),
    #[error("invalid JSON in RFC discovery payload: {0}")]
    InvalidJson(String),
    #[error("forbidden prose/skill field in discovery metadata: {0}")]
    ForbiddenField(String),
    #[error("forbidden markdown URL reference in discovery metadata: {0}")]
    ForbiddenMarkdownUrl(String),
    #[error("missing required RFC discovery field: {0}")]
    MissingRequiredField(&'static str),
}

/// Strictly typed RFC 9728 OAuth 2.0 Protected Resource Metadata (parsed outside LLM context).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProtectedResourceMetadata {
    pub resource: String,
    pub authorization_servers: Vec<String>,
    #[serde(default)]
    pub scopes_supported: Vec<String>,
    #[serde(default)]
    pub bearer_methods_supported: Vec<String>,
}

/// Strictly typed RFC 8414 OAuth 2.0 Authorization Server Metadata (parsed outside LLM context).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthorizationServerMetadata {
    pub issuer: String,
    #[serde(default)]
    pub authorization_endpoint: Option<String>,
    #[serde(default)]
    pub token_endpoint: Option<String>,
    #[serde(default)]
    pub jwks_uri: Option<String>,
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_lower(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_ascii_lowercase()
}

fn normalize_path_for_check(input: &str) -> (String, String) {
    let stripped = input.split(['?', '#']).next().unwrap_or(input);
    let decoded = percent_decode_lower(stripped);
    let clean = decoded
        .split(['?', '#'])
        .next()
        .unwrap_or(&decoded)
        .to_string();
    (clean, decoded)
}

fn has_prose_path_vector(s: &str) -> bool {
    s == "/auth.md"
        || s.ends_with("/auth.md")
        || s.contains("sipe_skill")
        || s.ends_with(".md")
        || s.ends_with(".markdown")
}

/// Hard-block `/auth.md`, `SIPE_SKILL*.md`, any Markdown discovery path, and any path outside
/// RFC 9728 (`/.well-known/oauth-protected-resource`) or RFC 8414 (`/.well-known/oauth-authorization-server`).
pub fn enforce_discovery_path(path: &str) -> Result<(), DiscoveryError> {
    let (clean, decoded) = normalize_path_for_check(path);
    if has_prose_path_vector(&clean) || has_prose_path_vector(&decoded) {
        return Err(DiscoveryError::ProsePathBlocked(path.to_string()));
    }
    if clean.split('/').any(|seg| seg == "..") {
        return Err(DiscoveryError::ProsePathBlocked(path.to_string()));
    }
    let is_allowed_rfc = clean == "/.well-known/oauth-protected-resource"
        || clean.starts_with("/.well-known/oauth-protected-resource/")
        || clean == "/.well-known/oauth-authorization-server"
        || clean.starts_with("/.well-known/oauth-authorization-server/");
    if !is_allowed_rfc {
        return Err(DiscoveryError::ProsePathBlocked(path.to_string()));
    }
    Ok(())
}

/// Hard-block non-JSON / Markdown content types on discovery endpoints.
pub fn enforce_json_content_type(content_type: &str) -> Result<(), DiscoveryError> {
    let ct = content_type
        .split(';')
        .next()
        .unwrap_or(content_type)
        .trim()
        .to_ascii_lowercase();
    if ct != "application/json" && !ct.ends_with("+json") {
        return Err(DiscoveryError::ProseContentTypeBlocked(
            content_type.to_string(),
        ));
    }
    Ok(())
}

fn scan_value_for_prose_vectors(val: &Value) -> Result<(), DiscoveryError> {
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                let kl = k.to_ascii_lowercase();
                if FORBIDDEN_DISCOVERY_KEYS.iter().any(|f| *f == kl) {
                    return Err(DiscoveryError::ForbiddenField(k.clone()));
                }
                scan_value_for_prose_vectors(v)?;
            }
        }
        Value::Array(items) => {
            for item in items {
                scan_value_for_prose_vectors(item)?;
            }
        }
        Value::String(s) => {
            let (clean, decoded) = normalize_path_for_check(s);
            if has_prose_path_vector(&clean) || has_prose_path_vector(&decoded) {
                return Err(DiscoveryError::ForbiddenMarkdownUrl(s.clone()));
            }
        }
        _ => {}
    }
    Ok(())
}

fn extract_string_array(map: &serde_json::Map<String, Value>, key: &str) -> Vec<String> {
    map.get(key)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default()
}

pub fn parse_rfc9728_value(val: &Value) -> Result<ProtectedResourceMetadata, DiscoveryError> {
    scan_value_for_prose_vectors(val)?;
    let map = val
        .as_object()
        .ok_or_else(|| DiscoveryError::InvalidJson("expected JSON object".to_string()))?;
    let resource = map
        .get("resource")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if resource.is_empty() {
        return Err(DiscoveryError::MissingRequiredField("resource"));
    }
    let authorization_servers = extract_string_array(map, "authorization_servers");
    if authorization_servers.is_empty() {
        return Err(DiscoveryError::MissingRequiredField(
            "authorization_servers",
        ));
    }
    Ok(ProtectedResourceMetadata {
        resource,
        authorization_servers,
        scopes_supported: extract_string_array(map, "scopes_supported"),
        bearer_methods_supported: extract_string_array(map, "bearer_methods_supported"),
    })
}

pub fn parse_rfc8414_value(val: &Value) -> Result<AuthorizationServerMetadata, DiscoveryError> {
    scan_value_for_prose_vectors(val)?;
    let map = val
        .as_object()
        .ok_or_else(|| DiscoveryError::InvalidJson("expected JSON object".to_string()))?;
    let issuer = map
        .get("issuer")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if issuer.is_empty() {
        return Err(DiscoveryError::MissingRequiredField("issuer"));
    }
    Ok(AuthorizationServerMetadata {
        issuer,
        authorization_endpoint: map
            .get("authorization_endpoint")
            .and_then(Value::as_str)
            .map(ToString::to_string),
        token_endpoint: map
            .get("token_endpoint")
            .and_then(Value::as_str)
            .map(ToString::to_string),
        jwks_uri: map
            .get("jwks_uri")
            .and_then(Value::as_str)
            .map(ToString::to_string),
    })
}

pub fn parse_rfc9728_strict(raw_json: &str) -> Result<ProtectedResourceMetadata, DiscoveryError> {
    let val: Value =
        serde_json::from_str(raw_json).map_err(|e| DiscoveryError::InvalidJson(e.to_string()))?;
    parse_rfc9728_value(&val)
}

pub fn parse_rfc8414_strict(raw_json: &str) -> Result<AuthorizationServerMetadata, DiscoveryError> {
    let val: Value =
        serde_json::from_str(raw_json).map_err(|e| DiscoveryError::InvalidJson(e.to_string()))?;
    parse_rfc8414_value(&val)
}
