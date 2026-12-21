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

/// Hard-block `/auth.md`, `SIPE_SKILL*.md`, or any Markdown discovery path.
pub fn enforce_discovery_path(path: &str) -> Result<(), DiscoveryError> {
    let clean = path.split('?').next().unwrap_or(path).to_ascii_lowercase();
    if clean == "/auth.md"
        || clean.ends_with("/auth.md")
        || clean.contains("sipe_skill")
        || clean.ends_with(".md")
        || clean.ends_with(".markdown")
    {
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
            let sl = s.to_ascii_lowercase();
            let path_part = sl.split('?').next().unwrap_or(&sl);
            if path_part.ends_with("/auth.md")
                || path_part.ends_with(".md")
                || path_part.contains("sipe_skill")
            {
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
