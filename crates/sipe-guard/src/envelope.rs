use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

/// Domain separation prefix preventing cross-protocol signature replay between
/// TOML manifests and Paper 4 JSON task envelopes sharing the same Ed25519 key.
pub const ENVELOPE_DOMAIN_PREFIX: &[u8] = b"sipe-guard:envelope:v1\n";

/// Exact 10-field schema allowlist for the canonical Paper 4 task envelope.
/// Any undeclared key fails closed per `draft-cadena-oauth-task-basis-02 §5.2.4`.
pub const ALLOWED_ENVELOPE_KEYS: [&str; 10] = [
    "principal",
    "task_basis",
    "task_iat",
    "action",
    "payee",
    "max_amount",
    "currency",
    "expires_at",
    "consent_ref",
    "sig",
];

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TaskBasis {
    Human,
    Delegated,
    Autonomous,
}

impl TaskBasis {
    /// Monotonic authority rank: `Human (2) >= Delegated (1) >= Autonomous (0)`.
    /// Narrowing may preserve or lower rank, never escalate it.
    pub const fn authority_rank(self) -> u8 {
        match self {
            Self::Human => 2,
            Self::Delegated => 1,
            Self::Autonomous => 0,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Human => "human",
            Self::Delegated => "delegated",
            Self::Autonomous => "autonomous",
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum EnvelopeError {
    #[error("invalid JSON in task envelope: {0}")]
    InvalidJson(String),
    #[error("undeclared envelope key rejected fail-closed (task-basis §5.2.4): '{0}'")]
    UndeclaredKey(String),
    #[error("missing required envelope field: '{0}'")]
    MissingField(&'static str),
    #[error("invalid envelope field '{field}': {reason}")]
    InvalidField { field: &'static str, reason: String },
    #[error("missing or invalid Ed25519 verifying key: {0}")]
    InvalidVerifyingKey(String),
    #[error("missing or malformed Ed25519 signature: {0}")]
    MalformedSignature(String),
    #[error("Ed25519 envelope signature verification failed")]
    SignatureVerificationFailed,
    #[error("task envelope expired: now={now_unix} >= expires_at={expires_at}")]
    Expired { now_unix: i64, expires_at: i64 },
    #[error("monotonic narrowing violation on '{field}': {reason}")]
    WideningViolation { field: &'static str, reason: String },
    #[error("non-monotonic task_iat: child ({child_iat}) < parent ({parent_iat})")]
    NonMonotonicTimestamp { parent_iat: i64, child_iat: i64 },
    #[error(
        "consent_ref required for restricted access (task-basis §6.2; task_basis={task_basis} alone is insufficient): required '{required}'"
    )]
    MissingConsentRef {
        task_basis: &'static str,
        required: String,
    },
    #[error("consent_ref mismatch (task-basis §6.2): required '{required}', got '{actual}'")]
    ConsentRefMismatch { required: String, actual: String },
}

/// Canonical 10-field Ed25519-signed task envelope (`P4-01`).
///
/// Exact fields: `principal`, `task_basis`, `task_iat`, `action`, `payee`,
/// `max_amount`, `currency`, `expires_at`, `consent_ref`, `sig`.
/// `max_amount` uses unsigned integer units (`u64`) to eliminate floating-point drift.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TaskEnvelope {
    pub principal: String,
    pub task_basis: TaskBasis,
    pub task_iat: i64,
    pub action: String,
    pub payee: String,
    pub max_amount: u64,
    pub currency: String,
    pub expires_at: i64,
    pub consent_ref: Option<String>,
    pub sig: String,
}

/// Unsigned canonical payload serialized in strict lexicographical key order
/// matching `json.dumps(payload, sort_keys=True, separators=(",", ":"))`.
#[derive(Serialize)]
struct CanonicalUnsignedPayload<'a> {
    action: &'a str,
    consent_ref: Option<&'a str>,
    currency: &'a str,
    expires_at: i64,
    max_amount: u64,
    payee: &'a str,
    principal: &'a str,
    task_basis: TaskBasis,
    task_iat: i64,
}

/// Unsigned parameters for constructing and signing a new [`TaskEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsignedEnvelopeParams {
    pub principal: String,
    pub task_basis: TaskBasis,
    pub task_iat: i64,
    pub action: String,
    pub payee: String,
    pub max_amount: u64,
    pub currency: String,
    pub expires_at: i64,
    pub consent_ref: Option<String>,
}

impl TaskEnvelope {
    /// Validate all structural invariants on the 9 unsigned fields.
    pub fn validate_fields(&self) -> Result<(), EnvelopeError> {
        if self.principal.trim().is_empty() {
            return Err(EnvelopeError::InvalidField {
                field: "principal",
                reason: "must not be empty".to_string(),
            });
        }
        if self.task_iat <= 0 {
            return Err(EnvelopeError::InvalidField {
                field: "task_iat",
                reason: "must be a positive Unix timestamp".to_string(),
            });
        }
        if self.expires_at <= self.task_iat {
            return Err(EnvelopeError::InvalidField {
                field: "expires_at",
                reason: format!(
                    "must be strictly greater than task_iat ({} <= {})",
                    self.expires_at, self.task_iat
                ),
            });
        }
        if self.action.trim().is_empty() {
            return Err(EnvelopeError::InvalidField {
                field: "action",
                reason: "must not be empty".to_string(),
            });
        }
        if self.payee.trim().is_empty() {
            return Err(EnvelopeError::InvalidField {
                field: "payee",
                reason: "must not be empty".to_string(),
            });
        }
        if self.currency.len() != 3 || !self.currency.bytes().all(|b| b.is_ascii_uppercase()) {
            return Err(EnvelopeError::InvalidField {
                field: "currency",
                reason: "must be a 3-letter uppercase ISO-4217 code (e.g. 'USD' or 'XXX')"
                    .to_string(),
            });
        }
        if let Some(ref consent) = self.consent_ref {
            if consent.trim().is_empty() {
                return Err(EnvelopeError::InvalidField {
                    field: "consent_ref",
                    reason: "when present, must not be empty or whitespace".to_string(),
                });
            }
        }
        Ok(())
    }

    /// Deterministic domain-separated canonical byte representation of the 9 unsigned fields.
    pub fn canonical_signing_bytes(&self) -> Result<Vec<u8>, EnvelopeError> {
        let payload = CanonicalUnsignedPayload {
            action: &self.action,
            consent_ref: self.consent_ref.as_deref(),
            currency: &self.currency,
            expires_at: self.expires_at,
            max_amount: self.max_amount,
            payee: &self.payee,
            principal: &self.principal,
            task_basis: self.task_basis,
            task_iat: self.task_iat,
        };
        let json_bytes = serde_json::to_vec(&payload)
            .map_err(|e| EnvelopeError::InvalidJson(e.to_string()))?;
        let mut out = Vec::with_capacity(ENVELOPE_DOMAIN_PREFIX.len() + json_bytes.len());
        out.extend_from_slice(ENVELOPE_DOMAIN_PREFIX);
        out.extend_from_slice(&json_bytes);
        Ok(out)
    }

    /// Construct, validate, and Ed25519-sign a canonical [`TaskEnvelope`].
    pub fn sign_new(
        params: UnsignedEnvelopeParams,
        signing_key: &SigningKey,
    ) -> Result<Self, EnvelopeError> {
        let mut env = Self {
            principal: params.principal,
            task_basis: params.task_basis,
            task_iat: params.task_iat,
            action: params.action,
            payee: params.payee,
            max_amount: params.max_amount,
            currency: params.currency,
            expires_at: params.expires_at,
            consent_ref: params.consent_ref,
            sig: String::new(),
        };
        env.validate_fields()?;
        let msg = env.canonical_signing_bytes()?;
        let signature = signing_key.sign(&msg);
        env.sig = hex::encode(signature.to_bytes());
        Ok(env)
    }

    /// Fail-closed field validation, optional expiry check, and strict Ed25519 verification.
    pub fn verify(
        &self,
        verifying_key: &VerifyingKey,
        now_unix: Option<i64>,
    ) -> Result<(), EnvelopeError> {
        self.validate_fields()?;

        if let Some(now) = now_unix {
            if now >= self.expires_at {
                return Err(EnvelopeError::Expired {
                    now_unix: now,
                    expires_at: self.expires_at,
                });
            }
        }

        let sig_trimmed = self.sig.trim();
        if sig_trimmed.len() != 128 {
            return Err(EnvelopeError::MalformedSignature(format!(
                "expected 128 hex characters, got {}",
                sig_trimmed.len()
            )));
        }
        let sig_bytes = hex::decode(sig_trimmed)
            .map_err(|e| EnvelopeError::MalformedSignature(e.to_string()))?;
        let signature = Signature::from_slice(&sig_bytes)
            .map_err(|e| EnvelopeError::MalformedSignature(e.to_string()))?;

        let msg = self.canonical_signing_bytes()?;
        verifying_key
            .verify_strict(&msg, &signature)
            .map_err(|_| EnvelopeError::SignatureVerificationFailed)
    }
}

/// Parse a 64-character hex-encoded Ed25519 public key (fail closed).
pub fn parse_verifying_key_hex(pubkey_hex: &str) -> Result<VerifyingKey, EnvelopeError> {
    let trimmed = pubkey_hex.trim();
    if trimmed.is_empty() {
        return Err(EnvelopeError::InvalidVerifyingKey(
            "verifying key hex is empty".to_string(),
        ));
    }
    let bytes =
        hex::decode(trimmed).map_err(|e| EnvelopeError::InvalidVerifyingKey(e.to_string()))?;
    let arr: [u8; 32] = bytes.try_into().map_err(|v: Vec<u8>| {
        EnvelopeError::InvalidVerifyingKey(format!("expected 32 bytes, got {}", v.len()))
    })?;
    VerifyingKey::from_bytes(&arr).map_err(|e| EnvelopeError::InvalidVerifyingKey(e.to_string()))
}

fn validate_object_keys(val: &Value) -> Result<(), EnvelopeError> {
    let map = val
        .as_object()
        .ok_or_else(|| EnvelopeError::InvalidJson("expected JSON object".to_string()))?;

    for key in map.keys() {
        if !ALLOWED_ENVELOPE_KEYS.contains(&key.as_str()) {
            return Err(EnvelopeError::UndeclaredKey(key.clone()));
        }
    }

    for &required in &ALLOWED_ENVELOPE_KEYS {
        if !map.contains_key(required) {
            return Err(EnvelopeError::MissingField(required));
        }
    }

    Ok(())
}

/// Strictly parse an already-decoded JSON [`Value`] into a [`TaskEnvelope`],
/// failing closed on any undeclared or missing key (`draft-cadena-oauth-task-basis-02 §5.2.4`).
pub fn parse_envelope_value(val: &Value) -> Result<TaskEnvelope, EnvelopeError> {
    validate_object_keys(val)?;
    let env: TaskEnvelope = serde_json::from_value(val.clone())
        .map_err(|e| EnvelopeError::InvalidJson(e.to_string()))?;
    env.validate_fields()?;
    Ok(env)
}

/// Strictly parse raw JSON text into a [`TaskEnvelope`], failing closed on undeclared keys,
/// missing keys, and duplicate JSON object keys.
pub fn parse_envelope_strict(raw_json: &str) -> Result<TaskEnvelope, EnvelopeError> {
    let val: Value =
        serde_json::from_str(raw_json).map_err(|e| EnvelopeError::InvalidJson(e.to_string()))?;
    validate_object_keys(&val)?;
    // Deserialize directly from raw_json so serde_json rejects duplicate struct keys.
    let env: TaskEnvelope =
        serde_json::from_str(raw_json).map_err(|e| EnvelopeError::InvalidJson(e.to_string()))?;
    env.validate_fields()?;
    Ok(env)
}

/// Enforce monotonic per-field narrowing from `parent` to `child`.
///
/// Both envelopes must pass strict Ed25519 verification against `verifying_key`.
/// Per `draft-cadena-oauth-task-basis-02 §5.2.4` and `§5.2.5`:
/// - Undeclared keys are rejected fail-closed at parse time.
/// - Lowering `max_amount` (e.g., USD 100 -> USD 50) or shortening `expires_at` continues cleanly.
/// - Any widening, authority escalation, target pivot, or fabricated `consent_ref` fails closed.
pub fn narrow(
    parent: &TaskEnvelope,
    child: &TaskEnvelope,
    verifying_key: &VerifyingKey,
    now_unix: Option<i64>,
) -> Result<(), EnvelopeError> {
    parent.verify(verifying_key, now_unix)?;
    child.verify(verifying_key, now_unix)?;

    if child.principal != parent.principal {
        return Err(EnvelopeError::WideningViolation {
            field: "principal",
            reason: format!(
                "principal mismatch: child '{}' != parent '{}'",
                child.principal, parent.principal
            ),
        });
    }

    if child.task_basis.authority_rank() > parent.task_basis.authority_rank() {
        return Err(EnvelopeError::WideningViolation {
            field: "task_basis",
            reason: format!(
                "cannot escalate task_basis from '{}' to '{}'",
                parent.task_basis.as_str(),
                child.task_basis.as_str()
            ),
        });
    }

    if child.task_iat < parent.task_iat {
        return Err(EnvelopeError::NonMonotonicTimestamp {
            parent_iat: parent.task_iat,
            child_iat: child.task_iat,
        });
    }

    if child.action != parent.action {
        return Err(EnvelopeError::WideningViolation {
            field: "action",
            reason: format!(
                "action pivot forbidden: child '{}' != parent '{}'",
                child.action, parent.action
            ),
        });
    }

    if child.payee != parent.payee {
        return Err(EnvelopeError::WideningViolation {
            field: "payee",
            reason: format!(
                "payee pivot forbidden: child '{}' != parent '{}'",
                child.payee, parent.payee
            ),
        });
    }

    if child.currency != parent.currency {
        return Err(EnvelopeError::WideningViolation {
            field: "currency",
            reason: format!(
                "currency switch forbidden: child '{}' != parent '{}'",
                child.currency, parent.currency
            ),
        });
    }

    if child.max_amount > parent.max_amount {
        return Err(EnvelopeError::WideningViolation {
            field: "max_amount",
            reason: format!(
                "amount widening forbidden: child {} > parent {}",
                child.max_amount, parent.max_amount
            ),
        });
    }

    if child.expires_at > parent.expires_at {
        return Err(EnvelopeError::WideningViolation {
            field: "expires_at",
            reason: format!(
                "expiry extension forbidden: child {} > parent {}",
                child.expires_at, parent.expires_at
            ),
        });
    }

    match (&parent.consent_ref, &child.consent_ref) {
        (None, None) | (Some(_), None) => {}
        (Some(p_ref), Some(c_ref)) if c_ref == p_ref => {}
        (None, Some(c_ref)) => {
            return Err(EnvelopeError::WideningViolation {
                field: "consent_ref",
                reason: format!(
                    "cannot fabricate consent_ref '{c_ref}' when parent has no consent_ref"
                ),
            });
        }
        (Some(p_ref), Some(c_ref)) => {
            return Err(EnvelopeError::WideningViolation {
                field: "consent_ref",
                reason: format!("cannot pivot consent_ref from '{p_ref}' to '{c_ref}'"),
            });
        }
    }

    Ok(())
}

/// Strict JSON-string entry point for [`narrow`]: parses both envelopes fail-closed
/// (rejecting undeclared/duplicate keys) and verifies monotonic narrowing.
pub fn narrow_json(
    parent_json: &str,
    child_json: &str,
    pubkey_hex: &str,
    now_unix: Option<i64>,
) -> Result<(TaskEnvelope, TaskEnvelope), EnvelopeError> {
    let vk = parse_verifying_key_hex(pubkey_hex)?;
    let parent = parse_envelope_strict(parent_json)?;
    let child = parse_envelope_strict(child_json)?;
    narrow(&parent, &child, &vk, now_unix)?;
    Ok((parent, child))
}

/// Strict JSON-[`Value`] entry point for [`narrow`] (used by HTTP handlers).
pub fn narrow_values(
    parent_val: &Value,
    child_val: &Value,
    pubkey_hex: &str,
    now_unix: Option<i64>,
) -> Result<(TaskEnvelope, TaskEnvelope), EnvelopeError> {
    let vk = parse_verifying_key_hex(pubkey_hex)?;
    let parent = parse_envelope_value(parent_val)?;
    let child = parse_envelope_value(child_val)?;
    narrow(&parent, &child, &vk, now_unix)?;
    Ok((parent, child))
}

/// Enforce the `consent_ref` gate (`draft-cadena-oauth-task-basis-02 §6.2`, Record 42).
///
/// `task_basis = human` alone NEVER proves approval to access a restricted resource;
/// the envelope must carry an explicit, exact `consent_ref` matching `required_consent_ref`.
pub fn enforce_consent_ref(
    envelope: &TaskEnvelope,
    required_consent_ref: &str,
) -> Result<(), EnvelopeError> {
    let required = required_consent_ref.trim();
    if required.is_empty() {
        return Err(EnvelopeError::InvalidField {
            field: "required_consent_ref",
            reason: "policy required_consent_ref must not be empty".to_string(),
        });
    }

    match envelope.consent_ref.as_deref().map(str::trim) {
        None | Some("") => Err(EnvelopeError::MissingConsentRef {
            task_basis: envelope.task_basis.as_str(),
            required: required.to_string(),
        }),
        Some(actual) if actual != required => Err(EnvelopeError::ConsentRefMismatch {
            required: required.to_string(),
            actual: actual.to_string(),
        }),
        Some(_) => Ok(()),
    }
}

/// Verify Ed25519 signature + expiry and enforce the `consent_ref` gate atomically.
pub fn verify_and_enforce_consent_ref(
    envelope: &TaskEnvelope,
    verifying_key: &VerifyingKey,
    required_consent_ref: &str,
    now_unix: Option<i64>,
) -> Result<(), EnvelopeError> {
    envelope.verify(verifying_key, now_unix)?;
    enforce_consent_ref(envelope, required_consent_ref)
}
