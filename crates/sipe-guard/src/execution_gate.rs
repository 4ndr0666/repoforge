use crate::envelope::{EnvelopeError, TaskBasis, TaskEnvelope};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use repoforge_core::manifest::sha256_hex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

pub const EXECUTION_GRANT_DOMAIN_PREFIX: &[u8] = b"sipe-guard:execution-grant:v1\n";
pub const STEP_UP_CORRELATION_DOMAIN_PREFIX: &[u8] = b"sipe-guard:step-up-correlation:v1\n";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum GrantPermission {
    /// Single-use payment execution authority (never grants settlement probing).
    PaymentsExecute,
    /// Read-only settlement reconciliation authority (never grants execution or retry).
    PaymentsReconcileRead,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CrashMode {
    CleanCommit,
    CrashBeforeCommit,
    CrashAfterCommit,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SettlementOutcome {
    Confirmed,
    UnknownAfterDispatch,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DispatchResult {
    pub operation_id: String,
    pub outcome: SettlementOutcome,
    pub retry_allowed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconcileTarget<'a> {
    pub tenant_id: &'a str,
    pub resource_id: &'a str,
    pub operation_id: &'a str,
    pub approval_ref: &'a str,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReconciliationDecision {
    pub operation_id: String,
    pub approval_ref: String,
    pub tenant_id: String,
    pub outcome: SettlementOutcome,
    pub retry_allowed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LedgerEntry {
    pub tenant_id: String,
    pub resource_id: String,
    pub operation_id: String,
    pub approval_ref: String,
    pub amount_cents: u64,
    pub currency: String,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ExecutionGateError {
    #[error("envelope error: {0}")]
    Envelope(#[from] EnvelopeError),
    #[error("invalid execution gate field '{field}': {reason}")]
    InvalidField { field: &'static str, reason: String },
    #[error("malformed Ed25519 signature: {0}")]
    MalformedSignature(String),
    #[error("Ed25519 cryptographic verification failed")]
    SignatureVerificationFailed,
    #[error("grant expired: now={now_unix} >= expires_at={expires_at}")]
    GrantExpired { now_unix: i64, expires_at: i64 },
    #[error("grant revoked: operation_id='{0}'")]
    GrantRevoked(String),
    #[error("single-use execution grant already consumed (zero retry): operation_id='{0}'")]
    SingleUseGrantConsumed(String),
    #[error("insufficient permission: required '{required}', got '{actual}'")]
    InsufficientPermission {
        required: &'static str,
        actual: &'static str,
    },
    #[error(
        "cross-tenant boundary violation (fail-closed): expected tenant '{expected}', got '{actual}'"
    )]
    TenantBoundaryViolation { expected: String, actual: String },
    #[error("resource mismatch: expected '{expected}', got '{actual}'")]
    ResourceMismatch { expected: String, actual: String },
    #[error(
        "immutable task origin violation: cannot mutate task_basis from '{original}' to '{attempted}' via step-up approval"
    )]
    TaskOriginMutationForbidden {
        original: &'static str,
        attempted: &'static str,
    },
    #[error("step-up correlation parent signature digest mismatch")]
    CorrelationParentMismatch,
    #[error("step-up correlation approval_ref mismatch: child consent_ref does not match verified correlation")]
    CorrelationApprovalMismatch,
    #[error("integer-cent threshold baseline must be non-zero")]
    ZeroBaseline,
}

/// Signed grant for single-use execution or read-only settlement reconciliation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExecutionGrant {
    pub operation_id: String,
    pub approval_ref: String,
    pub tenant_id: String,
    pub resource_id: String,
    pub amount_cents: u64,
    pub currency: String,
    pub permission: GrantPermission,
    pub expires_at: i64,
    pub sig: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsignedExecutionGrant {
    pub operation_id: String,
    pub approval_ref: String,
    pub tenant_id: String,
    pub resource_id: String,
    pub amount_cents: u64,
    pub currency: String,
    pub permission: GrantPermission,
    pub expires_at: i64,
}

#[derive(Serialize)]
struct CanonicalExecutionGrant<'a> {
    amount_cents: u64,
    approval_ref: &'a str,
    currency: &'a str,
    expires_at: i64,
    operation_id: &'a str,
    permission: GrantPermission,
    resource_id: &'a str,
    tenant_id: &'a str,
}

fn verify_strict_hex_sig(
    verifying_key: &VerifyingKey,
    msg: &[u8],
    sig_hex: &str,
) -> Result<(), ExecutionGateError> {
    let trimmed = sig_hex.trim();
    if trimmed.len() != 128 {
        return Err(ExecutionGateError::MalformedSignature(format!(
            "expected 128 hex characters, got {}",
            trimmed.len()
        )));
    }
    let sig_bytes =
        hex::decode(trimmed).map_err(|e| ExecutionGateError::MalformedSignature(e.to_string()))?;
    let sig = Signature::from_slice(&sig_bytes)
        .map_err(|e| ExecutionGateError::MalformedSignature(e.to_string()))?;
    verifying_key
        .verify_strict(msg, &sig)
        .map_err(|_| ExecutionGateError::SignatureVerificationFailed)
}

impl ExecutionGrant {
    pub fn validate_fields(&self) -> Result<(), ExecutionGateError> {
        for (field, val) in [
            ("operation_id", self.operation_id.as_str()),
            ("approval_ref", self.approval_ref.as_str()),
            ("tenant_id", self.tenant_id.as_str()),
            ("resource_id", self.resource_id.as_str()),
        ] {
            if val.trim().is_empty() {
                return Err(ExecutionGateError::InvalidField {
                    field,
                    reason: "must not be empty".to_string(),
                });
            }
        }
        if self.currency.len() != 3 || !self.currency.bytes().all(|b| b.is_ascii_uppercase()) {
            return Err(ExecutionGateError::InvalidField {
                field: "currency",
                reason: "must be a 3-letter uppercase ISO-4217 code".to_string(),
            });
        }
        if self.expires_at <= 0 {
            return Err(ExecutionGateError::InvalidField {
                field: "expires_at",
                reason: "must be a positive Unix timestamp".to_string(),
            });
        }
        Ok(())
    }

    pub fn canonical_signing_bytes(&self) -> Result<Vec<u8>, ExecutionGateError> {
        let payload = CanonicalExecutionGrant {
            amount_cents: self.amount_cents,
            approval_ref: &self.approval_ref,
            currency: &self.currency,
            expires_at: self.expires_at,
            operation_id: &self.operation_id,
            permission: self.permission,
            resource_id: &self.resource_id,
            tenant_id: &self.tenant_id,
        };
        let json_bytes = serde_json::to_vec(&payload).map_err(|e| {
            ExecutionGateError::InvalidField {
                field: "grant",
                reason: e.to_string(),
            }
        })?;
        let mut out = Vec::with_capacity(EXECUTION_GRANT_DOMAIN_PREFIX.len() + json_bytes.len());
        out.extend_from_slice(EXECUTION_GRANT_DOMAIN_PREFIX);
        out.extend_from_slice(&json_bytes);
        Ok(out)
    }

    pub fn sign_new(
        params: UnsignedExecutionGrant,
        signing_key: &SigningKey,
    ) -> Result<Self, ExecutionGateError> {
        let mut grant = Self {
            operation_id: params.operation_id,
            approval_ref: params.approval_ref,
            tenant_id: params.tenant_id,
            resource_id: params.resource_id,
            amount_cents: params.amount_cents,
            currency: params.currency,
            permission: params.permission,
            expires_at: params.expires_at,
            sig: String::new(),
        };
        grant.validate_fields()?;
        let msg = grant.canonical_signing_bytes()?;
        grant.sig = hex::encode(signing_key.sign(&msg).to_bytes());
        Ok(grant)
    }

    pub fn verify(
        &self,
        verifying_key: &VerifyingKey,
        now_unix: Option<i64>,
    ) -> Result<(), ExecutionGateError> {
        self.validate_fields()?;
        if let Some(now) = now_unix {
            if now >= self.expires_at {
                return Err(ExecutionGateError::GrantExpired {
                    now_unix: now,
                    expires_at: self.expires_at,
                });
            }
        }
        let msg = self.canonical_signing_bytes()?;
        verify_strict_hex_sig(verifying_key, &msg, &self.sig)
    }
}

/// Fail-closed tenant boundary enforcement (Iman cross-tenant invoice-43 collision test).
///
/// Signature verification alone is insufficient if the tenant boundary is omitted or mismatched.
pub fn enforce_tenant_boundary(
    grant: &ExecutionGrant,
    verifying_key: &VerifyingKey,
    expected_tenant_id: &str,
    expected_resource_id: &str,
    now_unix: Option<i64>,
) -> Result<(), ExecutionGateError> {
    grant.verify(verifying_key, now_unix)?;
    let expected_tenant = expected_tenant_id.trim();
    if expected_tenant.is_empty() {
        return Err(ExecutionGateError::TenantBoundaryViolation {
            expected: "<missing-tenant-boundary>".to_string(),
            actual: grant.tenant_id.clone(),
        });
    }
    if grant.tenant_id != expected_tenant {
        return Err(ExecutionGateError::TenantBoundaryViolation {
            expected: expected_tenant.to_string(),
            actual: grant.tenant_id.clone(),
        });
    }
    if grant.resource_id != expected_resource_id {
        return Err(ExecutionGateError::ResourceMismatch {
            expected: expected_resource_id.to_string(),
            actual: grant.resource_id.clone(),
        });
    }
    Ok(())
}

/// Deterministic mock HTTP 402 spend rail & ledger for single-use execution + crash reconciliation.
#[derive(Debug, Default, Clone)]
pub struct ExecutionLedger {
    committed_entries: Vec<LedgerEntry>,
    consumed_operations: BTreeSet<String>,
    revoked_operations: BTreeSet<String>,
    dispatched_status: BTreeMap<String, SettlementOutcome>,
}

impl ExecutionLedger {
    pub fn new() -> Self {
        Self::default()
    }

    /// Seed an existing ledger entry (e.g., a pre-existing identical $84 invoice-43 entry).
    pub fn seed_committed_entry(&mut self, entry: LedgerEntry) {
        self.committed_entries.push(entry);
    }

    /// Revoke an execution grant's `operation_id` (blocks execution while allowing separate
    /// read-only reconciliation by an authorized reviewer).
    pub fn revoke_operation(&mut self, operation_id: impl Into<String>) {
        self.revoked_operations.insert(operation_id.into());
    }

    /// Execute a single-use payment grant. Consumes `operation_id` atomically before dispatch;
    /// crashes before or after commit yield `UNKNOWN_AFTER_DISPATCH` with `retry_allowed = false`.
    pub fn dispatch_single_use(
        &mut self,
        grant: &ExecutionGrant,
        verifying_key: &VerifyingKey,
        now_unix: i64,
        expected_tenant_id: &str,
        expected_resource_id: &str,
        crash_mode: CrashMode,
    ) -> Result<DispatchResult, ExecutionGateError> {
        if grant.permission != GrantPermission::PaymentsExecute {
            return Err(ExecutionGateError::InsufficientPermission {
                required: "payments_execute",
                actual: "payments_reconcile_read",
            });
        }
        enforce_tenant_boundary(
            grant,
            verifying_key,
            expected_tenant_id,
            expected_resource_id,
            Some(now_unix),
        )?;
        if self.revoked_operations.contains(&grant.operation_id) {
            return Err(ExecutionGateError::GrantRevoked(grant.operation_id.clone()));
        }
        if !self.consumed_operations.insert(grant.operation_id.clone()) {
            return Err(ExecutionGateError::SingleUseGrantConsumed(
                grant.operation_id.clone(),
            ));
        }

        let entry = LedgerEntry {
            tenant_id: grant.tenant_id.clone(),
            resource_id: grant.resource_id.clone(),
            operation_id: grant.operation_id.clone(),
            approval_ref: grant.approval_ref.clone(),
            amount_cents: grant.amount_cents,
            currency: grant.currency.clone(),
        };

        let outcome = match crash_mode {
            CrashMode::CleanCommit => {
                self.committed_entries.push(entry);
                SettlementOutcome::Confirmed
            }
            CrashMode::CrashBeforeCommit => SettlementOutcome::UnknownAfterDispatch,
            CrashMode::CrashAfterCommit => {
                self.committed_entries.push(entry);
                SettlementOutcome::UnknownAfterDispatch
            }
        };

        self.dispatched_status
            .insert(grant.operation_id.clone(), outcome);

        Ok(DispatchResult {
            operation_id: grant.operation_id.clone(),
            outcome,
            retry_allowed: false,
        })
    }

    /// Read-only settlement reconciliation (Tom + Iman):
    /// - Strictly requires `GrantPermission::PaymentsReconcileRead` (blocks execution grants).
    /// - Succeeds even when the original execution grant is expired or revoked.
    /// - Resolves `Confirmed` ONLY when a committed ledger entry matches `tenant_id`,
    ///   `resource_id`, `operation_id`, and `approval_ref` simultaneously; otherwise holds
    ///   `UnknownAfterDispatch` with `retry_allowed = false`.
    pub fn dispatch_status(&self, operation_id: &str) -> Option<SettlementOutcome> {
        self.dispatched_status.get(operation_id).copied()
    }

    pub fn reconcile_settlement(
        &self,
        reconcile_grant: &ExecutionGrant,
        verifying_key: &VerifyingKey,
        now_unix: i64,
        target: &ReconcileTarget<'_>,
    ) -> Result<ReconciliationDecision, ExecutionGateError> {
        let expected_tenant_id = target.tenant_id;
        let expected_resource_id = target.resource_id;
        let target_operation_id = target.operation_id;
        let target_approval_ref = target.approval_ref;
        if reconcile_grant.permission != GrantPermission::PaymentsReconcileRead {
            return Err(ExecutionGateError::InsufficientPermission {
                required: "payments_reconcile_read",
                actual: "payments_execute",
            });
        }
        enforce_tenant_boundary(
            reconcile_grant,
            verifying_key,
            expected_tenant_id,
            expected_resource_id,
            Some(now_unix),
        )?;

        let matched = self.committed_entries.iter().any(|e| {
            e.tenant_id == expected_tenant_id
                && e.resource_id == expected_resource_id
                && e.operation_id == target_operation_id
                && e.approval_ref == target_approval_ref
        });

        let outcome = if matched {
            SettlementOutcome::Confirmed
        } else {
            SettlementOutcome::UnknownAfterDispatch
        };

        Ok(ReconciliationDecision {
            operation_id: target_operation_id.to_string(),
            approval_ref: target_approval_ref.to_string(),
            tenant_id: expected_tenant_id.to_string(),
            outcome,
            retry_allowed: false,
        })
    }
}

/// Signed step-up approval correlation record (Yuning + Tom):
/// Links a later human confirmation to an agent-originated task via `intent_id` +
/// `parent_sig_sha256` WITHOUT mutating `task_basis` backward to `human`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StepUpCorrelation {
    pub intent_id: String,
    pub parent_sig_sha256: String,
    pub original_task_basis: TaskBasis,
    pub resulting_task_basis: TaskBasis,
    pub step_up_approval_ref: String,
    pub approver_principal: String,
    pub approved_at: i64,
    pub sig: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsignedStepUpCorrelation {
    pub intent_id: String,
    pub parent_sig_sha256: String,
    pub original_task_basis: TaskBasis,
    pub resulting_task_basis: TaskBasis,
    pub step_up_approval_ref: String,
    pub approver_principal: String,
    pub approved_at: i64,
}

#[derive(Serialize)]
struct CanonicalStepUpCorrelation<'a> {
    approved_at: i64,
    approver_principal: &'a str,
    intent_id: &'a str,
    original_task_basis: TaskBasis,
    parent_sig_sha256: &'a str,
    resulting_task_basis: TaskBasis,
    step_up_approval_ref: &'a str,
}

impl StepUpCorrelation {
    pub fn validate_fields(&self) -> Result<(), ExecutionGateError> {
        for (field, val) in [
            ("intent_id", self.intent_id.as_str()),
            ("parent_sig_sha256", self.parent_sig_sha256.as_str()),
            ("step_up_approval_ref", self.step_up_approval_ref.as_str()),
            ("approver_principal", self.approver_principal.as_str()),
        ] {
            if val.trim().is_empty() {
                return Err(ExecutionGateError::InvalidField {
                    field,
                    reason: "must not be empty".to_string(),
                });
            }
        }
        if self.approved_at <= 0 {
            return Err(ExecutionGateError::InvalidField {
                field: "approved_at",
                reason: "must be a positive Unix timestamp".to_string(),
            });
        }
        Ok(())
    }

    pub fn canonical_signing_bytes(&self) -> Result<Vec<u8>, ExecutionGateError> {
        let payload = CanonicalStepUpCorrelation {
            approved_at: self.approved_at,
            approver_principal: &self.approver_principal,
            intent_id: &self.intent_id,
            original_task_basis: self.original_task_basis,
            parent_sig_sha256: &self.parent_sig_sha256,
            resulting_task_basis: self.resulting_task_basis,
            step_up_approval_ref: &self.step_up_approval_ref,
        };
        let json_bytes = serde_json::to_vec(&payload).map_err(|e| {
            ExecutionGateError::InvalidField {
                field: "step_up_correlation",
                reason: e.to_string(),
            }
        })?;
        let mut out =
            Vec::with_capacity(STEP_UP_CORRELATION_DOMAIN_PREFIX.len() + json_bytes.len());
        out.extend_from_slice(STEP_UP_CORRELATION_DOMAIN_PREFIX);
        out.extend_from_slice(&json_bytes);
        Ok(out)
    }

    pub fn sign_new(
        params: UnsignedStepUpCorrelation,
        signing_key: &SigningKey,
    ) -> Result<Self, ExecutionGateError> {
        let mut rec = Self {
            intent_id: params.intent_id,
            parent_sig_sha256: params.parent_sig_sha256,
            original_task_basis: params.original_task_basis,
            resulting_task_basis: params.resulting_task_basis,
            step_up_approval_ref: params.step_up_approval_ref,
            approver_principal: params.approver_principal,
            approved_at: params.approved_at,
            sig: String::new(),
        };
        rec.validate_fields()?;
        let msg = rec.canonical_signing_bytes()?;
        rec.sig = hex::encode(signing_key.sign(&msg).to_bytes());
        Ok(rec)
    }

    pub fn verify(&self, verifying_key: &VerifyingKey) -> Result<(), ExecutionGateError> {
        self.validate_fields()?;
        let msg = self.canonical_signing_bytes()?;
        verify_strict_hex_sig(verifying_key, &msg, &self.sig)
    }
}

/// Verify a step-up human confirmation linked to an agent-originated parent envelope.
///
/// Preserves original `task_basis` (rejecting any backward escalation such as `autonomous -> human`),
/// enforces monotonic non-widening across all fields, and allows `child.consent_ref` to bind
/// `correlation.step_up_approval_ref` only when cryptographically correlated to `parent`.
pub fn verify_step_up_approval(
    parent: &TaskEnvelope,
    child: &TaskEnvelope,
    correlation: &StepUpCorrelation,
    verifying_key: &VerifyingKey,
    now_unix: Option<i64>,
) -> Result<(), ExecutionGateError> {
    parent.verify(verifying_key, now_unix)?;
    child.verify(verifying_key, now_unix)?;
    correlation.verify(verifying_key)?;

    let expected_parent_digest = sha256_hex(parent.sig.as_bytes());
    if !correlation
        .parent_sig_sha256
        .eq_ignore_ascii_case(&expected_parent_digest)
    {
        return Err(ExecutionGateError::CorrelationParentMismatch);
    }

    if correlation.original_task_basis != parent.task_basis
        || correlation.resulting_task_basis != parent.task_basis
        || child.task_basis != parent.task_basis
    {
        let attempted = if child.task_basis != parent.task_basis {
            child.task_basis.as_str()
        } else {
            correlation.resulting_task_basis.as_str()
        };
        return Err(ExecutionGateError::TaskOriginMutationForbidden {
            original: parent.task_basis.as_str(),
            attempted,
        });
    }

    if child.consent_ref.as_deref() != Some(correlation.step_up_approval_ref.as_str()) {
        return Err(ExecutionGateError::CorrelationApprovalMismatch);
    }

    if child.principal != parent.principal {
        return Err(EnvelopeError::WideningViolation {
            field: "principal",
            reason: format!(
                "principal mismatch: child '{}' != parent '{}'",
                child.principal, parent.principal
            ),
        }
        .into());
    }
    if child.task_iat < parent.task_iat {
        return Err(EnvelopeError::NonMonotonicTimestamp {
            parent_iat: parent.task_iat,
            child_iat: child.task_iat,
        }
        .into());
    }
    if child.action != parent.action {
        return Err(EnvelopeError::WideningViolation {
            field: "action",
            reason: format!(
                "action pivot forbidden: child '{}' != parent '{}'",
                child.action, parent.action
            ),
        }
        .into());
    }
    if child.payee != parent.payee {
        return Err(EnvelopeError::WideningViolation {
            field: "payee",
            reason: format!(
                "payee pivot forbidden: child '{}' != parent '{}'",
                child.payee, parent.payee
            ),
        }
        .into());
    }
    if child.currency != parent.currency {
        return Err(EnvelopeError::WideningViolation {
            field: "currency",
            reason: format!(
                "currency switch forbidden: child '{}' != parent '{}'",
                child.currency, parent.currency
            ),
        }
        .into());
    }
    if child.max_amount > parent.max_amount {
        return Err(EnvelopeError::WideningViolation {
            field: "max_amount",
            reason: format!(
                "amount widening forbidden: child {} > parent {}",
                child.max_amount, parent.max_amount
            ),
        }
        .into());
    }
    if child.expires_at > parent.expires_at {
        return Err(EnvelopeError::WideningViolation {
            field: "expires_at",
            reason: format!(
                "expiry extension forbidden: child {} > parent {}",
                child.expires_at, parent.expires_at
            ),
        }
        .into());
    }

    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThresholdComparison {
    /// Triggers approval/block only when variance is strictly greater than `threshold_pct` (`> 5%`).
    StrictlyGreater,
    /// Triggers approval/block when variance is greater than or equal to `threshold_pct` (`>= 5%`).
    GreaterOrEqual,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThresholdDecision {
    pub exceeds_threshold: bool,
    pub delta_cents: u64,
}

/// Deterministic integer-cent percentage boundary check (`draft-hamr-oauth-agent-delegation-05`).
///
/// Uses exact `u128` cross-multiplication (`delta * 100` vs `baseline * threshold_pct`)
/// with zero floating-point rounding drift.
pub fn evaluate_cent_threshold(
    baseline_cents: u64,
    proposed_cents: u64,
    threshold_pct: u64,
    comparison: ThresholdComparison,
) -> Result<ThresholdDecision, ExecutionGateError> {
    if baseline_cents == 0 {
        return Err(ExecutionGateError::ZeroBaseline);
    }
    let delta_cents = proposed_cents.abs_diff(baseline_cents);
    let lhs = u128::from(delta_cents) * 100;
    let rhs = u128::from(baseline_cents) * u128::from(threshold_pct);
    let exceeds_threshold = match comparison {
        ThresholdComparison::StrictlyGreater => lhs > rhs,
        ThresholdComparison::GreaterOrEqual => lhs >= rhs,
    };
    Ok(ThresholdDecision {
        exceeds_threshold,
        delta_cents,
    })
}
