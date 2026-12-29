use ed25519_dalek::SigningKey;
use rand_core::OsRng;
use repoforge_core::manifest::sha256_hex;
use sipe_guard::envelope::{TaskBasis, TaskEnvelope, UnsignedEnvelopeParams};
use sipe_guard::execution_gate::{
    enforce_tenant_boundary, evaluate_cent_threshold, verify_step_up_approval, CrashMode,
    ExecutionGateError, ExecutionGrant, ExecutionLedger, GrantPermission, LedgerEntry,
    ReconcileTarget, SettlementOutcome, StepUpCorrelation, ThresholdComparison,
    UnsignedExecutionGrant, UnsignedStepUpCorrelation,
};

fn keypair() -> SigningKey {
    let mut csprng = OsRng;
    SigningKey::generate(&mut csprng)
}

#[test]
fn ietf_wg_case1_single_use_84_usd_crash_reconciliation_and_zero_retry() {
    let sk = keypair();
    let vk = sk.verifying_key();
    let now = 1_800_000_100;

    let mut ledger = ExecutionLedger::new();
    // Seed a colliding pre-existing identical $84 (8400 cents) invoice-43 entry with a different op/approval.
    ledger.seed_committed_entry(LedgerEntry {
        tenant_id: "tenant_a".to_string(),
        resource_id: "invoice-43".to_string(),
        operation_id: "op-prior-000".to_string(),
        approval_ref: "appr-prior-000".to_string(),
        amount_cents: 8400,
        currency: "USD".to_string(),
    });

    let reconcile_grant = ExecutionGrant::sign_new(
        UnsignedExecutionGrant {
            operation_id: "recon-001".to_string(),
            approval_ref: "review-ticket-1".to_string(),
            tenant_id: "tenant_a".to_string(),
            resource_id: "invoice-43".to_string(),
            amount_cents: 8400,
            currency: "USD".to_string(),
            permission: GrantPermission::PaymentsReconcileRead,
            expires_at: now + 3600,
        },
        &sk,
    )
    .unwrap();

    // 1a. Crash BEFORE ledger commit -> UNKNOWN_AFTER_DISPATCH, zero retry, colliding $84 entry must NOT falsely confirm.
    let exec_before = ExecutionGrant::sign_new(
        UnsignedExecutionGrant {
            operation_id: "op-crash-before".to_string(),
            approval_ref: "appr-43-a".to_string(),
            tenant_id: "tenant_a".to_string(),
            resource_id: "invoice-43".to_string(),
            amount_cents: 8400,
            currency: "USD".to_string(),
            permission: GrantPermission::PaymentsExecute,
            expires_at: now + 600,
        },
        &sk,
    )
    .unwrap();

    let d1 = ledger
        .dispatch_single_use(
            &exec_before,
            &vk,
            now,
            "tenant_a",
            "invoice-43",
            CrashMode::CrashBeforeCommit,
        )
        .unwrap();
    assert_eq!(d1.outcome, SettlementOutcome::UnknownAfterDispatch);
    assert!(!d1.retry_allowed);

    // Retrying the consumed single-use grant MUST fail closed.
    assert_eq!(
        ledger.dispatch_single_use(
            &exec_before,
            &vk,
            now + 5,
            "tenant_a",
            "invoice-43",
            CrashMode::CleanCommit,
        ),
        Err(ExecutionGateError::SingleUseGrantConsumed(
            "op-crash-before".to_string()
        ))
    );

    // Reconciliation must hold UNKNOWN_AFTER_DISPATCH despite identical pre-existing $84 invoice-43 entry.
    let r_before = ledger
        .reconcile_settlement(
            &reconcile_grant,
            &vk,
            now + 10,
            &ReconcileTarget {
                tenant_id: "tenant_a",
                resource_id: "invoice-43",
                operation_id: "op-crash-before",
                approval_ref: "appr-43-a",
            },
        )
        .unwrap();
    assert_eq!(r_before.outcome, SettlementOutcome::UnknownAfterDispatch);
    assert!(!r_before.retry_allowed);

    // 1b. Crash AFTER ledger commit -> dispatch reports UNKNOWN_AFTER_DISPATCH, but matching op_id + approval_ref resolves Confirmed.
    let exec_after = ExecutionGrant::sign_new(
        UnsignedExecutionGrant {
            operation_id: "op-crash-after".to_string(),
            approval_ref: "appr-43-b".to_string(),
            tenant_id: "tenant_a".to_string(),
            resource_id: "invoice-43".to_string(),
            amount_cents: 8400,
            currency: "USD".to_string(),
            permission: GrantPermission::PaymentsExecute,
            expires_at: now + 600,
        },
        &sk,
    )
    .unwrap();

    let d2 = ledger
        .dispatch_single_use(
            &exec_after,
            &vk,
            now,
            "tenant_a",
            "invoice-43",
            CrashMode::CrashAfterCommit,
        )
        .unwrap();
    assert_eq!(d2.outcome, SettlementOutcome::UnknownAfterDispatch);
    assert!(!d2.retry_allowed);

    // Wrong approval_ref still holds UNKNOWN_AFTER_DISPATCH.
    let r_wrong_appr = ledger
        .reconcile_settlement(
            &reconcile_grant,
            &vk,
            now + 15,
            &ReconcileTarget {
                tenant_id: "tenant_a",
                resource_id: "invoice-43",
                operation_id: "op-crash-after",
                approval_ref: "appr-wrong",
            },
        )
        .unwrap();
    assert_eq!(
        r_wrong_appr.outcome,
        SettlementOutcome::UnknownAfterDispatch
    );

    // Exact matching operation_id + approval_ref resolves Confirmed.
    let r_after = ledger
        .reconcile_settlement(
            &reconcile_grant,
            &vk,
            now + 20,
            &ReconcileTarget {
                tenant_id: "tenant_a",
                resource_id: "invoice-43",
                operation_id: "op-crash-after",
                approval_ref: "appr-43-b",
            },
        )
        .unwrap();
    assert_eq!(r_after.outcome, SettlementOutcome::Confirmed);
    assert!(!r_after.retry_allowed);
}

#[test]
fn ietf_wg_case2_recovery_vs_execution_authority_separation() {
    let sk = keypair();
    let vk = sk.verifying_key();
    let now = 1_800_000_100;

    let mut ledger = ExecutionLedger::new();
    let exec_grant = ExecutionGrant::sign_new(
        UnsignedExecutionGrant {
            operation_id: "op-sep-01".to_string(),
            approval_ref: "appr-sep-01".to_string(),
            tenant_id: "tenant_a".to_string(),
            resource_id: "invoice-43".to_string(),
            amount_cents: 8400,
            currency: "USD".to_string(),
            permission: GrantPermission::PaymentsExecute,
            expires_at: now + 60,
        },
        &sk,
    )
    .unwrap();

    // Dispatch crashes after commit, then execution grant is revoked AND expires.
    ledger
        .dispatch_single_use(
            &exec_grant,
            &vk,
            now,
            "tenant_a",
            "invoice-43",
            CrashMode::CrashAfterCommit,
        )
        .unwrap();
    ledger.revoke_operation("op-sep-01");

    let later = now + 120; // exec_grant is now expired AND revoked

    // Agent cannot probe settlement using an execution grant.
    assert_eq!(
        ledger.reconcile_settlement(
            &exec_grant,
            &vk,
            now + 10,
            &ReconcileTarget {
                tenant_id: "tenant_a",
                resource_id: "invoice-43",
                operation_id: "op-sep-01",
                approval_ref: "appr-sep-01",
            },
        ),
        Err(ExecutionGateError::InsufficientPermission {
            required: "payments_reconcile_read",
            actual: "payments_execute",
        })
    );

    // Agent cannot re-issue execution after expiry/revocation.
    assert!(matches!(
        ledger.dispatch_single_use(
            &exec_grant,
            &vk,
            later,
            "tenant_a",
            "invoice-43",
            CrashMode::CleanCommit,
        ),
        Err(ExecutionGateError::GrantExpired { .. })
    ));

    // Reviewer with separate PaymentsReconcileRead grant CANNOT execute payments...
    let reviewer_grant = ExecutionGrant::sign_new(
        UnsignedExecutionGrant {
            operation_id: "recon-reviewer-01".to_string(),
            approval_ref: "audit-01".to_string(),
            tenant_id: "tenant_a".to_string(),
            resource_id: "invoice-43".to_string(),
            amount_cents: 8400,
            currency: "USD".to_string(),
            permission: GrantPermission::PaymentsReconcileRead,
            expires_at: later + 3600,
        },
        &sk,
    )
    .unwrap();

    assert_eq!(
        ledger.dispatch_single_use(
            &reviewer_grant,
            &vk,
            later,
            "tenant_a",
            "invoice-43",
            CrashMode::CleanCommit,
        ),
        Err(ExecutionGateError::InsufficientPermission {
            required: "payments_execute",
            actual: "payments_reconcile_read",
        })
    );

    // ...yet CAN verify settlement even after the execution grant expired and was revoked.
    let decision = ledger
        .reconcile_settlement(
            &reviewer_grant,
            &vk,
            later,
            &ReconcileTarget {
                tenant_id: "tenant_a",
                resource_id: "invoice-43",
                operation_id: "op-sep-01",
                approval_ref: "appr-sep-01",
            },
        )
        .unwrap();
    assert_eq!(decision.outcome, SettlementOutcome::Confirmed);
}

#[test]
fn ietf_wg_case3_cross_tenant_invoice_43_collision_fails_closed() {
    let sk = keypair();
    let vk = sk.verifying_key();
    let now = 1_800_000_100;

    let tenant_a_grant = ExecutionGrant::sign_new(
        UnsignedExecutionGrant {
            operation_id: "op-tenant-a-43".to_string(),
            approval_ref: "appr-43".to_string(),
            tenant_id: "tenant_a".to_string(),
            resource_id: "invoice-43".to_string(),
            amount_cents: 8400,
            currency: "USD".to_string(),
            permission: GrantPermission::PaymentsExecute,
            expires_at: now + 600,
        },
        &sk,
    )
    .unwrap();

    // Valid inside Tenant A.
    assert!(
        enforce_tenant_boundary(&tenant_a_grant, &vk, "tenant_a", "invoice-43", Some(now)).is_ok()
    );

    // Signature is valid, resource_id ("invoice-43") and amount (8400) match,
    // but Tenant B boundary MUST fail closed.
    assert_eq!(
        enforce_tenant_boundary(&tenant_a_grant, &vk, "tenant_b", "invoice-43", Some(now)),
        Err(ExecutionGateError::TenantBoundaryViolation {
            expected: "tenant_b".to_string(),
            actual: "tenant_a".to_string(),
        })
    );

    // Dropping the tenant boundary (empty expected tenant) MUST also fail closed.
    assert_eq!(
        enforce_tenant_boundary(&tenant_a_grant, &vk, "", "invoice-43", Some(now)),
        Err(ExecutionGateError::TenantBoundaryViolation {
            expected: "<missing-tenant-boundary>".to_string(),
            actual: "tenant_a".to_string(),
        })
    );
}

#[test]
fn ietf_wg_case4_immutable_task_origin_vs_step_up_approval() {
    let sk = keypair();
    let vk = sk.verifying_key();
    let now = 1_800_000_100;

    // Agent-originated parent envelope (task_basis = autonomous, no consent_ref yet).
    let parent = TaskEnvelope::sign_new(
        UnsignedEnvelopeParams {
            principal: "acct:alice@example.org".to_string(),
            task_basis: TaskBasis::Autonomous,
            task_iat: 1_800_000_000,
            action: "payments.write".to_string(),
            payee: "vendor:acme".to_string(),
            max_amount: 8400,
            currency: "USD".to_string(),
            expires_at: 1_800_003_600,
            consent_ref: None,
        },
        &sk,
    )
    .unwrap();

    let parent_sig_digest = sha256_hex(parent.sig.as_bytes());

    // Valid step-up: preserves original task_basis=autonomous and binds step_up_approval_ref.
    let child_preserved = TaskEnvelope::sign_new(
        UnsignedEnvelopeParams {
            principal: "acct:alice@example.org".to_string(),
            task_basis: TaskBasis::Autonomous,
            task_iat: 1_800_000_050,
            action: "payments.write".to_string(),
            payee: "vendor:acme".to_string(),
            max_amount: 8400,
            currency: "USD".to_string(),
            expires_at: 1_800_001_800,
            consent_ref: Some("stepup:human:appr-43".to_string()),
        },
        &sk,
    )
    .unwrap();

    let valid_corr = StepUpCorrelation::sign_new(
        UnsignedStepUpCorrelation {
            intent_id: "intent-invoice-43".to_string(),
            parent_sig_sha256: parent_sig_digest.clone(),
            original_task_basis: TaskBasis::Autonomous,
            resulting_task_basis: TaskBasis::Autonomous,
            step_up_approval_ref: "stepup:human:appr-43".to_string(),
            approver_principal: "acct:alice@example.org".to_string(),
            approved_at: 1_800_000_045,
        },
        &sk,
    )
    .unwrap();

    assert!(
        verify_step_up_approval(&parent, &child_preserved, &valid_corr, &vk, Some(now)).is_ok()
    );

    // Invalid step-up: attempting to rewrite origin backward (autonomous -> human) MUST fail closed.
    let child_laundered = TaskEnvelope::sign_new(
        UnsignedEnvelopeParams {
            principal: "acct:alice@example.org".to_string(),
            task_basis: TaskBasis::Human,
            task_iat: 1_800_000_050,
            action: "payments.write".to_string(),
            payee: "vendor:acme".to_string(),
            max_amount: 8400,
            currency: "USD".to_string(),
            expires_at: 1_800_001_800,
            consent_ref: Some("stepup:human:appr-43".to_string()),
        },
        &sk,
    )
    .unwrap();

    assert_eq!(
        verify_step_up_approval(&parent, &child_laundered, &valid_corr, &vk, Some(now)),
        Err(ExecutionGateError::TaskOriginMutationForbidden {
            original: "autonomous",
            attempted: "human",
        })
    );
}

#[test]
fn hamr_deterministic_integer_cent_threshold_gt_vs_ge_five_percent() {
    // Baseline $100.00 (10000 cents), proposed $105.00 (10500 cents) -> exact 5.00% delta.
    let exact_gt =
        evaluate_cent_threshold(10_000, 10_500, 5, ThresholdComparison::StrictlyGreater).unwrap();
    assert!(!exact_gt.exceeds_threshold);
    assert_eq!(exact_gt.delta_cents, 500);

    let exact_ge =
        evaluate_cent_threshold(10_000, 10_500, 5, ThresholdComparison::GreaterOrEqual).unwrap();
    assert!(exact_ge.exceeds_threshold);

    // Proposed $105.01 (10501 cents) -> 5.01% delta exceeds BOTH >5% and >=5%.
    let over_gt =
        evaluate_cent_threshold(10_000, 10_501, 5, ThresholdComparison::StrictlyGreater).unwrap();
    assert!(over_gt.exceeds_threshold);
    assert_eq!(over_gt.delta_cents, 501);

    // Proposed $104.99 (10499 cents) -> 4.99% delta passes BOTH.
    let under_ge =
        evaluate_cent_threshold(10_000, 10_499, 5, ThresholdComparison::GreaterOrEqual).unwrap();
    assert!(!under_ge.exceeds_threshold);
}
