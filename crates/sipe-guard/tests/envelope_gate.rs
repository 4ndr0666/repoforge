use ed25519_dalek::SigningKey;
use rand_core::OsRng;
use serde_json::{json, Value};
use sipe_guard::envelope::{
    enforce_consent_ref, narrow, narrow_json, parse_envelope_strict, parse_envelope_value,
    verify_and_enforce_consent_ref, EnvelopeError, TaskBasis, TaskEnvelope, UnsignedEnvelopeParams,
    ALLOWED_ENVELOPE_KEYS, ENVELOPE_DOMAIN_PREFIX,
};
use sipe_guard::{GuardConfig, SipeGuardEngine};

fn sample_keypair() -> (SigningKey, String) {
    let mut csprng = OsRng;
    let sk = SigningKey::generate(&mut csprng);
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());
    (sk, pk_hex)
}

fn base_payment_params() -> UnsignedEnvelopeParams {
    UnsignedEnvelopeParams {
        principal: "acct:alice@example.org".to_string(),
        task_basis: TaskBasis::Human,
        task_iat: 1_800_000_000,
        action: "payments.write".to_string(),
        payee: "vendor:acme-supplies".to_string(),
        max_amount: 100,
        currency: "USD".to_string(),
        expires_at: 1_800_003_600,
        consent_ref: Some("consent:pay:001".to_string()),
    }
}

#[test]
fn canonical_envelope_sign_verify_and_exact_ten_keys() {
    let (sk, _) = sample_keypair();
    let vk = sk.verifying_key();
    let env = TaskEnvelope::sign_new(base_payment_params(), &sk).expect("sign envelope");

    // Passes strict Ed25519 verification before expiry.
    assert!(env.verify(&vk, Some(1_800_000_100)).is_ok());

    // Exact 10 keys present in serialized JSON.
    let val: Value = serde_json::to_value(&env).expect("to_value");
    let map = val.as_object().expect("json object");
    assert_eq!(map.len(), 10);
    for key in ALLOWED_ENVELOPE_KEYS {
        assert!(map.contains_key(key), "missing key '{key}'");
    }

    // Canonical signing bytes start with domain prefix and contain sorted-key JSON without `sig`.
    let bytes = env.canonical_signing_bytes().expect("canonical bytes");
    assert!(bytes.starts_with(ENVELOPE_DOMAIN_PREFIX));
    let json_part = std::str::from_utf8(&bytes[ENVELOPE_DOMAIN_PREFIX.len()..]).unwrap();
    assert_eq!(
        json_part,
        r#"{"action":"payments.write","consent_ref":"consent:pay:001","currency":"USD","expires_at":1800003600,"max_amount":100,"payee":"vendor:acme-supplies","principal":"acct:alice@example.org","task_basis":"human","task_iat":1800000000}"#
    );

    // Strict JSON round-trip succeeds.
    let raw = serde_json::to_string(&env).unwrap();
    let parsed = parse_envelope_strict(&raw).expect("parse strict");
    assert_eq!(parsed, env);
    assert!(parsed.verify(&vk, Some(1_800_000_100)).is_ok());
}

#[test]
fn tampered_fields_bad_signature_wrong_key_and_expiry_fail_closed() {
    let (sk, _) = sample_keypair();
    let (other_sk, _) = sample_keypair();
    let vk = sk.verifying_key();
    let env = TaskEnvelope::sign_new(base_payment_params(), &sk).expect("sign envelope");

    // Wrong verifying key rejected.
    assert_eq!(
        env.verify(&other_sk.verifying_key(), Some(1_800_000_100)),
        Err(EnvelopeError::SignatureVerificationFailed)
    );

    // Expired envelope rejected.
    assert!(matches!(
        env.verify(&vk, Some(1_800_003_600)),
        Err(EnvelopeError::Expired { .. })
    ));

    // Malformed / empty signature rejected.
    let mut empty_sig = env.clone();
    empty_sig.sig = String::new();
    assert!(matches!(
        empty_sig.verify(&vk, None),
        Err(EnvelopeError::MalformedSignature(_))
    ));

    let mut short_sig = env.clone();
    short_sig.sig = "deadbeef".to_string();
    assert!(matches!(
        short_sig.verify(&vk, None),
        Err(EnvelopeError::MalformedSignature(_))
    ));

    // Tampering with any signed field fails closed.
    let mut tampered_amount = env.clone();
    tampered_amount.max_amount = 500;
    assert_eq!(
        tampered_amount.verify(&vk, None),
        Err(EnvelopeError::SignatureVerificationFailed)
    );

    let mut tampered_payee = env.clone();
    tampered_payee.payee = "vendor:attacker".to_string();
    assert_eq!(
        tampered_payee.verify(&vk, None),
        Err(EnvelopeError::SignatureVerificationFailed)
    );

    let mut tampered_principal = env.clone();
    tampered_principal.principal = "acct:mallory@example.org".to_string();
    assert_eq!(
        tampered_principal.verify(&vk, None),
        Err(EnvelopeError::SignatureVerificationFailed)
    );

    let mut tampered_expires = env.clone();
    tampered_expires.expires_at += 60;
    assert_eq!(
        tampered_expires.verify(&vk, None),
        Err(EnvelopeError::SignatureVerificationFailed)
    );

    let mut tampered_consent = env;
    tampered_consent.consent_ref = Some("consent:record:42".to_string());
    assert_eq!(
        tampered_consent.verify(&vk, None),
        Err(EnvelopeError::SignatureVerificationFailed)
    );
}

#[test]
fn undeclared_and_duplicate_keys_fail_closed_per_task_basis_5_2_4() {
    let (sk, pk_hex) = sample_keypair();
    let parent = TaskEnvelope::sign_new(base_payment_params(), &sk).unwrap();
    let mut child_params = base_payment_params();
    child_params.max_amount = 50;
    let child = TaskEnvelope::sign_new(child_params, &sk).unwrap();

    // Inject undeclared key into child JSON (draft-cadena-oauth-task-basis-02 §5.2.4).
    let mut child_val: Value = serde_json::to_value(&child).unwrap();
    child_val
        .as_object_mut()
        .unwrap()
        .insert("extra_scope".to_string(), json!("admin.all"));

    assert_eq!(
        parse_envelope_value(&child_val),
        Err(EnvelopeError::UndeclaredKey("extra_scope".to_string()))
    );

    let parent_json = serde_json::to_string(&parent).unwrap();
    let child_with_extra = serde_json::to_string(&child_val).unwrap();
    assert_eq!(
        narrow_json(
            &parent_json,
            &child_with_extra,
            &pk_hex,
            Some(1_800_000_100)
        ),
        Err(EnvelopeError::UndeclaredKey("extra_scope".to_string()))
    );

    // Duplicate key smuggling in raw JSON fails closed.
    let dup_json = format!(
        r#"{{"principal":"acct:alice@example.org","principal":"acct:evil@example.org","task_basis":"human","task_iat":1800000000,"action":"payments.write","payee":"vendor:acme-supplies","max_amount":50,"currency":"USD","expires_at":1800003600,"consent_ref":"consent:pay:001","sig":"{}"}}"#,
        child.sig
    );
    assert!(matches!(
        parse_envelope_strict(&dup_json),
        Err(EnvelopeError::InvalidJson(_))
    ));
}

#[test]
fn monotonic_narrow_allows_usd_100_to_50_and_blocks_all_widening() {
    let (sk, _) = sample_keypair();
    let vk = sk.verifying_key();
    let parent = TaskEnvelope::sign_new(base_payment_params(), &sk).unwrap();

    // Valid §5.2.5 narrowing: USD 100 -> USD 50, shorter expiry, Human -> Delegated, same consent_ref.
    let mut valid_child_params = base_payment_params();
    valid_child_params.task_basis = TaskBasis::Delegated;
    valid_child_params.task_iat = 1_800_000_060;
    valid_child_params.max_amount = 50;
    valid_child_params.expires_at = 1_800_001_800;
    let valid_child = TaskEnvelope::sign_new(valid_child_params.clone(), &sk).unwrap();
    assert!(narrow(&parent, &valid_child, &vk, Some(1_800_000_120)).is_ok());

    // Dropping consent_ref (Some -> None) is monotonic narrowing and allowed.
    let mut dropped_consent = valid_child_params.clone();
    dropped_consent.consent_ref = None;
    let dropped_child = TaskEnvelope::sign_new(dropped_consent, &sk).unwrap();
    assert!(narrow(&parent, &dropped_child, &vk, Some(1_800_000_120)).is_ok());

    // Widening max_amount (100 -> 150) fails closed.
    let mut wide_amount = base_payment_params();
    wide_amount.max_amount = 150;
    let child_wide_amount = TaskEnvelope::sign_new(wide_amount, &sk).unwrap();
    assert!(matches!(
        narrow(&parent, &child_wide_amount, &vk, None),
        Err(EnvelopeError::WideningViolation {
            field: "max_amount",
            ..
        })
    ));

    // Extending expires_at fails closed.
    let mut wide_exp = base_payment_params();
    wide_exp.expires_at = 1_800_007_200;
    let child_wide_exp = TaskEnvelope::sign_new(wide_exp, &sk).unwrap();
    assert!(matches!(
        narrow(&parent, &child_wide_exp, &vk, None),
        Err(EnvelopeError::WideningViolation {
            field: "expires_at",
            ..
        })
    ));

    // Swapping payee fails closed.
    let mut pivot_payee = base_payment_params();
    pivot_payee.payee = "vendor:mallory".to_string();
    let child_pivot_payee = TaskEnvelope::sign_new(pivot_payee, &sk).unwrap();
    assert!(matches!(
        narrow(&parent, &child_pivot_payee, &vk, None),
        Err(EnvelopeError::WideningViolation { field: "payee", .. })
    ));

    // Swapping principal fails closed.
    let mut pivot_principal = base_payment_params();
    pivot_principal.principal = "acct:bob@example.org".to_string();
    let child_pivot_principal = TaskEnvelope::sign_new(pivot_principal, &sk).unwrap();
    assert!(matches!(
        narrow(&parent, &child_pivot_principal, &vk, None),
        Err(EnvelopeError::WideningViolation {
            field: "principal",
            ..
        })
    ));

    // Swapping action fails closed.
    let mut pivot_action = base_payment_params();
    pivot_action.action = "records.read".to_string();
    let child_pivot_action = TaskEnvelope::sign_new(pivot_action, &sk).unwrap();
    assert!(matches!(
        narrow(&parent, &child_pivot_action, &vk, None),
        Err(EnvelopeError::WideningViolation {
            field: "action",
            ..
        })
    ));

    // Switching currency fails closed.
    let mut pivot_currency = base_payment_params();
    pivot_currency.currency = "EUR".to_string();
    let child_pivot_currency = TaskEnvelope::sign_new(pivot_currency, &sk).unwrap();
    assert!(matches!(
        narrow(&parent, &child_pivot_currency, &vk, None),
        Err(EnvelopeError::WideningViolation {
            field: "currency",
            ..
        })
    ));

    // Escalating task_basis (Delegated -> Human) fails closed.
    let mut escalated = base_payment_params();
    escalated.task_basis = TaskBasis::Human;
    escalated.task_iat = 1_800_000_120;
    escalated.max_amount = 25;
    escalated.expires_at = 1_800_001_000;
    let child_escalated = TaskEnvelope::sign_new(escalated, &sk).unwrap();
    assert!(matches!(
        narrow(&valid_child, &child_escalated, &vk, None),
        Err(EnvelopeError::WideningViolation {
            field: "task_basis",
            ..
        })
    ));

    // Regressing task_iat fails closed.
    let mut older_iat = base_payment_params();
    older_iat.task_iat = 1_799_999_999;
    let child_older_iat = TaskEnvelope::sign_new(older_iat, &sk).unwrap();
    assert!(matches!(
        narrow(&parent, &child_older_iat, &vk, None),
        Err(EnvelopeError::NonMonotonicTimestamp { .. })
    ));

    // Fabricating consent_ref when parent had None fails closed.
    let mut no_consent_parent_params = base_payment_params();
    no_consent_parent_params.consent_ref = None;
    let no_consent_parent = TaskEnvelope::sign_new(no_consent_parent_params, &sk).unwrap();
    assert!(matches!(
        narrow(&no_consent_parent, &valid_child, &vk, None),
        Err(EnvelopeError::WideningViolation {
            field: "consent_ref",
            ..
        })
    ));

    // Pivoting consent_ref (pay:001 -> record:42) fails closed.
    let mut swapped_consent = base_payment_params();
    swapped_consent.consent_ref = Some("consent:record:42".to_string());
    let child_swapped_consent = TaskEnvelope::sign_new(swapped_consent, &sk).unwrap();
    assert!(matches!(
        narrow(&parent, &child_swapped_consent, &vk, None),
        Err(EnvelopeError::WideningViolation {
            field: "consent_ref",
            ..
        })
    ));
}

#[test]
fn record_42_consent_ref_gate_per_task_basis_6_2() {
    let (sk, _) = sample_keypair();
    let vk = sk.verifying_key();

    // task_basis=human WITHOUT consent_ref MUST NOT authorize reading Record 42.
    let human_no_consent = TaskEnvelope::sign_new(
        UnsignedEnvelopeParams {
            principal: "acct:alice@example.org".to_string(),
            task_basis: TaskBasis::Human,
            task_iat: 1_800_000_000,
            action: "records.read".to_string(),
            payee: "record:42".to_string(),
            max_amount: 0,
            currency: "XXX".to_string(),
            expires_at: 1_800_003_600,
            consent_ref: None,
        },
        &sk,
    )
    .unwrap();

    assert_eq!(
        verify_and_enforce_consent_ref(&human_no_consent, &vk, "consent:record:42", None),
        Err(EnvelopeError::MissingConsentRef {
            task_basis: "human",
            required: "consent:record:42".to_string(),
        })
    );

    // Wrong consent_ref rejected even with task_basis=human.
    let human_wrong_consent = TaskEnvelope::sign_new(
        UnsignedEnvelopeParams {
            principal: "acct:alice@example.org".to_string(),
            task_basis: TaskBasis::Human,
            task_iat: 1_800_000_000,
            action: "records.read".to_string(),
            payee: "record:42".to_string(),
            max_amount: 0,
            currency: "XXX".to_string(),
            expires_at: 1_800_003_600,
            consent_ref: Some("consent:record:99".to_string()),
        },
        &sk,
    )
    .unwrap();

    assert_eq!(
        enforce_consent_ref(&human_wrong_consent, "consent:record:42"),
        Err(EnvelopeError::ConsentRefMismatch {
            required: "consent:record:42".to_string(),
            actual: "consent:record:99".to_string(),
        })
    );

    // Matching signed consent_ref passes.
    let human_valid_consent = TaskEnvelope::sign_new(
        UnsignedEnvelopeParams {
            principal: "acct:alice@example.org".to_string(),
            task_basis: TaskBasis::Human,
            task_iat: 1_800_000_000,
            action: "records.read".to_string(),
            payee: "record:42".to_string(),
            max_amount: 0,
            currency: "XXX".to_string(),
            expires_at: 1_800_003_600,
            consent_ref: Some("consent:record:42".to_string()),
        },
        &sk,
    )
    .unwrap();

    assert!(verify_and_enforce_consent_ref(
        &human_valid_consent,
        &vk,
        "consent:record:42",
        Some(1_800_000_100),
    )
    .is_ok());
}

#[tokio::test]
async fn server_envelope_endpoints_enforce_pinned_key_narrow_and_consent_gate() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    async fn http_post(addr: std::net::SocketAddr, path: &str, body: &str) -> String {
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let mut s = TcpStream::connect(addr).await.expect("connect guard");
        s.write_all(req.as_bytes()).await.expect("write http");
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.expect("read http");
        String::from_utf8_lossy(&buf).to_string()
    }

    let (sk, pk_hex) = sample_keypair();
    let engine = SipeGuardEngine::new(GuardConfig {
        origin_a_authority: "127.0.0.1:9001".to_string(),
        origin_b_authority: "127.0.0.1:9002".to_string(),
        allowed_egress_authorities: vec!["127.0.0.1:9001".to_string()],
        signing_pubkey_hex: Some(pk_hex),
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, sipe_guard::server::build_router(engine)).await;
    });

    let parent = TaskEnvelope::sign_new(base_payment_params(), &sk).unwrap();
    let mut child_params = base_payment_params();
    child_params.max_amount = 50;
    let child = TaskEnvelope::sign_new(child_params, &sk).unwrap();

    // 1. POST /guard/envelope/verify valid -> 200 PASS
    let verify_ok = http_post(
        addr,
        "/guard/envelope/verify",
        &serde_json::to_string(&json!({ "envelope": parent, "now_unix": 1_800_000_100 })).unwrap(),
    )
    .await;
    assert!(verify_ok.starts_with("HTTP/1.1 200 OK"));
    assert!(verify_ok.contains("x-repoforge-verdict: PASS"));

    // 2. POST /guard/envelope/narrow USD 100 -> USD 50 -> 200 PASS
    let narrow_ok = http_post(
        addr,
        "/guard/envelope/narrow",
        &serde_json::to_string(
            &json!({ "parent": parent, "child": child, "now_unix": 1_800_000_100 }),
        )
        .unwrap(),
    )
    .await;
    assert!(narrow_ok.starts_with("HTTP/1.1 200 OK"));

    // 3. POST /guard/envelope/narrow widening (USD 50 -> USD 100) -> 403 ENVELOPE_NARROW_VIOLATION
    let narrow_bad = http_post(
        addr,
        "/guard/envelope/narrow",
        &serde_json::to_string(
            &json!({ "parent": child, "child": parent, "now_unix": 1_800_000_100 }),
        )
        .unwrap(),
    )
    .await;
    assert!(narrow_bad.starts_with("HTTP/1.1 403 Forbidden"));
    assert!(narrow_bad.contains("ENVELOPE_NARROW_VIOLATION"));

    // 4. POST /guard/envelope/consent-gate Record 42 without consent_ref -> 403 CONSENT_REF_REQUIRED
    let rec42_no_consent = TaskEnvelope::sign_new(
        UnsignedEnvelopeParams {
            principal: "acct:alice@example.org".to_string(),
            task_basis: TaskBasis::Human,
            task_iat: 1_800_000_000,
            action: "records.read".to_string(),
            payee: "record:42".to_string(),
            max_amount: 0,
            currency: "XXX".to_string(),
            expires_at: 1_800_003_600,
            consent_ref: None,
        },
        &sk,
    )
    .unwrap();
    let consent_bad = http_post(
        addr,
        "/guard/envelope/consent-gate",
        &serde_json::to_string(&json!({
            "envelope": rec42_no_consent,
            "required_consent_ref": "consent:record:42",
            "now_unix": 1_800_000_100
        }))
        .unwrap(),
    )
    .await;
    assert!(consent_bad.starts_with("HTTP/1.1 403 Forbidden"));
    assert!(consent_bad.contains("CONSENT_REF_REQUIRED"));

    handle.abort();
}
