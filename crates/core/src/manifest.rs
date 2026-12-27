use crate::verdict::{AdapterKind, HostOs, Verdict};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ManifestError {
    #[error("failed to parse manifest TOML: {0}")]
    TomlParse(#[from] toml::de::Error),
    #[error("invalid schema_version '{0}'; expected '1.0'")]
    InvalidSchemaVersion(String),
    #[error("invalid commit_sha '{0}'; must be a 40-character lowercase hex Git SHA")]
    InvalidCommitSha(String),
    #[error("os_matrix must declare at least one supported OS")]
    EmptyOsMatrix,
    #[error("invalid budget_cap_usd ({0}); must be finite and non-negative")]
    InvalidBudget(f64),
    #[error("reference_only adapter forbids provision_cmd or smoke_probe_cmd execution")]
    ReferenceOnlyExecutionForbidden,
    #[error("required field '{0}' must not be empty")]
    EmptyRequiredField(&'static str),
    #[error("I/O error: {0}")]
    Io(String),
    #[error("missing detached Ed25519 signature for manifest '{0}'")]
    MissingDetachedSignature(String),
    #[error("missing Ed25519 verifying key for manifest '{0}'")]
    MissingVerifyingKey(String),
    #[error("invalid hex signature or public key: {0}")]
    HexDecode(#[from] hex::FromHexError),
    #[error("Ed25519 cryptographic signature verification failed")]
    SignatureVerificationFailed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RepoManifest {
    pub schema_version: String,
    pub id: String,
    pub name: String,
    pub category: String,
    pub subcategory: String,
    pub episode: String,
    pub repo_url: String,
    pub commit_sha: String,
    pub adapter: AdapterKind,
    pub os_matrix: Vec<HostOs>,
    #[serde(default)]
    pub required_env_keys: Vec<String>,
    #[serde(default)]
    pub declared_egress_domains: Vec<String>,
    #[serde(default = "default_budget_cap")]
    pub budget_cap_usd: f64,
    #[serde(default)]
    pub preflight_binaries: Vec<String>,
    #[serde(default)]
    pub provision_cmd: Option<Vec<String>>,
    #[serde(default)]
    pub smoke_probe_cmd: Option<Vec<String>>,
    #[serde(default)]
    pub notes: Option<String>,
}

fn default_budget_cap() -> f64 {
    0.50
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PreflightDisclosure {
    pub manifest_id: String,
    pub repo_url: String,
    pub notes: Option<String>,
    pub commit_sha: String,
    pub manifest_sha256: String,
    pub adapter: AdapterKind,
    pub supported_oses: Vec<HostOs>,
    pub required_env_keys: Vec<String>,
    pub declared_egress_domains: Vec<String>,
    pub preflight_binaries: Vec<String>,
    pub budget_cap_usd: f64,
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

pub fn is_valid_commit_sha(sha: &str) -> bool {
    sha.len() == 40
        && sha
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl RepoManifest {
    pub fn parse_and_validate(raw_toml: &str) -> Result<Self, ManifestError> {
        let m: RepoManifest = toml::from_str(raw_toml)?;
        m.validate()?;
        Ok(m)
    }

    pub fn validate(&self) -> Result<(), ManifestError> {
        if self.schema_version != "1.0" {
            return Err(ManifestError::InvalidSchemaVersion(
                self.schema_version.clone(),
            ));
        }
        if self.id.trim().is_empty() {
            return Err(ManifestError::EmptyRequiredField("id"));
        }
        if self.name.trim().is_empty() {
            return Err(ManifestError::EmptyRequiredField("name"));
        }
        if self.repo_url.trim().is_empty() {
            return Err(ManifestError::EmptyRequiredField("repo_url"));
        }
        if !is_valid_commit_sha(&self.commit_sha) {
            return Err(ManifestError::InvalidCommitSha(self.commit_sha.clone()));
        }
        if self.os_matrix.is_empty() {
            return Err(ManifestError::EmptyOsMatrix);
        }
        if !self.budget_cap_usd.is_finite() || self.budget_cap_usd < 0.0 {
            return Err(ManifestError::InvalidBudget(self.budget_cap_usd));
        }
        if self.adapter == AdapterKind::ReferenceOnly
            && (self.provision_cmd.is_some() || self.smoke_probe_cmd.is_some())
        {
            return Err(ManifestError::ReferenceOnlyExecutionForbidden);
        }
        if let Some(cmd) = &self.provision_cmd {
            if cmd.is_empty() || cmd[0].trim().is_empty() {
                return Err(ManifestError::EmptyRequiredField("provision_cmd"));
            }
        }
        if let Some(cmd) = &self.smoke_probe_cmd {
            if cmd.is_empty() || cmd[0].trim().is_empty() {
                return Err(ManifestError::EmptyRequiredField("smoke_probe_cmd"));
            }
        }
        Ok(())
    }

    /// Fail-closed platform gate: never silently skip unsupported OSes.
    pub fn check_platform_gate(&self, host_os: HostOs) -> Result<(), Verdict> {
        if self.os_matrix.contains(&host_os) {
            Ok(())
        } else {
            Err(Verdict::UnsupportedOs)
        }
    }

    /// Effective preflight binaries including implicit adapter requirements (e.g. `podman|docker` for `container`).
    pub fn effective_preflight_binaries(&self) -> Vec<String> {
        let mut bins = self.preflight_binaries.clone();
        if self.adapter == AdapterKind::Container
            && !bins
                .iter()
                .any(|b| matches!(b.as_str(), "podman|docker" | "podman" | "docker"))
        {
            bins.push("podman|docker".to_string());
        }
        bins
    }

    pub fn preflight_disclosure(&self, raw_bytes: &[u8]) -> PreflightDisclosure {
        PreflightDisclosure {
            manifest_id: self.id.clone(),
            repo_url: self.repo_url.clone(),
            notes: self.notes.clone(),
            commit_sha: self.commit_sha.clone(),
            manifest_sha256: sha256_hex(raw_bytes),
            adapter: self.adapter,
            supported_oses: self.os_matrix.clone(),
            required_env_keys: self.required_env_keys.clone(),
            declared_egress_domains: self.declared_egress_domains.clone(),
            preflight_binaries: self.effective_preflight_binaries(),
            budget_cap_usd: self.budget_cap_usd,
        }
    }
}

pub fn parse_verifying_key_hex(pubkey_hex: &str) -> Result<VerifyingKey, ManifestError> {
    let bytes = hex::decode(pubkey_hex.trim())?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| ManifestError::SignatureVerificationFailed)?;
    VerifyingKey::from_bytes(&arr).map_err(|_| ManifestError::SignatureVerificationFailed)
}

pub fn sign_manifest_bytes(signing_key: &SigningKey, raw_bytes: &[u8]) -> String {
    let sig = signing_key.sign(raw_bytes);
    hex::encode(sig.to_bytes())
}

pub fn verify_manifest_bytes(
    verifying_key: &VerifyingKey,
    raw_bytes: &[u8],
    sig_hex: &str,
) -> Result<(), ManifestError> {
    let sig_bytes = hex::decode(sig_hex.trim())?;
    let sig = Signature::from_slice(&sig_bytes)
        .map_err(|_| ManifestError::SignatureVerificationFailed)?;
    verifying_key
        .verify(raw_bytes, &sig)
        .map_err(|_| ManifestError::SignatureVerificationFailed)
}

pub fn resolve_detached_sig_path(manifest_path: &std::path::Path) -> Option<std::path::PathBuf> {
    let mut appended = manifest_path.as_os_str().to_os_string();
    appended.push(".sig");
    let candidates = [
        std::path::PathBuf::from(appended),
        manifest_path.with_extension("toml.sig"),
        manifest_path.with_extension("sig"),
    ];
    candidates.into_iter().find(|p| p.is_file())
}

pub fn resolve_verifying_key_for_manifest(
    manifest_path: &std::path::Path,
    explicit_pubkey: Option<&std::path::Path>,
) -> Result<VerifyingKey, ManifestError> {
    if let Some(pk_path) = explicit_pubkey {
        let pk_hex = std::fs::read_to_string(pk_path)
            .map_err(|e| ManifestError::Io(format!("{}: {e}", pk_path.display())))?;
        return parse_verifying_key_hex(&pk_hex);
    }
    if let Some(parent) = manifest_path.parent() {
        let mut candidates = vec![parent.join("signing-key.pub")];
        if let Some(grandparent) = parent.parent() {
            candidates.push(grandparent.join("signing-key.pub"));
        }
        for candidate in candidates {
            if candidate.is_file() {
                let pk_hex = std::fs::read_to_string(&candidate)
                    .map_err(|e| ManifestError::Io(format!("{}: {e}", candidate.display())))?;
                return parse_verifying_key_hex(&pk_hex);
            }
        }
    }
    Err(ManifestError::MissingVerifyingKey(
        manifest_path.display().to_string(),
    ))
}

pub fn load_and_verify_manifest_file(
    manifest_path: &std::path::Path,
    explicit_pubkey: Option<&std::path::Path>,
) -> Result<(RepoManifest, Vec<u8>), ManifestError> {
    let raw_bytes = std::fs::read(manifest_path)
        .map_err(|e| ManifestError::Io(format!("{}: {e}", manifest_path.display())))?;
    let verifying_key = resolve_verifying_key_for_manifest(manifest_path, explicit_pubkey)?;
    let sig_path = resolve_detached_sig_path(manifest_path).ok_or_else(|| {
        ManifestError::MissingDetachedSignature(manifest_path.display().to_string())
    })?;
    let sig_hex = std::fs::read_to_string(&sig_path)
        .map_err(|e| ManifestError::Io(format!("{}: {e}", sig_path.display())))?;
    verify_manifest_bytes(&verifying_key, &raw_bytes, &sig_hex)?;
    let raw_toml = std::str::from_utf8(&raw_bytes).map_err(|e| {
        ManifestError::Io(format!("{}: invalid UTF-8: {e}", manifest_path.display()))
    })?;
    let manifest = RepoManifest::parse_and_validate(raw_toml)?;
    Ok((manifest, raw_bytes))
}

pub fn sign_manifest_with_seed(seed: [u8; 32], raw_bytes: &[u8]) -> (String, String) {
    let signing_key = SigningKey::from_bytes(&seed);
    let pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());
    let sig_hex = sign_manifest_bytes(&signing_key, raw_bytes);
    (pubkey_hex, sig_hex)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    const CODEXBAR_TOML: &str = r#"
schema_version = "1.0"
id = "steipete/CodexBar"
name = "CodexBar"
category = "dev-tools"
subcategory = "usage-trackers"
episode = "2026-07-10"
repo_url = "https://github.com/steipete/CodexBar"
commit_sha = "0123456789abcdef0123456789abcdef01234567"
adapter = "native_guarded"
os_matrix = ["macos"]
required_env_keys = []
declared_egress_domains = ["github.com"]
budget_cap_usd = 0.0
preflight_binaries = ["swift"]
"#;

    #[test]
    fn manifest_valid_signature_and_os_gate_fail_closed() {
        let mut csprng = OsRng;
        let signing_key = SigningKey::generate(&mut csprng);
        let verifying_key = signing_key.verifying_key();

        let sig_hex = sign_manifest_bytes(&signing_key, CODEXBAR_TOML.as_bytes());
        assert!(verify_manifest_bytes(&verifying_key, CODEXBAR_TOML.as_bytes(), &sig_hex).is_ok());

        let tampered = CODEXBAR_TOML.replace("budget_cap_usd = 0.0", "budget_cap_usd = 999.0");
        assert!(verify_manifest_bytes(&verifying_key, tampered.as_bytes(), &sig_hex).is_err());

        let m = RepoManifest::parse_and_validate(CODEXBAR_TOML).expect("valid manifest");
        assert_eq!(m.check_platform_gate(HostOs::Macos), Ok(()));
        assert_eq!(
            m.check_platform_gate(HostOs::Linux),
            Err(Verdict::UnsupportedOs)
        );
        assert_eq!(
            m.check_platform_gate(HostOs::Windows),
            Err(Verdict::UnsupportedOs)
        );
    }

    #[test]
    fn manifest_rejects_unpinned_commit_sha() {
        let bad = CODEXBAR_TOML.replace("0123456789abcdef0123456789abcdef01234567", "main");
        let err = RepoManifest::parse_and_validate(&bad).unwrap_err();
        assert!(matches!(err, ManifestError::InvalidCommitSha(_)));
    }

    #[test]
    fn manifest_reference_only_forbids_exec() {
        let bad_ref = r#"
schema_version = "1.0"
id = "asgeirtj/system_prompts_leaks"
name = "system_prompts_leaks"
category = "reference"
subcategory = "prompts"
episode = "2026-07-10"
repo_url = "https://github.com/asgeirtj/system_prompts_leaks"
commit_sha = "abcdef0123456789abcdef0123456789abcdef01"
adapter = "reference_only"
os_matrix = ["linux", "macos", "windows"]
provision_cmd = ["sh", "-c", "echo nope"]
"#;
        let err = RepoManifest::parse_and_validate(bad_ref).unwrap_err();
        assert!(matches!(
            err,
            ManifestError::ReferenceOnlyExecutionForbidden
        ));
    }

    #[test]
    fn manifest_rejects_empty_required_fields_and_invalid_budgets() {
        let base = RepoManifest::parse_and_validate(CODEXBAR_TOML).expect("valid base");

        let mut empty_id = base.clone();
        empty_id.id = "   ".to_string();
        assert!(matches!(
            empty_id.validate(),
            Err(ManifestError::EmptyRequiredField("id"))
        ));

        let mut empty_name = base.clone();
        empty_name.name = "".to_string();
        assert!(matches!(
            empty_name.validate(),
            Err(ManifestError::EmptyRequiredField("name"))
        ));

        let mut empty_url = base.clone();
        empty_url.repo_url = "\t\n".to_string();
        assert!(matches!(
            empty_url.validate(),
            Err(ManifestError::EmptyRequiredField("repo_url"))
        ));

        for bad_budget in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.01] {
            let mut m = base.clone();
            m.budget_cap_usd = bad_budget;
            assert!(matches!(m.validate(), Err(ManifestError::InvalidBudget(_))));
        }

        for bad_cmd in [vec![], vec!["   ".to_string()]] {
            let mut m_prov = base.clone();
            m_prov.provision_cmd = Some(bad_cmd.clone());
            assert!(matches!(
                m_prov.validate(),
                Err(ManifestError::EmptyRequiredField("provision_cmd"))
            ));

            let mut m_smoke = base.clone();
            m_smoke.smoke_probe_cmd = Some(bad_cmd);
            assert!(matches!(
                m_smoke.validate(),
                Err(ManifestError::EmptyRequiredField("smoke_probe_cmd"))
            ));
        }
    }

    #[test]
    fn load_and_verify_manifest_file_fail_closed_and_happy_path() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let manifests_dir = tmp.path().join("manifests");
        std::fs::create_dir_all(&manifests_dir).expect("create manifests dir");
        let manifest_path = manifests_dir.join("codexbar.toml");
        std::fs::write(&manifest_path, CODEXBAR_TOML.as_bytes()).expect("write manifest");

        // Missing verifying key fails closed.
        let err_key = load_and_verify_manifest_file(&manifest_path, None).unwrap_err();
        assert!(matches!(err_key, ManifestError::MissingVerifyingKey(_)));

        let seed = [42u8; 32];
        let (pubkey_hex, sig_hex) = sign_manifest_with_seed(seed, CODEXBAR_TOML.as_bytes());
        let grandparent_key = tmp.path().join("signing-key.pub");
        std::fs::write(&grandparent_key, &pubkey_hex).expect("write grandparent pubkey");

        // Missing detached signature fails closed.
        let err_sig = load_and_verify_manifest_file(&manifest_path, None).unwrap_err();
        assert!(matches!(
            err_sig,
            ManifestError::MissingDetachedSignature(_)
        ));

        // Valid signed manifest via grandparent key and <path>.sig.
        let sig_path = manifests_dir.join("codexbar.toml.sig");
        std::fs::write(&sig_path, &sig_hex).expect("write sig");
        assert_eq!(
            resolve_detached_sig_path(&manifest_path).as_deref(),
            Some(sig_path.as_path())
        );
        let (loaded, raw) = load_and_verify_manifest_file(&manifest_path, None).expect("verify ok");
        assert_eq!(loaded.id, "steipete/CodexBar");
        assert_eq!(raw, CODEXBAR_TOML.as_bytes());

        // Fallback .sig extension resolution.
        std::fs::remove_file(&sig_path).expect("remove .toml.sig");
        let alt_sig_path = manifests_dir.join("codexbar.sig");
        std::fs::write(&alt_sig_path, &sig_hex).expect("write .sig");
        assert_eq!(
            resolve_detached_sig_path(&manifest_path).as_deref(),
            Some(alt_sig_path.as_path())
        );
        assert!(load_and_verify_manifest_file(&manifest_path, None).is_ok());

        // Tampered manifest fails closed with SignatureVerificationFailed.
        let tampered = CODEXBAR_TOML.replace("budget_cap_usd = 0.0", "budget_cap_usd = 1.0");
        std::fs::write(&manifest_path, tampered.as_bytes()).expect("write tampered");
        let err_tamper = load_and_verify_manifest_file(&manifest_path, None).unwrap_err();
        assert!(matches!(
            err_tamper,
            ManifestError::SignatureVerificationFailed
        ));

        // Restore valid manifest, verify corrupted sibling key fails closed without falling back.
        std::fs::write(&manifest_path, CODEXBAR_TOML.as_bytes()).expect("restore manifest");
        let sibling_key = manifests_dir.join("signing-key.pub");
        std::fs::write(&sibling_key, "not-valid-hex").expect("write bad sibling key");
        assert!(load_and_verify_manifest_file(&manifest_path, None).is_err());

        // Explicit pubkey overrides sibling key and succeeds when valid, fails closed when missing.
        let (loaded_explicit, _) =
            load_and_verify_manifest_file(&manifest_path, Some(&grandparent_key))
                .expect("explicit key ok");
        assert_eq!(loaded_explicit.id, "steipete/CodexBar");
        let missing_explicit = tmp.path().join("does-not-exist.pub");
        let err_explicit =
            load_and_verify_manifest_file(&manifest_path, Some(&missing_explicit)).unwrap_err();
        assert!(matches!(err_explicit, ManifestError::Io(_)));
    }
}
