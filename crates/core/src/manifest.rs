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
    #[error("negative budget_cap_usd ({0}) is forbidden")]
    InvalidBudget(f64),
    #[error("reference_only adapter forbids provision_cmd or smoke_probe_cmd execution")]
    ReferenceOnlyExecutionForbidden,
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
        if !is_valid_commit_sha(&self.commit_sha) {
            return Err(ManifestError::InvalidCommitSha(self.commit_sha.clone()));
        }
        if self.os_matrix.is_empty() {
            return Err(ManifestError::EmptyOsMatrix);
        }
        if self.budget_cap_usd.is_nan() || self.budget_cap_usd < 0.0 {
            return Err(ManifestError::InvalidBudget(self.budget_cap_usd));
        }
        if self.adapter == AdapterKind::ReferenceOnly
            && (self.provision_cmd.is_some() || self.smoke_probe_cmd.is_some())
        {
            return Err(ManifestError::ReferenceOnlyExecutionForbidden);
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
}
