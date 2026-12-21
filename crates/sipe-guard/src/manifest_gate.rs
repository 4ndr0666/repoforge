use repoforge_core::manifest::{
    parse_verifying_key_hex, verify_manifest_bytes, ManifestError, RepoManifest,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ManifestGateError {
    #[error("manifest verification failed: {0}")]
    Manifest(#[from] ManifestError),
    #[error("artifact SHA-256 mismatch: expected {expected}, got {actual}")]
    ArtifactDigestMismatch { expected: String, actual: String },
    #[error("expected artifact SHA-256 provided without artifact bytes")]
    MissingArtifactBytes,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifiedManifestReceipt {
    pub manifest_id: String,
    pub commit_sha: String,
    pub manifest_sha256: String,
    pub declared_egress_domains: Vec<String>,
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Fail-closed Ed25519 signature + schema validation via `repoforge-core`,
/// with optional pinned SHA-256 check on an accompanying artifact payload.
pub fn verify_signed_manifest(
    pubkey_hex: &str,
    raw_toml: &str,
    sig_hex: &str,
    expected_artifact_sha256: Option<&str>,
    artifact_bytes: Option<&[u8]>,
) -> Result<VerifiedManifestReceipt, ManifestGateError> {
    let vk = parse_verifying_key_hex(pubkey_hex)?;
    verify_manifest_bytes(&vk, raw_toml.as_bytes(), sig_hex)?;
    let manifest = RepoManifest::parse_and_validate(raw_toml)?;

    match (expected_artifact_sha256, artifact_bytes) {
        (Some(expected), Some(bytes)) => {
            let actual = sha256_hex(bytes);
            if !actual.eq_ignore_ascii_case(expected.trim()) {
                return Err(ManifestGateError::ArtifactDigestMismatch {
                    expected: expected.trim().to_ascii_lowercase(),
                    actual,
                });
            }
        }
        (Some(_), None) => return Err(ManifestGateError::MissingArtifactBytes),
        _ => {}
    }

    Ok(VerifiedManifestReceipt {
        manifest_id: manifest.id,
        commit_sha: manifest.commit_sha,
        manifest_sha256: sha256_hex(raw_toml.as_bytes()),
        declared_egress_domains: manifest.declared_egress_domains,
    })
}
