use ed25519_dalek::SigningKey;
use rand_core::OsRng;
use repoforge_adapters::execute_manifest;
use repoforge_core::manifest::{sign_manifest_bytes, verify_manifest_bytes, RepoManifest};
use repoforge_core::verdict::{HostOs, Verdict};
use std::fs;
use std::path::PathBuf;
use tempfile::tempdir;

fn registry_manifests_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("registry/manifests")
}

#[tokio::test]
async fn all_13_july10_dogfood_manifests_parse_sign_and_gate_cleanly() {
    let dir = registry_manifests_dir();
    let mut paths: Vec<PathBuf> = fs::read_dir(&dir)
        .expect("read registry/manifests")
        .filter_map(|e| e.ok().map(|x| x.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("toml"))
        .collect();
    paths.sort();

    assert_eq!(
        paths.len(),
        13,
        "expected exactly 13 July 10 dogfood manifests in {}",
        dir.display()
    );

    let pub_hex = fs::read_to_string(dir.parent().unwrap().join("signing-key.pub"))
        .expect("read registry/signing-key.pub");
    let registry_vk = repoforge_core::manifest::parse_verifying_key_hex(&pub_hex)
        .expect("valid Ed25519 registry public key");
    let mut csprng = OsRng;
    let signing_key = SigningKey::generate(&mut csprng);
    let verifying_key = signing_key.verifying_key();
    let state_tmp = tempdir().unwrap();

    for path in &paths {
        let raw = fs::read(path).expect("read manifest bytes");
        let text = String::from_utf8(raw.clone()).expect("utf8 manifest");
        let detached_sig = fs::read_to_string(path.with_extension("toml.sig"))
            .unwrap_or_else(|e| panic!("missing detached .toml.sig for {}: {e}", path.display()));
        verify_manifest_bytes(&registry_vk, &raw, &detached_sig).unwrap_or_else(|e| {
            panic!(
                "registry Ed25519 signature invalid for {}: {e}",
                path.display()
            )
        });
        let sig = sign_manifest_bytes(&signing_key, &raw);
        verify_manifest_bytes(&verifying_key, &raw, &sig).expect("Ed25519 verify");

        let manifest = RepoManifest::parse_and_validate(&text)
            .unwrap_or_else(|e| panic!("manifest {} failed validation: {e}", path.display()));

        if manifest.id == "steipete/CodexBar" {
            let card = execute_manifest(&manifest, &raw, state_tmp.path(), HostOs::Linux).await;
            assert_eq!(card.verdict, Verdict::UnsupportedOs);
        } else if manifest.id == "asgeirtj/system_prompts_leaks" {
            let card = execute_manifest(&manifest, &raw, state_tmp.path(), HostOs::current()).await;
            assert_eq!(card.verdict, Verdict::Pass);
            assert!(card.teardown_diff_clean);
        }
    }
}
