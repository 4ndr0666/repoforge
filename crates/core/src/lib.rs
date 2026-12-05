//! repoforge-core: manifest schema, Ed25519 verification, platform gates,
//! ephemeral sandbox isolation, crash recovery, egress/budget proxy, and scorecards.

pub mod manifest;
pub mod proxy;
pub mod sandbox;
pub mod scorecard;
pub mod verdict;

pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");
