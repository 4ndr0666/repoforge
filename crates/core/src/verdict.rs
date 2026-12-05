use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Verdict {
    Pass,
    FailPreflight,
    FailInstall,
    FailSmokeProbe,
    FailTeardown,
    UnsupportedOs,
    BudgetExceeded,
    EgressViolation,
    UnverifiedExternal,
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Verdict::Pass => "PASS",
            Verdict::FailPreflight => "FAIL_PREFLIGHT",
            Verdict::FailInstall => "FAIL_INSTALL",
            Verdict::FailSmokeProbe => "FAIL_SMOKE_PROBE",
            Verdict::FailTeardown => "FAIL_TEARDOWN",
            Verdict::UnsupportedOs => "UNSUPPORTED_OS",
            Verdict::BudgetExceeded => "BUDGET_EXCEEDED",
            Verdict::EgressViolation => "EGRESS_VIOLATION",
            Verdict::UnverifiedExternal => "UNVERIFIED_EXTERNAL",
        };
        write!(f, "{s}")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HostOs {
    Linux,
    Macos,
    Windows,
}

impl HostOs {
    pub fn current() -> Self {
        if cfg!(target_os = "macos") {
            HostOs::Macos
        } else if cfg!(target_os = "windows") {
            HostOs::Windows
        } else {
            HostOs::Linux
        }
    }

    pub fn os_arch_string() -> String {
        format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdapterKind {
    Container,
    UvPython,
    NodeEphemeral,
    AgentSkill,
    NativeGuarded,
    ReferenceOnly,
}
