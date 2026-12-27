use crate::verdict::{HostOs, Verdict};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub const SCORECARD_SCHEMA_VERSION: &str = "1.1";
pub const AI_DISCLOSURE_FOOTER: &str =
    "AI-assisted verification under 4NDR0MEDA v1.7 / 4ndr0neering-suckless v11.1.0 (PROTOCOL.md §4).";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScoreBreakdown {
    pub setup_friction: u8,
    pub cross_platform_parity: u8,
    pub egress_hygiene: u8,
    pub cost_transparency: u8,
    pub clean_teardown: u8,
    pub total: u8,
    pub grade: String,
}

impl ScoreBreakdown {
    /// Deterministic 5-dimension rubric (0-100, auto-F on EGRESS_VIOLATION or !teardown_diff_clean).
    pub fn compute(
        verdict: Verdict,
        cold_setup_ms: u64,
        missing_prereq_count: usize,
        os_matrix: &[HostOs],
        egress_violations: &[String],
        teardown_diff_clean: bool,
    ) -> Self {
        let setup_friction: u8 = match verdict {
            Verdict::Pass => {
                if cold_setup_ms < 30_000 {
                    25
                } else {
                    20
                }
            }
            Verdict::FailPreflight => {
                let penalty = (missing_prereq_count.min(3) as u8).saturating_mul(10);
                25u8.saturating_sub(penalty)
            }
            _ => 0,
        };

        let cross_platform_parity: u8 = match os_matrix.len() {
            3.. => 20,
            2 => 12,
            1 => 5,
            0 => 0,
        };

        let unexecuted = matches!(verdict, Verdict::FailPreflight | Verdict::UnsupportedOs);

        let egress_hygiene: u8 =
            if !unexecuted && egress_violations.is_empty() && verdict != Verdict::EgressViolation {
                25
            } else {
                0
            };

        let cost_transparency: u8 = if unexecuted || verdict == Verdict::BudgetExceeded {
            0
        } else {
            15
        };

        let clean_teardown: u8 =
            if !unexecuted && teardown_diff_clean && verdict != Verdict::FailTeardown {
                15
            } else {
                0
            };

        let total = setup_friction
            + cross_platform_parity
            + egress_hygiene
            + cost_transparency
            + clean_teardown;

        let auto_fail = verdict != Verdict::Pass || egress_hygiene == 0 || clean_teardown == 0;
        let grade = if matches!(verdict, Verdict::UnsupportedOs | Verdict::FailPreflight) {
            "N/A"
        } else if auto_fail || total < 60 {
            "F"
        } else if total >= 90 {
            "A"
        } else if total >= 80 {
            "B"
        } else if total >= 70 {
            "C"
        } else {
            "D"
        }
        .to_string();

        Self {
            setup_friction,
            cross_platform_parity,
            egress_hygiene,
            cost_transparency,
            clean_teardown,
            total,
            grade,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Scorecard {
    pub schema_version: String,
    pub manifest_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_description: Option<String>,
    pub manifest_sha256: String,
    pub repo_commit_sha: String,
    pub host_os_arch: String,
    pub verdict: Verdict,
    pub rubric: ScoreBreakdown,
    pub cold_setup_ms: u64,
    pub peak_rss_bytes: u64,
    pub peak_disk_bytes: u64,
    pub declared_egress_domains: Vec<String>,
    pub observed_egress_domains: Vec<String>,
    pub egress_violations: Vec<String>,
    pub measured_token_spend_usd: f64,
    pub teardown_diff_clean: bool,
    pub timestamp_utc: DateTime<Utc>,
    pub summary: String,
    pub disclosure: String,
}

impl Scorecard {
    pub fn render_markdown(&self) -> String {
        let egress_obs = if self.observed_egress_domains.is_empty() {
            "none".to_string()
        } else {
            self.observed_egress_domains.join(", ")
        };
        let violations = if self.egress_violations.is_empty() {
            "none".to_string()
        } else {
            self.egress_violations.join(", ")
        };
        let desc_line = self
            .repo_description
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|d| format!("- **What It Is:** {d}\n"))
            .unwrap_or_default();
        format!(
            "# Evidence Card — `{}`\n\n\
             {}\
             - **Verdict:** `{}` · **Grade:** `{}` (`{}/100`)\n\
             - **Rubric Breakdown:** Setup `{}/25` · OS Parity `{}/20` · Egress `{}/25` · Cost `{}/15` · Teardown `{}/15`\n\
             - **Commit SHA:** `{}`\n\
             - **Manifest SHA-256:** `{}`\n\
             - **Host OS/Arch:** `{}`\n\
             - **Cold Setup Time:** {} ms\n\
             - **Peak RAM / Disk:** {} B / {} B\n\
             - **Observed Egress Domains:** {}\n\
             - **Egress Violations:** {}\n\
             - **Measured Token Spend:** ${:.4}\n\
             - **Teardown Clean:** {}\n\
             - **Timestamp (UTC):** {}\n\
             - **Summary:** {}\n\n\
             > {}\n",
            self.manifest_id,
            desc_line,
            self.verdict,
            self.rubric.grade,
            self.rubric.total,
            self.rubric.setup_friction,
            self.rubric.cross_platform_parity,
            self.rubric.egress_hygiene,
            self.rubric.cost_transparency,
            self.rubric.clean_teardown,
            self.repo_commit_sha,
            self.manifest_sha256,
            self.host_os_arch,
            self.cold_setup_ms,
            self.peak_rss_bytes,
            self.peak_disk_bytes,
            egress_obs,
            violations,
            self.measured_token_spend_usd,
            self.teardown_diff_clean,
            self.timestamp_utc.to_rfc3339(),
            self.summary,
            self.disclosure,
        )
    }

    pub fn render_html(&self) -> String {
        let egress_obs = if self.observed_egress_domains.is_empty() {
            "none".to_string()
        } else {
            self.observed_egress_domains.join(", ")
        };
        let violations = if self.egress_violations.is_empty() {
            "none".to_string()
        } else {
            self.egress_violations.join(", ")
        };
        let timestamp = self.timestamp_utc.to_rfc3339();
        let desc_html = self
            .repo_description
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|d| format!("<p><strong>What It Is:</strong> {}</p>", html_escape(d)))
            .unwrap_or_default();
        format!(
            "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
             <title>Evidence Card · {id}</title>\
             <style>body{{background:#0b0f14;color:#f4f4f5;font-family:ui-monospace,monospace;padding:24px}}\
             .card{{border:1px solid #15ffff;padding:18px;max-width:720px;background:#070a0e}}\
             h1{{color:#15ffff;font-size:18px;margin-top:0}}.badge{{color:#22e5a8;font-weight:700}}\
             footer{{margin-top:16px;font-size:12px;color:#59636e}}</style></head>\
             <body><div class=\"card\"><h1>Evidence Card · {id}</h1>\
             {desc_html}\
             <p>Verdict: <span class=\"badge\">{verdict}</span> · Grade: <span class=\"badge\">{grade} ({total}/100)</span></p>\
             <p>Rubric: Setup <code>{r_setup}/25</code> · OS Parity <code>{r_parity}/20</code> · Egress <code>{r_egress}/25</code> · Cost <code>{r_cost}/15</code> · Teardown <code>{r_teardown}/15</code></p>\
             <p>Commit: <code>{sha}</code> · Manifest SHA-256: <code>{manifest_sha}</code></p>\
             <p>Host: <code>{host}</code> · Timestamp (UTC): <code>{timestamp}</code></p>\
             <p>Setup: {ms} ms · Peak RAM / Disk: {rss} B / {disk} B · Spend: ${spend:.4} · Teardown clean: {clean}</p>\
             <p>Observed Egress Domains: <code>{egress_obs}</code></p>\
             <p>Egress Violations: <code>{violations}</code></p>\
             <p>{summary}</p>\
             <footer>{disclosure}</footer></div></body></html>",
            id = html_escape(&self.manifest_id),
            desc_html = desc_html,
            verdict = html_escape(&self.verdict.to_string()),
            grade = html_escape(&self.rubric.grade),
            total = self.rubric.total,
            r_setup = self.rubric.setup_friction,
            r_parity = self.rubric.cross_platform_parity,
            r_egress = self.rubric.egress_hygiene,
            r_cost = self.rubric.cost_transparency,
            r_teardown = self.rubric.clean_teardown,
            sha = html_escape(&self.repo_commit_sha),
            manifest_sha = html_escape(&self.manifest_sha256),
            host = html_escape(&self.host_os_arch),
            timestamp = html_escape(&timestamp),
            ms = self.cold_setup_ms,
            rss = self.peak_rss_bytes,
            disk = self.peak_disk_bytes,
            spend = self.measured_token_spend_usd,
            clean = self.teardown_diff_clean,
            egress_obs = html_escape(&egress_obs),
            violations = html_escape(&violations),
            summary = html_escape(&self.summary),
            disclosure = html_escape(&self.disclosure),
        )
    }
}

fn html_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scorecard_rubric_grades_and_auto_fails_egress_violation() {
        let all_os = [HostOs::Linux, HostOs::Macos, HostOs::Windows];
        let perfect = ScoreBreakdown::compute(Verdict::Pass, 1200, 0, &all_os, &[], true);
        assert_eq!(perfect.total, 100);
        assert_eq!(perfect.grade, "A");

        let mac_only =
            ScoreBreakdown::compute(Verdict::UnsupportedOs, 0, 0, &[HostOs::Macos], &[], true);
        assert_eq!(mac_only.cross_platform_parity, 5);
        assert_eq!(mac_only.egress_hygiene, 0);
        assert_eq!(mac_only.total, 5);
        assert_eq!(mac_only.grade, "N/A");

        // FailPreflight reflects a host prerequisite gap, never a repo defect -> N/A (not F).
        let preflight_fail =
            ScoreBreakdown::compute(Verdict::FailPreflight, 2, 1, &all_os, &[], true);
        assert_eq!(preflight_fail.setup_friction, 15);
        assert_eq!(preflight_fail.egress_hygiene, 0);
        assert_eq!(preflight_fail.total, 35);
        assert_eq!(preflight_fail.grade, "N/A");

        // Egress violation must auto-fail to F even if other scores are high.
        let leak = ScoreBreakdown::compute(
            Verdict::EgressViolation,
            400,
            0,
            &all_os,
            &["evil.invalid".to_string()],
            true,
        );
        assert_eq!(leak.egress_hygiene, 0);
        assert_eq!(leak.grade, "F");

        let card = Scorecard {
            schema_version: SCORECARD_SCHEMA_VERSION.to_string(),
            manifest_id: "alibaba/page-agent".to_string(),
            repo_description: Some(
                "Drop-in JavaScript GUI agent that embeds into any web page.".to_string(),
            ),
            manifest_sha256: "a".repeat(64),
            repo_commit_sha: "b".repeat(40),
            host_os_arch: "linux-x86_64".to_string(),
            verdict: Verdict::EgressViolation,
            rubric: leak,
            cold_setup_ms: 412,
            peak_rss_bytes: 12_000_000,
            peak_disk_bytes: 2_000_000,
            declared_egress_domains: vec!["registry.npmjs.org".to_string()],
            observed_egress_domains: vec!["undeclared.tracker.invalid".to_string()],
            egress_violations: vec!["undeclared.tracker.invalid".to_string()],
            measured_token_spend_usd: 0.0,
            teardown_diff_clean: true,
            timestamp_utc: Utc::now(),
            summary: "Blocked undeclared outbound domain during smoke probe.".to_string(),
            disclosure: AI_DISCLOSURE_FOOTER.to_string(),
        };

        let json = serde_json::to_string_pretty(&card).expect("serialize scorecard");
        let parsed: Scorecard = serde_json::from_str(&json).expect("deserialize scorecard");
        assert_eq!(card, parsed);

        let md = card.render_markdown();
        assert!(md.contains("**What It Is:** Drop-in JavaScript GUI agent"));
        assert!(md.contains("EGRESS_VIOLATION"));
        assert!(md.contains("Grade:** `F`"));
        assert!(md.contains(AI_DISCLOSURE_FOOTER));

        let html = card.render_html();
        assert!(html.contains("<strong>What It Is:</strong> Drop-in JavaScript GUI agent"));
        assert!(html.contains("alibaba/page-agent"));
        assert!(html.contains(AI_DISCLOSURE_FOOTER));
        assert!(html.contains("Setup <code>0/25</code>"));
        assert!(html.contains("OS Parity <code>20/20</code>"));
        assert!(html.contains("Egress <code>0/25</code>"));
        assert!(html.contains("Cost <code>15/15</code>"));
        assert!(html.contains("Teardown <code>15/15</code>"));
        assert!(html.contains(&card.manifest_sha256));
        assert!(html.contains("12000000 B / 2000000 B"));
        assert!(html.contains("undeclared.tracker.invalid"));
        assert!(html.contains(&card.timestamp_utc.to_rfc3339()));
    }

    #[test]
    fn html_escape_escapes_single_quotes() {
        assert_eq!(
            html_escape("a&b<c>d\"e'f"),
            "a&amp;b&lt;c&gt;d&quot;e&#39;f"
        );
    }
}
