use crate::verdict::Verdict;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub const SCORECARD_SCHEMA_VERSION: &str = "1.0";
pub const AI_DISCLOSURE_FOOTER: &str =
    "AI-assisted verification under 4NDR0MEDA v1.5 / 4ndr0neering v8.3.0 (PROTOCOL.md §4).";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Scorecard {
    pub schema_version: String,
    pub manifest_id: String,
    pub manifest_sha256: String,
    pub repo_commit_sha: String,
    pub host_os_arch: String,
    pub verdict: Verdict,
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
        format!(
            "# Evidence Card — `{}`\n\n\
             - **Verdict:** `{}`\n\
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
            self.verdict,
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
        format!(
            "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
             <title>Evidence Card · {id}</title>\
             <style>body{{background:#09090b;color:#f4f4f5;font-family:ui-monospace,monospace;padding:24px}}\
             .card{{border:1px solid #22d3ee;padding:18px;max-width:720px;border-radius:6px}}\
             h1{{color:#67e8f9;font-size:18px;margin-top:0}}.badge{{color:#34d399;font-weight:700}}\
             footer{{margin-top:16px;font-size:12px;color:#a1a1aa}}</style></head>\
             <body><div class=\"card\"><h1>Evidence Card · {id}</h1>\
             <p>Verdict: <span class=\"badge\">{verdict}</span></p>\
             <p>Commit: <code>{sha}</code> · Host: <code>{host}</code></p>\
             <p>Setup: {ms} ms · Spend: ${spend:.4} · Teardown clean: {clean}</p>\
             <p>{summary}</p>\
             <footer>{disclosure}</footer></div></body></html>",
            id = html_escape(&self.manifest_id),
            verdict = self.verdict,
            sha = html_escape(&self.repo_commit_sha),
            host = html_escape(&self.host_os_arch),
            ms = self.cold_setup_ms,
            spend = self.measured_token_spend_usd,
            clean = self.teardown_diff_clean,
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scorecard_json_markdown_html_roundtrip_and_disclosure() {
        let card = Scorecard {
            schema_version: SCORECARD_SCHEMA_VERSION.to_string(),
            manifest_id: "alibaba/page-agent".to_string(),
            manifest_sha256: "a".repeat(64),
            repo_commit_sha: "b".repeat(40),
            host_os_arch: "linux-x86_64".to_string(),
            verdict: Verdict::EgressViolation,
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
        assert!(md.contains("EGRESS_VIOLATION"));
        assert!(md.contains(AI_DISCLOSURE_FOOTER));

        let html = card.render_html();
        assert!(html.contains("alibaba/page-agent"));
        assert!(html.contains(AI_DISCLOSURE_FOOTER));
    }
}
