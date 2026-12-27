use repoforge_core::manifest::RepoManifest;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::time::Duration;

const MAX_BRIEF_READ_BYTES: usize = 65_536;

#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct LlmBriefConfig {
    #[serde(default)]
    pub llm_url: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default, skip_serializing)]
    pub api_key: Option<String>,
}

impl std::fmt::Debug for LlmBriefConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LlmBriefConfig")
            .field("llm_url", &self.llm_url)
            .field("model", &self.model)
            .field("api_key", &self.api_key.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RepoBrief {
    pub manifest_id: String,
    pub repo_url: String,
    pub summary: String,
    #[serde(default)]
    pub plain_english: String,
    pub detected_stack: Vec<String>,
    pub suggested_commands: Vec<String>,
    pub source_files: Vec<String>,
    pub ai_assisted: bool,
    pub ai_provider: Option<String>,
}

fn read_capped_utf8(path: &Path) -> Option<String> {
    let raw = fs::read(path).ok()?;
    let slice = if raw.len() > MAX_BRIEF_READ_BYTES {
        &raw[..MAX_BRIEF_READ_BYTES]
    } else {
        &raw[..]
    };
    Some(String::from_utf8_lossy(slice).into_owned())
}

fn extract_readme_lead(text: &str) -> Option<String> {
    let mut para_lines: Vec<String> = Vec::new();
    let mut in_code_fence = false;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.starts_with("```") {
            in_code_fence = !in_code_fence;
            continue;
        }
        if in_code_fence {
            continue;
        }
        if line.is_empty() {
            if !para_lines.is_empty() {
                break;
            }
            continue;
        }
        // Skip headings, HTML tags, markdown badges, horizontal rules, and image links
        if line.starts_with('#')
            || line.starts_with('<')
            || line.starts_with("![")
            || line.starts_with("[![")
            || line.starts_with("---")
            || line.starts_with("===")
            || line.starts_with('|')
        {
            continue;
        }
        let cleaned = strip_inline_md(line);
        if cleaned.len() >= 18 {
            para_lines.push(cleaned);
            if para_lines.join(" ").len() >= 180 {
                break;
            }
        }
    }
    if para_lines.is_empty() {
        None
    } else {
        let joined = para_lines.join(" ");
        Some(truncate_chars(&joined, 220))
    }
}

fn strip_inline_md(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '[' {
            // [label](url) -> label
            if let Some(close_br) = chars[i + 1..].iter().position(|&c| c == ']') {
                let close_idx = i + 1 + close_br;
                if close_idx + 1 < chars.len() && chars[close_idx + 1] == '(' {
                    if let Some(close_par) = chars[close_idx + 2..].iter().position(|&c| c == ')') {
                        let label: String = chars[i + 1..close_idx].iter().collect();
                        out.push_str(&label);
                        i = close_idx + 2 + close_par + 1;
                        continue;
                    }
                }
            }
        }
        if chars[i] != '*' && chars[i] != '`' {
            out.push(chars[i]);
        }
        i += 1;
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut end_byte = s.len();
    for (count, (idx, _)) in s.char_indices().enumerate() {
        if count == max_chars {
            end_byte = idx;
            break;
        }
    }
    if end_byte < s.len() {
        format!("{}...", s[..end_byte].trim_end())
    } else {
        s.to_string()
    }
}

fn parse_pyproject_scripts(raw: &str) -> Vec<String> {
    let mut in_scripts = false;
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[') {
            in_scripts = trimmed == "[project.scripts]" || trimmed == "[tool.poetry.scripts]";
            continue;
        }
        if in_scripts {
            if let Some((k, _)) = trimmed.split_once('=') {
                let name = k.trim().trim_matches(['"', '\'']);
                if !name.is_empty()
                    && name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                {
                    out.push(name.to_string());
                }
            }
        }
    }
    out
}

fn parse_simple_toml_description(raw: &str) -> Option<String> {
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("description") {
            let rest = rest.trim();
            if let Some(val) = rest.strip_prefix('=') {
                let val = val.trim().trim_matches('"').trim_matches('\'').trim();
                if !val.is_empty() {
                    return Some(truncate_chars(val, 220));
                }
            }
        }
    }
    None
}

/// Deterministically inspects the cloned repository directory (`work_dir`) and
/// manifest metadata to produce a grounded `RepoBrief` with zero external calls.
pub fn extract_local_brief(manifest: &RepoManifest, work_dir: &Path) -> RepoBrief {
    let mut detected_stack: Vec<String> = Vec::new();
    let mut suggested_commands: Vec<String> = Vec::new();
    let mut source_files: Vec<String> = Vec::new();
    let mut pkg_desc: Option<String> = None;
    let mut readme_desc: Option<String> = None;

    // 1. Node / TypeScript (`package.json`)
    let pkg_json = work_dir.join("package.json");
    if pkg_json.is_file() {
        source_files.push("package.json".to_string());
        detected_stack.push("Node.js".to_string());
        if let Some(raw) = read_capped_utf8(&pkg_json) {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) {
                if let Some(d) = v.get("description").and_then(|x| x.as_str()) {
                    let d = d.trim();
                    if !d.is_empty() {
                        pkg_desc = Some(truncate_chars(d, 220));
                    }
                }
                if let Some(scripts) = v.get("scripts").and_then(|x| x.as_object()) {
                    for key in [
                        "verify:all",
                        "test",
                        "check",
                        "smoke",
                        "build",
                        "start",
                        "dev",
                        "lint",
                    ] {
                        if scripts.contains_key(key) {
                            suggested_commands.push(format!("npm run {}", key));
                        }
                    }
                }
            }
        }
    }

    // 2. Python (`pyproject.toml` / `requirements.txt`)
    let pyproject = work_dir.join("pyproject.toml");
    if pyproject.is_file() {
        source_files.push("pyproject.toml".to_string());
        detected_stack.push("Python (uv/pyproject)".to_string());
        if let Some(raw) = read_capped_utf8(&pyproject) {
            if pkg_desc.is_none() {
                pkg_desc = parse_simple_toml_description(&raw);
            }
            if raw.contains("pytest") {
                if work_dir.join("tests").is_dir() {
                    suggested_commands.push("python -m pytest tests".to_string());
                } else {
                    suggested_commands.push("python -m pytest".to_string());
                }
            }
            for bin_name in parse_pyproject_scripts(&raw).into_iter().take(4) {
                let help_cmd = format!("{bin_name} --help");
                if !suggested_commands.contains(&help_cmd) {
                    suggested_commands.push(help_cmd);
                }
            }
        }
    } else if work_dir.join("requirements.txt").is_file() {
        source_files.push("requirements.txt".to_string());
        detected_stack.push("Python (requirements.txt)".to_string());
        if work_dir.join("tests").is_dir() || work_dir.join("test").is_dir() {
            suggested_commands.push("pytest".to_string());
        }
    }

    // 3. Rust (`Cargo.toml`)
    let cargo_toml = work_dir.join("Cargo.toml");
    if cargo_toml.is_file() {
        source_files.push("Cargo.toml".to_string());
        detected_stack.push("Rust (Cargo)".to_string());
        if let Some(raw) = read_capped_utf8(&cargo_toml) {
            if pkg_desc.is_none() {
                pkg_desc = parse_simple_toml_description(&raw);
            }
        }
        suggested_commands.push("cargo test".to_string());
    }

    // 3b. Go (`go.mod`)
    if work_dir.join("go.mod").is_file() {
        source_files.push("go.mod".to_string());
        detected_stack.push("Go (go.mod)".to_string());
        suggested_commands.push("go test ./...".to_string());
        suggested_commands.push("go build ./...".to_string());
    }

    // 4. Container (`Dockerfile` / `compose.yaml`)
    if work_dir.join("Dockerfile").is_file() {
        source_files.push("Dockerfile".to_string());
        detected_stack.push("OCI Container (Dockerfile)".to_string());
    }

    // 5. README lead paragraph
    for readme_name in ["README.md", "readme.md", "README.MD", "README"] {
        let rpath = work_dir.join(readme_name);
        if rpath.is_file() {
            source_files.push(readme_name.to_string());
            if let Some(raw) = read_capped_utf8(&rpath) {
                readme_desc = extract_readme_lead(&raw);
            }
            break;
        }
    }

    if detected_stack.is_empty() {
        detected_stack.push(format!("adapter:{:?}", manifest.adapter));
    }
    if suggested_commands.is_empty() {
        suggested_commands.push(if cfg!(windows) { "dir" } else { "ls -la" }.to_string());
    }

    let manifest_note = manifest
        .notes
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let summary = pkg_desc
        .clone()
        .or_else(|| readme_desc.clone())
        .or_else(|| manifest_note.clone())
        .unwrap_or_else(|| format!("{} ({:?})", manifest.name, manifest.adapter));
    let plain_english = build_plain_english(
        &manifest.name,
        manifest_note.as_deref(),
        pkg_desc.as_deref(),
        readme_desc.as_deref(),
    );

    RepoBrief {
        manifest_id: manifest.id.clone(),
        repo_url: manifest.repo_url.clone(),
        summary,
        plain_english,
        detected_stack,
        suggested_commands,
        source_files,
        ai_assisted: false,
        ai_provider: None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum LlmHost {
    Ip(std::net::IpAddr),
    Localhost,
    RemoteDomain(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedLlmEndpoint {
    is_https: bool,
    host: LlmHost,
    port: u16,
}

fn is_public_global_ipv4(v4: std::net::Ipv4Addr) -> bool {
    let [a, b, c, _d] = v4.octets();
    !(a == 0
        || v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || (a == 100 && (b & 0b1100_0000) == 64)
        || v4.is_broadcast()
        || v4.is_multicast()
        || v4.is_documentation()
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 88 && c == 99)
        || (a == 198 && (b == 18 || b == 19))
        || a >= 240)
}

fn is_public_global_ipv6(v6: std::net::Ipv6Addr) -> bool {
    if v6.to_ipv4_mapped().is_some() {
        return false;
    }
    let segs = v6.segments();
    if (segs[0] & 0xe000) != 0x2000 {
        return false;
    }
    // Reject documentation (2001:db8::/32), Teredo (2001::/32), and 6to4 (2002::/16).
    !((segs[0] == 0x2001 && (segs[1] == 0x0db8 || segs[1] == 0x0000)) || segs[0] == 0x2002)
}

fn is_public_global_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => is_public_global_ipv4(v4),
        std::net::IpAddr::V6(v6) => is_public_global_ipv6(v6),
    }
}

fn parse_port(raw_port: &str) -> Option<u16> {
    if raw_port.is_empty() || !raw_port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw_port.parse::<u16>().ok().filter(|&p| p >= 1)
}

fn is_valid_hostname_syntax(host: &str) -> bool {
    if host.is_empty()
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return false;
    }
    host.split('.')
        .all(|label| !label.is_empty() && !label.starts_with('-') && !label.ends_with('-'))
}

fn parse_llm_endpoint(url: &str) -> Option<ParsedLlmEndpoint> {
    if url.is_empty() || url.starts_with('-') {
        return None;
    }
    if url
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
    {
        return None;
    }
    let (is_https, rest, default_port) = if let Some(r) = url.strip_prefix("https://") {
        (true, r, 443u16)
    } else {
        let r = url.strip_prefix("http://")?;
        (false, r, 80u16)
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return None;
    }

    let (host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let close = after_bracket.find(']')?;
        let ip_str = &after_bracket[..close];
        if ip_str.contains('%') {
            return None;
        }
        let v6: std::net::Ipv6Addr = ip_str.parse().ok()?;
        let tail = &after_bracket[close + 1..];
        let port = if tail.is_empty() {
            default_port
        } else {
            parse_port(tail.strip_prefix(':')?)?
        };
        (LlmHost::Ip(std::net::IpAddr::V6(v6)), port)
    } else {
        if authority.contains('[') || authority.contains(']') {
            return None;
        }
        let (raw_host, port) = if let Some((h, p)) = authority.split_once(':') {
            if p.contains(':') {
                return None;
            }
            (h, parse_port(p)?)
        } else {
            (authority, default_port)
        };
        if !is_valid_hostname_syntax(raw_host) {
            return None;
        }
        let lower = raw_host.to_ascii_lowercase();
        if lower == "metadata.google.internal"
            || lower.ends_with(".metadata.google.internal")
            || lower == "metadata"
            || lower == "instance-data"
        {
            return None;
        }
        if let Ok(v4) = lower.parse::<std::net::Ipv4Addr>() {
            (LlmHost::Ip(std::net::IpAddr::V4(v4)), port)
        } else {
            // Require the final DNS label to start with an ASCII letter so decimal,
            // hex, octal, and short-form IPv4 literals (e.g. 2852039166, 0xa9fea9fe,
            // 0251.0376.0251.0376, 169.254.43518) are deterministically rejected.
            let last_label = lower.rsplit('.').next()?;
            if !last_label
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphabetic)
            {
                return None;
            }
            if lower == "localhost" {
                (LlmHost::Localhost, port)
            } else {
                (LlmHost::RemoteDomain(lower), port)
            }
        }
    };

    let is_loopback = matches!(
        host,
        LlmHost::Localhost
            | LlmHost::Ip(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
            | LlmHost::Ip(std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST))
    );
    if !is_loopback {
        if !is_https {
            return None;
        }
        if let LlmHost::Ip(ip) = host {
            if !is_public_global_ip(ip) {
                return None;
            }
        }
    }

    Some(ParsedLlmEndpoint {
        is_https,
        host,
        port,
    })
}

#[cfg(test)]
fn validate_llm_url(url: &str) -> bool {
    parse_llm_endpoint(url).is_some()
}

fn format_curl_resolve_ip(ip: &std::net::IpAddr) -> String {
    match ip {
        std::net::IpAddr::V4(v4) => v4.to_string(),
        std::net::IpAddr::V6(v6) => format!("[{v6}]"),
    }
}

/// Validates resolved IPs for an already-parsed LLM endpoint and returns an optional
/// `curl --resolve` entry (`host:port:ip[,ip...]`) to eliminate DNS rebinding.
/// Bracketed IPv6 literals return `Some(None)` because `curl` performs no DNS lookup
/// and `CURLOPT_RESOLVE` rejects `[::1]:port:[::1]`.
fn vet_resolved_ips_for_host(
    host: &LlmHost,
    port: u16,
    resolved: &[std::net::IpAddr],
) -> Option<Option<String>> {
    match host {
        LlmHost::Ip(std::net::IpAddr::V4(v4)) => Some(Some(format!("{v4}:{port}:{v4}"))),
        LlmHost::Ip(std::net::IpAddr::V6(_)) => Some(None),
        LlmHost::Localhost => {
            if resolved.is_empty() {
                return None;
            }
            let mut vetted = Vec::new();
            for ip in resolved {
                let is_loop = *ip == std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
                    || *ip == std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST);
                if !is_loop {
                    return None;
                }
                let formatted = format_curl_resolve_ip(ip);
                if !vetted.contains(&formatted) && vetted.len() < 8 {
                    vetted.push(formatted);
                }
            }
            Some(Some(format!("localhost:{port}:{}", vetted.join(","))))
        }
        LlmHost::RemoteDomain(domain) => {
            if resolved.is_empty() {
                return None;
            }
            let mut vetted = Vec::new();
            for ip in resolved {
                if !is_public_global_ip(*ip) {
                    return None;
                }
                let formatted = format_curl_resolve_ip(ip);
                if !vetted.contains(&formatted) && vetted.len() < 8 {
                    vetted.push(formatted);
                }
            }
            Some(Some(format!("{domain}:{port}:{}", vetted.join(","))))
        }
    }
}

async fn resolve_vetted_llm_target(url: &str) -> Option<Option<String>> {
    let parsed = parse_llm_endpoint(url)?;
    let _ = parsed.is_https;
    match &parsed.host {
        LlmHost::Ip(_) => vet_resolved_ips_for_host(&parsed.host, parsed.port, &[]),
        LlmHost::Localhost => {
            let addrs: Vec<std::net::IpAddr> = tokio::time::timeout(
                Duration::from_secs(4),
                tokio::net::lookup_host(("localhost", parsed.port)),
            )
            .await
            .ok()?
            .ok()?
            .map(|sa| sa.ip())
            .collect();
            vet_resolved_ips_for_host(&parsed.host, parsed.port, &addrs)
        }
        LlmHost::RemoteDomain(domain) => {
            let addrs: Vec<std::net::IpAddr> = tokio::time::timeout(
                Duration::from_secs(4),
                tokio::net::lookup_host((domain.as_str(), parsed.port)),
            )
            .await
            .ok()?
            .ok()?
            .map(|sa| sa.ip())
            .collect();
            vet_resolved_ips_for_host(&parsed.host, parsed.port, &addrs)
        }
    }
}

fn resolve_llm_credentials_from(
    llm_override: Option<&LlmBriefConfig>,
    env_url: Option<&str>,
    env_model: Option<&str>,
    env_api_key: Option<&str>,
) -> Option<(String, String, Option<String>)> {
    let clean = |opt: Option<&str>| {
        opt.map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    let override_url = clean(llm_override.and_then(|c| c.llm_url.as_deref()));
    let override_model = clean(llm_override.and_then(|c| c.model.as_deref()));
    let override_key = clean(llm_override.and_then(|c| c.api_key.as_deref()));
    let model = override_model
        .or_else(|| clean(env_model))
        .unwrap_or_else(|| "llama3.2".to_string());

    if let Some(llm_url) = override_url {
        // Pair api_key strictly by URL source: never attach ambient REPOFORGE_LLM_API_KEY
        // when the endpoint URL came from a caller-supplied override.
        return Some((llm_url, model, override_key));
    }
    if let Some(llm_url) = clean(env_url) {
        let api_key = override_key.or_else(|| clean(env_api_key));
        return Some((llm_url, model, api_key));
    }
    None
}

fn escape_curl_config_value(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

fn extract_llm_brief_content(resp: &serde_json::Value) -> Option<String> {
    for ptr in ["/choices/0/message/content", "/message/content"] {
        if let Some(raw) = resp.pointer(ptr).and_then(|v| v.as_str()) {
            let cleaned = raw.trim().replace(['\r', '\n'], " ");
            if cleaned.len() >= 12 {
                return Some(cleaned);
            }
        }
    }
    None
}

fn build_plain_english(
    name: &str,
    manifest_note: Option<&str>,
    pkg_desc: Option<&str>,
    readme_desc: Option<&str>,
) -> String {
    let mut parts: Vec<String> = Vec::new();
    for candidate in [manifest_note, pkg_desc, readme_desc].into_iter().flatten() {
        let trimmed = candidate.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        let already_covered = parts.iter().any(|existing| {
            let ex = existing.to_ascii_lowercase();
            ex.contains(&lower) || lower.contains(&ex)
        });
        if !already_covered {
            let sentence = if trimmed.ends_with(['.', '!', '?']) {
                trimmed.to_string()
            } else {
                format!("{trimmed}.")
            };
            parts.push(sentence);
        }
    }
    if parts.is_empty() {
        format!("{name} is an open-source repository tracked in RepoForge.")
    } else {
        truncate_chars(&parts.join(" "), 520)
    }
}

fn pinned_github_raw_readme_url(repo_url: &str, commit_sha: &str) -> Option<String> {
    if commit_sha.len() != 40 || !commit_sha.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let rest = repo_url
        .trim()
        .strip_prefix("https://github.com/")
        .map(|s| s.trim_end_matches('/').trim_end_matches(".git"))?;
    let mut parts = rest.split('/');
    let owner = parts.next()?;
    let repo = parts.next()?;
    if parts.next().is_some() || owner.is_empty() || repo.is_empty() {
        return None;
    }
    let valid_seg = |s: &str| {
        s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    };
    if !valid_seg(owner) || !valid_seg(repo) {
        return None;
    }
    Some(format!(
        "https://raw.githubusercontent.com/{owner}/{repo}/{commit_sha}/README.md"
    ))
}

async fn read_bounded_stdout<R: tokio::io::AsyncRead + Unpin>(
    reader: R,
    max_bytes: usize,
) -> std::io::Result<(Vec<u8>, bool)> {
    use tokio::io::AsyncReadExt;
    let mut buf = Vec::with_capacity(max_bytes.min(8192));
    let mut limited = reader.take((max_bytes as u64).saturating_add(1));
    limited.read_to_end(&mut buf).await?;
    if buf.len() > max_bytes {
        buf.truncate(max_bytes);
        Ok((buf, true))
    } else {
        Ok((buf, false))
    }
}

async fn fetch_pinned_github_readme(manifest: &RepoManifest) -> Option<String> {
    use std::process::Stdio;
    let url = pinned_github_raw_readme_url(&manifest.repo_url, &manifest.commit_sha)?;
    let mut cmd = tokio::process::Command::new("curl");
    cmd.arg("-fsSL")
        .arg("-g")
        .arg("--connect-timeout")
        .arg("5")
        .arg("--max-time")
        .arg("5")
        .arg("--max-filesize")
        .arg("65536")
        .arg("--proto")
        .arg("=https")
        .arg(&url)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let run_fetch = async {
        let mut child = cmd.spawn().ok()?;
        let stdout = child.stdout.take()?;
        let (bytes, truncated) = read_bounded_stdout(stdout, MAX_BRIEF_READ_BYTES)
            .await
            .ok()?;
        if truncated {
            let _ = child.kill().await;
            let _ = child.wait().await;
            return None;
        }
        let status = child.wait().await.ok()?;
        if !status.success() || bytes.is_empty() {
            return None;
        }
        Some(String::from_utf8_lossy(&bytes).into_owned())
    };
    tokio::time::timeout(Duration::from_secs(6), run_fetch)
        .await
        .ok()?
}

/// Runs deterministic local extraction first, and if `REPOFORGE_LLM_URL` is
/// explicitly configured in the host environment (e.g. local Ollama or an
/// OpenAI-compatible `/v1/chat/completions` endpoint), asks it to refine the
/// brief with a hard 12-second timeout. Always fails safely back to the
/// deterministic local brief when unconfigured or unreachable.
pub async fn generate_repo_brief(manifest: &RepoManifest, work_dir: &Path) -> RepoBrief {
    generate_repo_brief_with_config(manifest, Some(work_dir), None).await
}

/// Generates a plain-English `RepoBrief` from an optional local sandbox `work_dir`
/// (falling back to manifest metadata + pinned-SHA README when pre-flight) and
/// optionally refines it via an LLM override or `REPOFORGE_LLM_URL` env config.
pub async fn generate_repo_brief_with_config(
    manifest: &RepoManifest,
    work_dir: Option<&Path>,
    llm_override: Option<&LlmBriefConfig>,
) -> RepoBrief {
    use std::process::Stdio;
    use tokio::io::AsyncWriteExt;

    let mut readme_excerpt: Option<String> = None;
    let mut brief = if let Some(dir) = work_dir.filter(|d| d.exists()) {
        for readme_name in ["README.md", "readme.md", "README.MD", "README"] {
            let rpath = dir.join(readme_name);
            if rpath.is_file() {
                if let Some(raw) = read_capped_utf8(&rpath) {
                    readme_excerpt = Some(truncate_chars(&raw, 2400));
                }
                break;
            }
        }
        extract_local_brief(manifest, dir)
    } else {
        let mut source_files: Vec<String> = Vec::new();
        let mut readme_desc: Option<String> = None;
        if let Some(raw) = fetch_pinned_github_readme(manifest).await {
            source_files.push("README.md (pinned SHA)".to_string());
            readme_desc = extract_readme_lead(&raw);
            readme_excerpt = Some(truncate_chars(&raw, 2400));
        }
        let manifest_note = manifest
            .notes
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let summary = manifest_note
            .clone()
            .or_else(|| readme_desc.clone())
            .unwrap_or_else(|| format!("{} ({:?})", manifest.name, manifest.adapter));
        let plain_english = build_plain_english(
            &manifest.name,
            manifest_note.as_deref(),
            None,
            readme_desc.as_deref(),
        );
        RepoBrief {
            manifest_id: manifest.id.clone(),
            repo_url: manifest.repo_url.clone(),
            summary,
            plain_english,
            detected_stack: vec![format!("adapter:{:?}", manifest.adapter)],
            suggested_commands: vec![],
            source_files,
            ai_assisted: false,
            ai_provider: None,
        }
    };

    let env_url = std::env::var("REPOFORGE_LLM_URL").ok();
    let env_model = std::env::var("REPOFORGE_LLM_MODEL").ok();
    let env_api_key = std::env::var("REPOFORGE_LLM_API_KEY").ok();
    let Some((llm_url, model, api_key)) = resolve_llm_credentials_from(
        llm_override,
        env_url.as_deref(),
        env_model.as_deref(),
        env_api_key.as_deref(),
    ) else {
        return brief;
    };
    let Some(curl_resolve) = resolve_vetted_llm_target(&llm_url).await else {
        return brief;
    };

    let prompt_context = serde_json::json!({
        "manifest_id": brief.manifest_id,
        "name": manifest.name,
        "repo_url": brief.repo_url,
        "manifest_description": manifest.notes,
        "detected_stack": brief.detected_stack,
        "readme_excerpt": readme_excerpt,
    });

    let context_payload = serde_json::json!({
        "model": model,
        "temperature": 0.2,
        "max_tokens": 320,
        "messages": [
            {
                "role": "system",
                "content": "Explain this open-source repository in 2 to 4 clear, plain-English sentences for a normal user: what it is, what problem it solves, and what someone can do with it. Ground every claim strictly in the provided metadata and README excerpt; do not invent capabilities."
            },
            {
                "role": "user",
                "content": prompt_context.to_string()
            }
        ]
    });

    let mut config = format!(
        "request = \"POST\"\nurl = \"{}\"\nheader = \"Content-Type: application/json\"\ndata = \"{}\"\n",
        escape_curl_config_value(&llm_url),
        escape_curl_config_value(&context_payload.to_string()),
    );
    if let Some(key) = api_key
        .as_deref()
        .map(str::trim)
        .filter(|k| !k.is_empty() && !k.chars().any(|c| c.is_control()))
    {
        config.push_str(&format!(
            "header = \"Authorization: Bearer {}\"\n",
            escape_curl_config_value(key)
        ));
    }

    let mut cmd = tokio::process::Command::new("curl");
    cmd.arg("-sS")
        .arg("-g")
        .arg("--connect-timeout")
        .arg("5")
        .arg("--max-time")
        .arg("12")
        .arg("--max-filesize")
        .arg("65536")
        .arg("--proto")
        .arg("=http,https");
    if let Some(resolve_entry) = curl_resolve {
        cmd.arg("--resolve").arg(resolve_entry);
    }
    cmd.arg("--config")
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);

    let run_curl = async {
        let mut child = cmd.spawn().ok()?;
        if let Some(mut stdin) = child.stdin.take() {
            let write_res = stdin.write_all(config.as_bytes()).await;
            drop(stdin);
            if write_res.is_err() {
                let _ = child.kill().await;
                let _ = child.wait().await;
                return None;
            }
        }
        let stdout = child.stdout.take()?;
        let (bytes, truncated) = read_bounded_stdout(stdout, MAX_BRIEF_READ_BYTES)
            .await
            .ok()?;
        if truncated {
            let _ = child.kill().await;
            let _ = child.wait().await;
            return None;
        }
        let status = child.wait().await.ok()?;
        if !status.success() {
            return None;
        }
        Some(bytes)
    };

    if let Ok(Some(bytes)) = tokio::time::timeout(Duration::from_secs(13), run_curl).await {
        if let Ok(resp) = serde_json::from_slice::<serde_json::Value>(&bytes) {
            if let Some(cleaned) = extract_llm_brief_content(&resp) {
                brief.plain_english = truncate_chars(&cleaned, 900);
                brief.summary = truncate_chars(&cleaned, 220);
                brief.ai_assisted = true;
                brief.ai_provider = Some(model);
            }
        }
    }

    brief
}

#[cfg(test)]
mod tests {
    use super::*;
    use repoforge_core::manifest::RepoManifest;
    use repoforge_core::verdict::{AdapterKind, HostOs};

    fn sample_manifest(notes: Option<&str>) -> RepoManifest {
        RepoManifest {
            schema_version: "1.0".into(),
            id: "demo/repo".into(),
            name: "demo".into(),
            category: "test".into(),
            subcategory: "node".into(),
            episode: "2026-07-10".into(),
            repo_url: "https://github.com/demo/repo".into(),
            commit_sha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            adapter: AdapterKind::NodeEphemeral,
            os_matrix: vec![HostOs::Linux],
            required_env_keys: vec![],
            declared_egress_domains: vec!["github.com".into()],
            budget_cap_usd: 0.10,
            preflight_binaries: vec!["git".into()],
            provision_cmd: None,
            smoke_probe_cmd: None,
            notes: notes.map(str::to_string),
        }
    }

    #[test]
    fn extract_local_brief_reads_package_json_and_scripts() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(
            tmp.path().join("package.json"),
            r#"{"name":"demo","description":"Fast local LLM proxy router","scripts":{"dev":"vite","test":"vitest"}}"#,
        )
        .unwrap();
        let brief = extract_local_brief(&sample_manifest(Some("fallback note")), tmp.path());
        assert_eq!(brief.summary, "Fast local LLM proxy router");
        assert!(brief.detected_stack.iter().any(|s| s.contains("Node.js")));
        assert!(brief
            .suggested_commands
            .contains(&"npm run test".to_string()));
        assert!(brief
            .suggested_commands
            .contains(&"npm run dev".to_string()));
        assert!(!brief.ai_assisted);
    }

    #[test]
    fn extract_local_brief_reads_readme_when_no_package_manifest() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(
            tmp.path().join("README.md"),
            "# Archive\n\n[![CI](https://example.com/badge.svg)](https://example.com)\n\nCurated reference archive of **system prompts** for [evaluation](https://example.com).\n",
        )
        .unwrap();
        let brief = extract_local_brief(&sample_manifest(None), tmp.path());
        assert_eq!(
            brief.summary,
            "Curated reference archive of system prompts for evaluation."
        );
        assert!(brief.source_files.contains(&"README.md".to_string()));
    }

    #[test]
    fn extract_local_brief_falls_back_to_manifest_notes() {
        let tmp = tempfile::tempdir().unwrap();
        let brief = extract_local_brief(
            &sample_manifest(Some("Manifest fallback description")),
            tmp.path(),
        );
        assert_eq!(brief.summary, "Manifest fallback description");
        #[cfg(windows)]
        assert_eq!(brief.suggested_commands, vec!["dir".to_string()]);
        #[cfg(not(windows))]
        assert_eq!(brief.suggested_commands, vec!["ls -la".to_string()]);
    }

    #[test]
    fn extract_local_brief_scopes_pytest_to_tests_dir_when_present() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(
            tmp.path().join("pyproject.toml"),
            "[project]\nname = 'pixelrag'\n[project.scripts]\npixelrag = 'pixelrag.cli:main'\npixelshot = 'pixelrag_render.render:main'\n[tool.pytest.ini_options]\n",
        )
        .unwrap();
        fs::create_dir_all(tmp.path().join("tests")).unwrap();
        let brief = extract_local_brief(&sample_manifest(None), tmp.path());
        assert!(brief
            .suggested_commands
            .iter()
            .any(|c| c == "python -m pytest tests"));
        assert!(brief
            .suggested_commands
            .iter()
            .any(|c| c == "pixelrag --help"));
        assert!(brief
            .suggested_commands
            .iter()
            .any(|c| c == "pixelshot --help"));
    }

    #[test]
    fn extract_local_brief_introspects_verification_scripts() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(
            tmp.path().join("package.json"),
            r#"{"name":"4ndr0mpv","description":"Standalone MPV suite","scripts":{"build":"node tools/build.mjs","check":"node tools/check.mjs","smoke":"node tools/smoke.mjs","verify:all":"npm run build && npm run check && npm run smoke"}}"#,
        )
        .unwrap();
        let brief = extract_local_brief(&sample_manifest(None), tmp.path());
        assert_eq!(
            brief.suggested_commands,
            vec![
                "npm run verify:all".to_string(),
                "npm run check".to_string(),
                "npm run smoke".to_string(),
                "npm run build".to_string(),
            ]
        );
    }

    #[test]
    fn parse_pyproject_scripts_supports_poetry_scripts() {
        let raw = "[tool.poetry]
name = 'strix'
[tool.poetry.scripts]
strix = 'strix.cli:main'
";
        let scripts = parse_pyproject_scripts(raw);
        assert_eq!(scripts, vec!["strix".to_string()]);
    }

    #[test]
    fn brief_detects_go_module_and_suggests_go_commands() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(
            tmp.path().join("go.mod"),
            "module github.com/junegunn/fzf\n\ngo 1.22\n",
        )
        .unwrap();
        fs::write(
            tmp.path().join("README.md"),
            "# fzf\n\nA command-line fuzzy finder.\n",
        )
        .unwrap();
        let manifest = RepoManifest::parse_and_validate(
            r#"
schema_version = "1.0"
id = "junegunn/fzf"
name = "fzf"
category = "edge-case-matrix"
subcategory = "native_guarded"
episode = "2026-12-11"
repo_url = "https://github.com/junegunn/fzf"
commit_sha = "75bf7e10a37a1083bad048e520b61214652773a8"
adapter = "native_guarded"
os_matrix = ["linux", "macos", "windows"]
"#,
        )
        .unwrap();
        let brief = extract_local_brief(&manifest, tmp.path());
        assert!(brief.detected_stack.iter().any(|s| s == "Go (go.mod)"));
        assert!(brief
            .suggested_commands
            .iter()
            .any(|c| c == "go test ./..."));
        assert!(brief
            .suggested_commands
            .iter()
            .any(|c| c == "go build ./..."));
    }

    #[test]
    fn validate_llm_url_allows_http_and_blocks_ssrf_and_flag_injection() {
        assert!(validate_llm_url("http://127.0.0.1:11434/api/chat"));
        assert!(validate_llm_url(
            "http://localhost:11434/v1/chat/completions"
        ));
        assert!(validate_llm_url("http://[::1]:11434/v1/chat/completions"));
        assert!(validate_llm_url(
            "https://api.openai.com/v1/chat/completions"
        ));
        assert!(validate_llm_url("https://104.18.7.192/v1/chat/completions"));
        assert!(validate_llm_url(
            "https://[2606:4700::6812:7c0]:443/v1/chat/completions"
        ));

        for blocked in [
            "",
            "file:///etc/passwd",
            "ftp://example.com/model",
            "-X",
            "--config=/etc/passwd",
            "http://127.0.0.1:11434/api chat",
            "http://127.0.0.1:11434/api\nX-Injected: 1",
            "http://127.0.0.1:11434/api\r\n",
            "http://127.0.0.1:11434/a\\b",
            "http://",
            "https:///no-host",
            // Remote cleartext HTTP forbidden (Bearer token protection)
            "http://api.openai.com/v1/chat/completions",
            // Cloud metadata and link-local
            "http://169.254.169.254/latest/meta-data/",
            "https://169.254.169.254/latest/meta-data/",
            "https://169.254.170.2/v2/credentials",
            "http://[::ffff:169.254.169.254]/latest/meta-data/",
            "https://[::ffff:169.254.169.254]/latest/meta-data/",
            "https://[::ffff:127.0.0.1]:11434/v1/chat/completions",
            "https://[fe80::1]/v1/chat/completions",
            "https://[fe80::1%25eth0]/v1/chat/completions",
            "https://[fc00::1]/v1/chat/completions",
            "https://[2002:a9fe:a9fe::1]/latest/meta-data/",
            "https://100.100.100.200/latest/meta-data/",
            "https://metadata.google.internal/computeMetadata/v1/",
            "https://sub.metadata.google.internal/",
            // Private/unspecified/reserved IPv4
            "https://10.0.0.1/v1/chat/completions",
            "https://172.16.0.1/v1/chat/completions",
            "https://192.168.1.1/v1/chat/completions",
            "https://0.0.0.0/v1/chat/completions",
            "http://0.0.0.0:11434/v1/chat/completions",
            // Userinfo authority confusion
            "http://localhost@169.254.169.254/latest/meta-data/",
            "https://api.openai.com@169.254.169.254/",
            // Alternate decimal/hex/octal/short-form IPv4 encodings
            "https://2852039166/latest/meta-data/",
            "https://0xa9fea9fe/latest/meta-data/",
            "https://0251.0376.0251.0376/latest/meta-data/",
            "https://169.254.43518/latest/meta-data/",
            // Invalid ports
            "http://127.0.0.1:0/v1/chat/completions",
            "http://127.0.0.1:99999/v1/chat/completions",
        ] {
            assert!(
                !validate_llm_url(blocked),
                "expected validate_llm_url to reject: {blocked}"
            );
        }
    }

    #[tokio::test]
    async fn vet_resolved_ips_blocks_dns_rebinding_and_pins_curl_resolve() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

        let remote = LlmHost::RemoteDomain("api.openai.com".to_string());
        let pub_v4 = IpAddr::V4(Ipv4Addr::new(104, 18, 7, 192));
        let pub_v6 = IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0x6812, 0x07c0));
        let meta_v4 = IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254));
        let mapped_meta = IpAddr::V6(Ipv4Addr::new(169, 254, 169, 254).to_ipv6_mapped());
        let ali_meta = IpAddr::V4(Ipv4Addr::new(100, 100, 100, 200));
        let loop_v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);

        assert_eq!(vet_resolved_ips_for_host(&remote, 443, &[]), None);
        assert_eq!(vet_resolved_ips_for_host(&remote, 443, &[meta_v4]), None);
        assert_eq!(
            vet_resolved_ips_for_host(&remote, 443, &[mapped_meta]),
            None
        );
        assert_eq!(vet_resolved_ips_for_host(&remote, 443, &[ali_meta]), None);
        assert_eq!(vet_resolved_ips_for_host(&remote, 443, &[loop_v4]), None);
        assert_eq!(
            vet_resolved_ips_for_host(&remote, 443, &[pub_v4, meta_v4]),
            None
        );
        assert_eq!(
            vet_resolved_ips_for_host(&remote, 443, &[pub_v4, pub_v6]),
            Some(Some(
                "api.openai.com:443:104.18.7.192,[2606:4700::6812:7c0]".to_string()
            ))
        );
        assert_eq!(
            vet_resolved_ips_for_host(&LlmHost::Localhost, 11434, &[pub_v4]),
            None
        );
        assert_eq!(
            vet_resolved_ips_for_host(&LlmHost::Ip(IpAddr::V6(Ipv6Addr::LOCALHOST)), 11434, &[]),
            Some(None)
        );

        let local_target =
            resolve_vetted_llm_target("http://localhost:11434/v1/chat/completions").await;
        assert!(
            matches!(local_target, Some(Some(ref entry)) if entry.starts_with("localhost:11434:")),
            "expected vetted localhost --resolve entry, got {local_target:?}"
        );
    }

    #[test]
    fn resolve_llm_credentials_pairs_api_key_strictly_by_url_source() {
        let override_cfg = LlmBriefConfig {
            llm_url: Some("https://override.example/v1/chat/completions".to_string()),
            model: Some("custom-model".to_string()),
            api_key: None,
        };
        let (url, model, key) = resolve_llm_credentials_from(
            Some(&override_cfg),
            Some("https://env.example/v1/chat/completions"),
            Some("env-model"),
            Some("env-secret-key"),
        )
        .unwrap();
        assert_eq!(url, "https://override.example/v1/chat/completions");
        assert_eq!(model, "custom-model");
        assert_eq!(key, None);

        let override_with_key = LlmBriefConfig {
            llm_url: Some("https://override.example/v1/chat/completions".to_string()),
            model: None,
            api_key: Some("caller-key".to_string()),
        };
        let (_, _, key2) = resolve_llm_credentials_from(
            Some(&override_with_key),
            Some("https://env.example/v1/chat/completions"),
            Some("env-model"),
            Some("env-secret-key"),
        )
        .unwrap();
        assert_eq!(key2.as_deref(), Some("caller-key"));

        let (env_url, env_model, env_key) = resolve_llm_credentials_from(
            Some(&LlmBriefConfig::default()),
            Some("https://env.example/v1/chat/completions"),
            Some("env-model"),
            Some("env-secret-key"),
        )
        .unwrap();
        assert_eq!(env_url, "https://env.example/v1/chat/completions");
        assert_eq!(env_model, "env-model");
        assert_eq!(env_key.as_deref(), Some("env-secret-key"));

        assert_eq!(
            resolve_llm_credentials_from(None, None, Some("env-model"), Some("env-secret-key")),
            None
        );
    }

    #[test]
    fn llm_brief_config_redacts_debug_and_skips_serializing_api_key() {
        let secret = "sk-top-secret-brief-key-1234";
        let cfg = LlmBriefConfig {
            llm_url: Some("https://api.openai.com/v1/chat/completions".to_string()),
            model: Some("gpt-4o-mini".to_string()),
            api_key: Some(secret.to_string()),
        };
        let dbg = format!("{cfg:?}");
        assert!(dbg.contains("[REDACTED]"), "expected redaction in {dbg}");
        assert!(!dbg.contains(secret), "secret leaked in {dbg}");

        let json = serde_json::to_string(&cfg).unwrap();
        assert!(!json.contains("api_key"), "api_key serialized in {json}");
        assert!(!json.contains(secret), "secret leaked in {json}");
    }

    #[tokio::test]
    async fn read_bounded_stdout_enforces_cap_and_flags_truncation() {
        let exact = vec![b'a'; MAX_BRIEF_READ_BYTES];
        let (buf_exact, trunc_exact) = read_bounded_stdout(exact.as_slice(), MAX_BRIEF_READ_BYTES)
            .await
            .unwrap();
        assert_eq!(buf_exact.len(), MAX_BRIEF_READ_BYTES);
        assert!(!trunc_exact);

        let over = vec![b'b'; MAX_BRIEF_READ_BYTES + 50_000];
        let (buf_over, trunc_over) = read_bounded_stdout(over.as_slice(), MAX_BRIEF_READ_BYTES)
            .await
            .unwrap();
        assert_eq!(buf_over.len(), MAX_BRIEF_READ_BYTES);
        assert!(trunc_over);
    }

    #[tokio::test]
    async fn generate_repo_brief_with_config_refines_over_loopback_and_aborts_oversized_stream() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        async fn drain_http_request(stream: &mut tokio::net::TcpStream) {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            let mut header_end = None;
            let mut content_len = 0usize;
            while buf.len() < 65_536 {
                let Ok(n) = stream.read(&mut chunk).await else {
                    break;
                };
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                if header_end.is_none() {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = Some(pos + 4);
                        let hdr = String::from_utf8_lossy(&buf[..pos]);
                        for line in hdr.lines() {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.eq_ignore_ascii_case("content-length") {
                                    content_len = v.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                    }
                }
                if let Some(end) = header_end {
                    if buf.len() >= end + content_len {
                        break;
                    }
                }
            }
        }

        let listener_ok = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_ok = listener_ok.local_addr().unwrap();
        let srv_ok = tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener_ok.accept().await {
                drain_http_request(&mut stream).await;
                let body = r#"{"choices":[{"message":{"content":"Loopback brief refined cleanly over HTTP."}}]}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let manifest = sample_manifest(Some("Deterministic fallback note"));
        let ok_cfg = LlmBriefConfig {
            llm_url: Some(format!("http://{addr_ok}/v1/chat/completions")),
            model: Some("local-test-model".to_string()),
            api_key: None,
        };
        let brief_ok =
            generate_repo_brief_with_config(&manifest, Some(tmp.path()), Some(&ok_cfg)).await;
        let _ = srv_ok.await;
        assert!(brief_ok.ai_assisted, "expected loopback LLM refinement");
        assert_eq!(brief_ok.ai_provider.as_deref(), Some("local-test-model"));
        assert_eq!(
            brief_ok.plain_english,
            "Loopback brief refined cleanly over HTTP."
        );

        let listener_big = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_big = listener_big.local_addr().unwrap();
        let srv_big = tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener_big.accept().await {
                drain_http_request(&mut stream).await;
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                let chunk_data = vec![b'x'; 32_768];
                let chunk_hdr = format!("{:x}\r\n", chunk_data.len());
                for _ in 0..5 {
                    if stream.write_all(chunk_hdr.as_bytes()).await.is_err()
                        || stream.write_all(&chunk_data).await.is_err()
                        || stream.write_all(b"\r\n").await.is_err()
                    {
                        break;
                    }
                }
                let _ = stream.write_all(b"0\r\n\r\n").await;
                let _ = stream.shutdown().await;
            }
        });

        let big_cfg = LlmBriefConfig {
            llm_url: Some(format!("http://{addr_big}/v1/chat/completions")),
            model: Some("oversized-model".to_string()),
            api_key: None,
        };
        let brief_big =
            generate_repo_brief_with_config(&manifest, Some(tmp.path()), Some(&big_cfg)).await;
        let _ = srv_big.await;
        assert!(
            !brief_big.ai_assisted,
            "oversized chunked LLM response must abort and fall back"
        );
        assert_eq!(brief_big.summary, "Deterministic fallback note");
    }

    #[test]
    fn escape_curl_config_value_escapes_backslashes_and_quotes() {
        assert_eq!(escape_curl_config_value(r#"a"b\c\"d"#), r#"a\"b\\c\\\"d"#);
    }

    #[test]
    fn extract_llm_brief_content_supports_openai_and_ollama_responses() {
        let openai = serde_json::json!({
            "choices": [{ "message": { "content": "  Fast local\nCLI proxy router.  " } }]
        });
        assert_eq!(
            extract_llm_brief_content(&openai).as_deref(),
            Some("Fast local CLI proxy router.")
        );

        let ollama = serde_json::json!({
            "message": { "role": "assistant", "content": "Compact Rust sandbox runner.\r\n" }
        });
        assert_eq!(
            extract_llm_brief_content(&ollama).as_deref(),
            Some("Compact Rust sandbox runner.")
        );

        let too_short = serde_json::json!({
            "message": { "content": "Too short" }
        });
        assert_eq!(extract_llm_brief_content(&too_short), None);

        let missing = serde_json::json!({ "ok": true });
        assert_eq!(extract_llm_brief_content(&missing), None);
    }

    #[test]
    fn build_plain_english_merges_product_note_and_readme_without_duplication() {
        let merged = build_plain_english(
            "ripgrep",
            Some("Fast recursive command-line text search tool"),
            None,
            Some("ripgrep recursively searches directories for a regex pattern while respecting .gitignore."),
        );
        assert!(merged.contains("Fast recursive command-line text search tool."));
        assert!(merged.contains("respecting .gitignore."));

        let dedup = build_plain_english(
            "zod",
            Some("TypeScript-first schema validation library"),
            Some("TypeScript-first schema validation library"),
            None,
        );
        assert_eq!(dedup, "TypeScript-first schema validation library.");
    }

    #[test]
    fn pinned_github_raw_readme_url_requires_github_https_and_40_hex_sha() {
        assert_eq!(
            pinned_github_raw_readme_url(
                "https://github.com/burntsushi/ripgrep",
                "1234567890abcdef1234567890abcdef12345678",
            )
            .as_deref(),
            Some("https://raw.githubusercontent.com/burntsushi/ripgrep/1234567890abcdef1234567890abcdef12345678/README.md")
        );
        assert_eq!(
            pinned_github_raw_readme_url("https://github.com/burntsushi/ripgrep", "main"),
            None
        );
        assert_eq!(
            pinned_github_raw_readme_url(
                "https://gitlab.com/foo/bar",
                "1234567890abcdef1234567890abcdef12345678",
            ),
            None
        );
    }
}
