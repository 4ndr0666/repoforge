use repoforge_core::manifest::RepoManifest;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::time::Duration;

const MAX_BRIEF_READ_BYTES: usize = 65_536;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct LlmBriefConfig {
    #[serde(default)]
    pub llm_url: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub api_key: Option<String>,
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
        suggested_commands.push("ls -la".to_string());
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

fn validate_llm_url(url: &str) -> bool {
    if url.is_empty() || url.starts_with('-') {
        return false;
    }
    if url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    let Some(rest) = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
    else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    !authority.is_empty()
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

async fn fetch_pinned_github_readme(manifest: &RepoManifest) -> Option<String> {
    use std::process::Stdio;
    let url = pinned_github_raw_readme_url(&manifest.repo_url, &manifest.commit_sha)?;
    let mut cmd = tokio::process::Command::new("curl");
    cmd.arg("-fsSL")
        .arg("--max-time")
        .arg("5")
        .arg("--max-filesize")
        .arg("65536")
        .arg("--proto")
        .arg("=https")
        .arg(&url)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let out = tokio::time::timeout(Duration::from_secs(6), cmd.output())
        .await
        .ok()?
        .ok()?;
    if !out.status.success() || out.stdout.is_empty() {
        return None;
    }
    let slice = if out.stdout.len() > MAX_BRIEF_READ_BYTES {
        &out.stdout[..MAX_BRIEF_READ_BYTES]
    } else {
        &out.stdout[..]
    };
    Some(String::from_utf8_lossy(slice).into_owned())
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

    let resolved_url = llm_override
        .and_then(|c| c.llm_url.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            std::env::var("REPOFORGE_LLM_URL")
                .ok()
                .map(|s| s.trim().to_string())
        });
    let Some(llm_url) = resolved_url else {
        return brief;
    };
    if !validate_llm_url(&llm_url) {
        return brief;
    }

    let model = llm_override
        .and_then(|c| c.model.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            std::env::var("REPOFORGE_LLM_MODEL")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| "llama3.2".to_string());
    let api_key = llm_override
        .and_then(|c| c.api_key.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| std::env::var("REPOFORGE_LLM_API_KEY").ok());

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
        .arg("--max-time")
        .arg("12")
        .arg("--proto")
        .arg("=http,https")
        .arg("--config")
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let run_curl = async {
        let mut child = cmd.spawn().ok()?;
        if let Some(mut stdin) = child.stdin.take() {
            let write_res = stdin.write_all(config.as_bytes()).await;
            drop(stdin);
            if write_res.is_err() {
                let _ = child.kill().await;
                return None;
            }
        }
        child.wait_with_output().await.ok()
    };

    let output = tokio::time::timeout(Duration::from_secs(13), run_curl).await;
    if let Ok(Some(out)) = output {
        if out.status.success() {
            if let Ok(resp) = serde_json::from_slice::<serde_json::Value>(&out.stdout) {
                if let Some(cleaned) = extract_llm_brief_content(&resp) {
                    brief.plain_english = truncate_chars(&cleaned, 900);
                    brief.summary = truncate_chars(&cleaned, 220);
                    brief.ai_assisted = true;
                    brief.ai_provider = Some(model);
                }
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
            "https://api.openai.com/v1/chat/completions"
        ));
        assert!(validate_llm_url("http://[::1]:11434/v1/chat/completions"));

        assert!(!validate_llm_url(""));
        assert!(!validate_llm_url("file:///etc/passwd"));
        assert!(!validate_llm_url("ftp://example.com/model"));
        assert!(!validate_llm_url("-X"));
        assert!(!validate_llm_url("--config=/etc/passwd"));
        assert!(!validate_llm_url("http://127.0.0.1:11434/api chat"));
        assert!(!validate_llm_url(
            "http://127.0.0.1:11434/api\nX-Injected: 1"
        ));
        assert!(!validate_llm_url("http://127.0.0.1:11434/api\r\n"));
        assert!(!validate_llm_url("http://"));
        assert!(!validate_llm_url("https:///no-host"));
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
