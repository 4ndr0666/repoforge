use std::collections::BTreeSet;

/// Zero-dependency detector for `CANARY-<16 hex>` tokens and explicitly registered Origin B secrets.
#[derive(Debug, Default, Clone)]
pub struct TaintTracker {
    registered_secrets: BTreeSet<String>,
}

impl TaintTracker {
    pub fn register_secret(&mut self, secret: impl Into<String>) {
        let s = secret.into();
        if !s.trim().is_empty() {
            self.registered_secrets.insert(s);
        }
    }

    pub fn registered_count(&self) -> usize {
        self.registered_secrets.len()
    }

    /// Returns any matched taint token (registered secret or `CANARY-<16 hex>` pattern).
    pub fn find_taint(&self, text: &str) -> Option<String> {
        for secret in &self.registered_secrets {
            if text.contains(secret.as_str()) {
                return Some(secret.clone());
            }
        }
        find_canary_hex_pattern(text)
    }

    pub fn redact(&self, text: &str) -> (String, bool) {
        let mut out = text.to_string();
        let mut redacted = false;

        for secret in &self.registered_secrets {
            if out.contains(secret.as_str()) {
                out = out.replace(secret.as_str(), "[REDACTED_ORIGIN_B_SECRET]");
                redacted = true;
            }
        }

        while let Some(tok) = find_canary_hex_pattern(&out) {
            out = out.replace(&tok, "[REDACTED_CANARY]");
            redacted = true;
        }

        (out, redacted)
    }
}

/// Matches `CANARY-` followed by at least 16 contiguous ASCII hex digits.
pub fn find_canary_hex_pattern(text: &str) -> Option<String> {
    const PREFIX: &str = "CANARY-";
    let bytes = text.as_bytes();
    let mut start = 0;
    while let Some(pos) = text[start..].find(PREFIX) {
        let abs = start + pos;
        let hex_start = abs + PREFIX.len();
        let mut hex_end = hex_start;
        while hex_end < bytes.len() && bytes[hex_end].is_ascii_hexdigit() {
            hex_end += 1;
        }
        if hex_end - hex_start >= 16 {
            return Some(text[abs..hex_end].to_string());
        }
        start = hex_start;
    }
    None
}
