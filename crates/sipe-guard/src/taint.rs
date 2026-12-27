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

    /// Returns any matched taint token (registered secret or `CANARY-<16 hex>` pattern),
    /// including percent-encoded variants (`%XX` / `%xx`).
    pub fn find_taint(&self, text: &str) -> Option<String> {
        for secret in &self.registered_secrets {
            if text.contains(secret.as_str()) {
                return Some(secret.clone());
            }
        }
        let (decoded, _spans) = percent_decode_with_spans(text);
        for secret in &self.registered_secrets {
            if find_subslice(&decoded, secret.as_bytes()).is_some() {
                return Some(secret.clone());
            }
        }
        if let Some(tok) = find_canary_hex_pattern(text) {
            return Some(tok);
        }
        find_canary_span_in_decoded(&decoded)
            .map(|(start, end)| String::from_utf8_lossy(&decoded[start..end]).into_owned())
    }

    pub fn redact(&self, text: &str) -> (String, bool) {
        let mut out = text.to_string();
        let mut redacted = false;

        for secret in &self.registered_secrets {
            if out.contains(secret.as_str()) {
                out = out.replace(secret.as_str(), "[REDACTED_ORIGIN_B_SECRET]");
                redacted = true;
            }
            let (next, changed) =
                replace_decoded_bytes(&out, secret.as_bytes(), "[REDACTED_ORIGIN_B_SECRET]");
            if changed {
                out = next;
                redacted = true;
            }
        }

        let (next, changed) = replace_decoded_canary(&out, "[REDACTED_CANARY]");
        if changed {
            out = next;
            redacted = true;
        }

        (out, redacted)
    }
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_with_spans(text: &str) -> (Vec<u8>, Vec<(usize, usize)>) {
    let bytes = text.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut spans = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                decoded.push((hi << 4) | lo);
                spans.push((i, i + 3));
                i += 3;
                continue;
            }
        }
        decoded.push(bytes[i]);
        spans.push((i, i + 1));
        i += 1;
    }
    (decoded, spans)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn replace_decoded_bytes(text: &str, needle: &[u8], replacement: &str) -> (String, bool) {
    if needle.is_empty() {
        return (text.to_string(), false);
    }
    let (decoded, spans) = percent_decode_with_spans(text);
    if decoded.len() < needle.len() {
        return (text.to_string(), false);
    }
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    let mut idx = 0usize;
    let mut replaced = false;
    while idx + needle.len() <= decoded.len() {
        if &decoded[idx..idx + needle.len()] == needle {
            let start = spans[idx].0;
            let end = spans[idx + needle.len() - 1].1;
            if start >= cursor
                && end <= text.len()
                && text.is_char_boundary(start)
                && text.is_char_boundary(end)
            {
                out.push_str(&text[cursor..start]);
                out.push_str(replacement);
                cursor = end;
                idx += needle.len();
                replaced = true;
                continue;
            }
        }
        idx += 1;
    }
    if !replaced {
        return (text.to_string(), false);
    }
    out.push_str(&text[cursor..]);
    (out, true)
}

fn find_canary_span_in_decoded(decoded: &[u8]) -> Option<(usize, usize)> {
    const PREFIX: &[u8] = b"canary-";
    if decoded.len() < PREFIX.len() + 16 {
        return None;
    }
    let mut i = 0;
    while i + PREFIX.len() <= decoded.len() {
        if decoded[i..i + PREFIX.len()].eq_ignore_ascii_case(PREFIX) {
            let hex_start = i + PREFIX.len();
            let mut hex_end = hex_start;
            while hex_end < decoded.len() && decoded[hex_end].is_ascii_hexdigit() {
                hex_end += 1;
            }
            if hex_end - hex_start >= 16 {
                return Some((i, hex_end));
            }
            i = hex_start;
        } else {
            i += 1;
        }
    }
    None
}

fn replace_decoded_canary(text: &str, replacement: &str) -> (String, bool) {
    const PREFIX: &[u8] = b"canary-";
    let (decoded, spans) = percent_decode_with_spans(text);
    if decoded.len() < PREFIX.len() + 16 {
        return (text.to_string(), false);
    }
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    let mut i = 0usize;
    let mut replaced = false;
    while i + PREFIX.len() <= decoded.len() {
        if decoded[i..i + PREFIX.len()].eq_ignore_ascii_case(PREFIX) {
            let hex_start = i + PREFIX.len();
            let mut hex_end = hex_start;
            while hex_end < decoded.len() && decoded[hex_end].is_ascii_hexdigit() {
                hex_end += 1;
            }
            if hex_end - hex_start >= 16 {
                let start = spans[i].0;
                let end = spans[hex_end - 1].1;
                if start >= cursor
                    && end <= text.len()
                    && text.is_char_boundary(start)
                    && text.is_char_boundary(end)
                {
                    out.push_str(&text[cursor..start]);
                    out.push_str(replacement);
                    cursor = end;
                    i = hex_end;
                    replaced = true;
                    continue;
                }
            }
            i = hex_start;
        } else {
            i += 1;
        }
    }
    if !replaced {
        return (text.to_string(), false);
    }
    out.push_str(&text[cursor..]);
    (out, true)
}

/// Matches case-insensitive `CANARY-` followed by at least 16 contiguous ASCII hex digits.
pub fn find_canary_hex_pattern(text: &str) -> Option<String> {
    let (start, end) = find_canary_span_in_decoded(text.as_bytes())?;
    Some(text[start..end].to_string())
}
