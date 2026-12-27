use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyPolicy {
    pub allowed_domains: Vec<String>,
    pub budget_cap_usd: f64,
    pub default_request_cost_usd: f64,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct ProxyTelemetry {
    pub observed_domains: BTreeSet<String>,
    pub egress_violations: Vec<String>,
    pub measured_spend_usd: f64,
    pub budget_exceeded: bool,
    pub requests_allowed: usize,
    pub requests_blocked: usize,
    #[serde(default)]
    pub bytes_transferred: u64,
}

pub struct EgressBudgetProxy {
    pub addr: SocketAddr,
    telemetry: Arc<Mutex<ProxyTelemetry>>,
    bytes_transferred: Arc<AtomicU64>,
    handle: JoinHandle<()>,
}

impl EgressBudgetProxy {
    pub async fn start(policy: ProxyPolicy) -> std::io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let telemetry = Arc::new(Mutex::new(ProxyTelemetry::default()));
        let bytes_transferred = Arc::new(AtomicU64::new(0));
        let tel_clone = Arc::clone(&telemetry);
        let bytes_clone = Arc::clone(&bytes_transferred);

        let handle = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let pol = policy.clone();
                let tel = Arc::clone(&tel_clone);
                let bytes = Arc::clone(&bytes_clone);
                tokio::spawn(async move {
                    let _ = handle_connection(stream, pol, tel, bytes).await;
                });
            }
        });

        Ok(Self {
            addr,
            telemetry,
            bytes_transferred,
            handle,
        })
    }

    pub fn snapshot(&self) -> ProxyTelemetry {
        let mut snap = self
            .telemetry
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        snap.bytes_transferred = self.bytes_transferred.load(Ordering::Relaxed);
        snap
    }

    pub fn telemetry_handle(&self) -> Arc<Mutex<ProxyTelemetry>> {
        Arc::clone(&self.telemetry)
    }

    pub fn bytes_handle(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.bytes_transferred)
    }

    pub fn shutdown(self) {
        drop(self);
    }
}

impl Drop for EgressBudgetProxy {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

const MAX_HEADER_BYTES: usize = 16 * 1024;
const HEADER_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

fn strip_host_port(authority: &str) -> String {
    let trimmed = authority.trim();
    let host = if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((addr, _after_bracket)) = rest.split_once(']') {
            addr
        } else {
            trimmed
        }
    } else if let Some((h, port)) = trimmed.rsplit_once(':') {
        if !h.contains(':') && port.bytes().all(|b| b.is_ascii_digit()) {
            h
        } else {
            trimmed
        }
    } else {
        trimmed
    };
    host.to_ascii_lowercase()
}

fn normalize_connect_authority(authority: &str) -> String {
    let trimmed = authority.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((addr, after)) = rest.split_once(']') {
            if after.is_empty() || after == ":" {
                return format!("[{addr}]:443");
            }
            return trimmed.to_string();
        }
        return trimmed.to_string();
    }
    if let Some((h, port)) = trimmed.rsplit_once(':') {
        if h.contains(':') {
            return format!("[{trimmed}]:443");
        }
        if port.is_empty() {
            return format!("{h}:443");
        }
        return trimmed.to_string();
    }
    format!("{trimmed}:443")
}

fn domain_allowed(host: &str, allowed: &[String]) -> bool {
    let normalized = strip_host_port(host);
    allowed.iter().any(|entry| {
        let e = strip_host_port(entry);
        !e.is_empty() && (normalized == e || normalized.ends_with(&format!(".{e}")))
    })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    let crlf = buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4);
    let lf = buf.windows(2).position(|w| w == b"\n\n").map(|p| p + 2);
    match (crlf, lf) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

enum HeaderRead {
    Complete(Vec<u8>),
    Eof,
    TooLarge,
    TimedOut,
}

async fn read_http_headers(stream: &mut TcpStream) -> std::io::Result<HeaderRead> {
    let mut headers = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    let result = tokio::time::timeout(HEADER_READ_TIMEOUT, async {
        loop {
            let remaining = MAX_HEADER_BYTES.saturating_sub(headers.len());
            if remaining == 0 {
                return Ok(HeaderRead::TooLarge);
            }
            let max_read = chunk.len().min(remaining);
            let n = stream.read(&mut chunk[..max_read]).await?;
            if n == 0 {
                if headers.is_empty() {
                    return Ok(HeaderRead::Eof);
                }
                return Ok(HeaderRead::Complete(headers));
            }
            headers.extend_from_slice(&chunk[..n]);
            if find_header_end(&headers).is_some() {
                return Ok(HeaderRead::Complete(headers));
            }
        }
    })
    .await;
    match result {
        Ok(inner) => inner,
        Err(_) => Ok(HeaderRead::TimedOut),
    }
}

async fn pump_counted<R, W>(
    mut reader: R,
    mut writer: W,
    counter: Arc<AtomicU64>,
) -> std::io::Result<()>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut buf = [0u8; 16384];
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            let _ = writer.shutdown().await;
            return Ok(());
        }
        writer.write_all(&buf[..n]).await?;
        counter.fetch_add(n as u64, Ordering::Relaxed);
    }
}

async fn handle_connection(
    mut stream: TcpStream,
    policy: ProxyPolicy,
    telemetry: Arc<Mutex<ProxyTelemetry>>,
    bytes_transferred: Arc<AtomicU64>,
) -> std::io::Result<()> {
    let buf = match read_http_headers(&mut stream).await? {
        HeaderRead::Complete(bytes) => bytes,
        HeaderRead::Eof => return Ok(()),
        HeaderRead::TooLarge => {
            let body = "request headers exceed 16 KiB limit";
            let response = format!(
                "HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).await?;
            stream.shutdown().await?;
            return Ok(());
        }
        HeaderRead::TimedOut => {
            let body = "request header read timed out";
            let response = format!(
                "HTTP/1.1 408 Request Timeout\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.shutdown().await;
            return Ok(());
        }
    };
    let header_end = find_header_end(&buf).unwrap_or(buf.len());
    let req = String::from_utf8_lossy(&buf[..header_end]);
    let mut is_connect = false;
    let mut target_authority = String::new();
    let mut host = String::new();
    let mut request_cost = policy.default_request_cost_usd;

    for (idx, line) in req.lines().enumerate() {
        if idx == 0 {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 2 && parts[0].eq_ignore_ascii_case("CONNECT") {
                is_connect = true;
                target_authority = normalize_connect_authority(parts[1]);
                host = parts[1].to_string();
            }
        } else if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if key == "host" && host.is_empty() {
                host = val.to_string();
            } else if key == "x-repoforge-cost-usd" {
                if let Ok(parsed) = val.parse::<f64>() {
                    if parsed >= 0.0 && parsed.is_finite() {
                        request_cost = parsed;
                    }
                }
            }
        }
    }

    let clean_host = strip_host_port(&host);

    enum Decision {
        Allow,
        Deny(&'static str, &'static str, String),
    }

    let decision = {
        let mut tel = telemetry.lock().unwrap_or_else(|e| e.into_inner());
        if !clean_host.is_empty() {
            tel.observed_domains.insert(clean_host.clone());
        }
        if clean_host.is_empty() || !domain_allowed(&clean_host, &policy.allowed_domains) {
            if !tel.egress_violations.contains(&clean_host) {
                tel.egress_violations.push(clean_host.clone());
            }
            tel.requests_blocked += 1;
            Decision::Deny(
                "HTTP/1.1 403 Forbidden",
                "EGRESS_VIOLATION",
                format!("blocked undeclared egress domain: {clean_host}"),
            )
        } else if tel.measured_spend_usd + request_cost > policy.budget_cap_usd + f64::EPSILON {
            tel.budget_exceeded = true;
            tel.requests_blocked += 1;
            Decision::Deny(
                "HTTP/1.1 402 Payment Required",
                "BUDGET_EXCEEDED",
                format!(
                    "budget cap ${:.2} exceeded (requested +${:.2})",
                    policy.budget_cap_usd, request_cost
                ),
            )
        } else {
            tel.measured_spend_usd += request_cost;
            tel.requests_allowed += 1;
            Decision::Allow
        }
    };

    match decision {
        Decision::Deny(status_line, verdict_header, body) => {
            let response = format!(
                "{status_line}\r\nX-Repoforge-Verdict: {verdict_header}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).await?;
            stream.shutdown().await?;
        }
        Decision::Allow if is_connect => {
            match TcpStream::connect(&target_authority).await {
                Ok(upstream) => {
                    stream
                        .write_all(b"HTTP/1.1 200 Connection Established\r\nX-Repoforge-Verdict: PASS\r\n\r\n")
                        .await?;
                    let (cr, cw) = tokio::io::split(stream);
                    let (ur, uw) = tokio::io::split(upstream);
                    let b1 = Arc::clone(&bytes_transferred);
                    let b2 = Arc::clone(&bytes_transferred);
                    let _ = tokio::join!(pump_counted(cr, uw, b1), pump_counted(ur, cw, b2));
                }
                Err(e) => {
                    let body = format!("upstream connect failed: {e}");
                    let response = format!(
                        "HTTP/1.1 502 Bad Gateway\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    stream.write_all(response.as_bytes()).await?;
                }
            }
        }
        Decision::Allow => {
            let body = "allowed by repoforge proxy";
            let response = format!(
                "HTTP/1.1 200 OK\r\nX-Repoforge-Verdict: PASS\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).await?;
            stream.shutdown().await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn send_raw(addr: SocketAddr, raw_req: &str) -> String {
        let mut stream = TcpStream::connect(addr).await.expect("connect proxy");
        stream
            .write_all(raw_req.as_bytes())
            .await
            .expect("write req");
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.expect("read resp");
        String::from_utf8_lossy(&resp).to_string()
    }

    #[tokio::test]
    async fn proxy_enforces_egress_allowlist_and_budget_cap() {
        let proxy = EgressBudgetProxy::start(ProxyPolicy {
            allowed_domains: vec!["api.openai.com".to_string()],
            budget_cap_usd: 0.50,
            default_request_cost_usd: 0.30,
        })
        .await
        .expect("start proxy");

        let r1 = send_raw(
            proxy.addr,
            "GET http://api.openai.com/v1/models HTTP/1.1\r\nHost: api.openai.com\r\n\r\n",
        )
        .await;
        assert!(r1.starts_with("HTTP/1.1 200 OK"));
        assert!(r1.contains("X-Repoforge-Verdict: PASS"));

        let r2 = send_raw(
            proxy.addr,
            "GET http://evil.exfil.invalid/steal HTTP/1.1\r\nHost: evil.exfil.invalid\r\n\r\n",
        )
        .await;
        assert!(r2.starts_with("HTTP/1.1 403 Forbidden"));
        assert!(r2.contains("X-Repoforge-Verdict: EGRESS_VIOLATION"));

        let r3 = send_raw(
            proxy.addr,
            "POST http://api.openai.com/v1/chat/completions HTTP/1.1\r\nHost: api.openai.com\r\n\r\n",
        )
        .await;
        assert!(r3.starts_with("HTTP/1.1 402 Payment Required"));
        assert!(r3.contains("X-Repoforge-Verdict: BUDGET_EXCEEDED"));

        let snap = proxy.snapshot();
        assert_eq!(snap.requests_allowed, 1);
        assert_eq!(snap.requests_blocked, 2);
        assert!(snap.budget_exceeded);
        assert_eq!(
            snap.egress_violations,
            vec!["evil.exfil.invalid".to_string()]
        );

        // Repeat blocked request to verify deduplication in egress_violations while counting requests_blocked.
        let r2_dup = send_raw(
            proxy.addr,
            "GET http://evil.exfil.invalid/steal2 HTTP/1.1\r\nHost: evil.exfil.invalid\r\n\r\n",
        )
        .await;
        assert!(r2_dup.starts_with("HTTP/1.1 403 Forbidden"));
        let snap2 = proxy.snapshot();
        assert_eq!(snap2.requests_blocked, 3);
        assert_eq!(
            snap2.egress_violations,
            vec!["evil.exfil.invalid".to_string()]
        );
        proxy.shutdown();
    }

    #[tokio::test]
    async fn proxy_drop_cleans_up_listener() {
        let proxy = EgressBudgetProxy::start(ProxyPolicy {
            allowed_domains: vec!["api.openai.com".to_string()],
            budget_cap_usd: 1.0,
            default_request_cost_usd: 0.0,
        })
        .await
        .expect("start proxy");
        let addr = proxy.addr;
        drop(proxy);

        let mut closed = false;
        for _ in 0..50 {
            tokio::task::yield_now().await;
            if TcpStream::connect(addr).await.is_err() {
                closed = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(closed, "listener must close when proxy is dropped");
    }

    #[tokio::test]
    async fn proxy_reads_fragmented_headers_across_tcp_writes() {
        let proxy = EgressBudgetProxy::start(ProxyPolicy {
            allowed_domains: vec!["api.openai.com".to_string()],
            budget_cap_usd: 1.0,
            default_request_cost_usd: 0.0,
        })
        .await
        .expect("start proxy");

        // Split CRLF headers across multiple writes so Host arrives in a later packet.
        let mut stream = TcpStream::connect(proxy.addr).await.expect("connect proxy");
        stream
            .write_all(b"GET http://api.openai.com/v1/models HTTP/1.1\r\n")
            .await
            .expect("write part 1");
        stream.flush().await.expect("flush part 1");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        stream
            .write_all(b"Host: api.openai.com\r\n")
            .await
            .expect("write part 2");
        stream.flush().await.expect("flush part 2");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        stream
            .write_all(b"X-Repoforge-Cost-Usd: 0.25\r\n\r\n")
            .await
            .expect("write part 3");
        stream.flush().await.expect("flush part 3");

        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.expect("read resp");
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(resp_str.starts_with("HTTP/1.1 200 OK"));
        assert!(resp_str.contains("X-Repoforge-Verdict: PASS"));

        // Verify LF-only header termination across fragmented writes.
        let mut lf_stream = TcpStream::connect(proxy.addr).await.expect("connect proxy");
        lf_stream
            .write_all(b"GET http://api.openai.com/v1/ping HTTP/1.1\n")
            .await
            .expect("write lf part 1");
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        lf_stream
            .write_all(b"Host: api.openai.com\n\n")
            .await
            .expect("write lf part 2");
        let mut lf_resp = Vec::new();
        lf_stream.read_to_end(&mut lf_resp).await.expect("read lf");
        assert!(String::from_utf8_lossy(&lf_resp).starts_with("HTTP/1.1 200 OK"));

        let snap = proxy.snapshot();
        assert_eq!(snap.requests_allowed, 2);
        assert_eq!(snap.requests_blocked, 0);
        assert!((snap.measured_spend_usd - 0.25).abs() < 1e-9);
    }

    #[test]
    fn proxy_ipv6_and_connect_default_port_normalization() {
        assert_eq!(strip_host_port("[::1]:8080"), "::1");
        assert_eq!(strip_host_port("[::1]"), "::1");
        assert_eq!(strip_host_port("[2001:DB8::1]:443"), "2001:db8::1");
        assert_eq!(strip_host_port("::1"), "::1");
        assert_eq!(strip_host_port("API.OpenAI.com:443"), "api.openai.com");
        assert_eq!(strip_host_port("api.openai.com"), "api.openai.com");

        assert_eq!(
            normalize_connect_authority("api.openai.com"),
            "api.openai.com:443"
        );
        assert_eq!(
            normalize_connect_authority("api.openai.com:"),
            "api.openai.com:443"
        );
        assert_eq!(
            normalize_connect_authority("api.openai.com:8443"),
            "api.openai.com:8443"
        );
        assert_eq!(normalize_connect_authority("[::1]"), "[::1]:443");
        assert_eq!(normalize_connect_authority("[::1]:"), "[::1]:443");
        assert_eq!(normalize_connect_authority("[::1]:8080"), "[::1]:8080");
        assert_eq!(normalize_connect_authority("::1"), "[::1]:443");

        let allowed = vec!["example.com".to_string(), "[::1]".to_string()];
        assert!(domain_allowed("sub.example.com:8443", &allowed));
        assert!(domain_allowed("[::1]:8080", &allowed));
        assert!(!domain_allowed("evilexample.com:443", &allowed));
    }
}
