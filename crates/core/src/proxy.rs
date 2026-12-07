use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::SocketAddr;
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
}

pub struct EgressBudgetProxy {
    pub addr: SocketAddr,
    telemetry: Arc<Mutex<ProxyTelemetry>>,
    handle: JoinHandle<()>,
}

impl EgressBudgetProxy {
    pub async fn start(policy: ProxyPolicy) -> std::io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let telemetry = Arc::new(Mutex::new(ProxyTelemetry::default()));
        let tel_clone = Arc::clone(&telemetry);

        let handle = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let pol = policy.clone();
                let tel = Arc::clone(&tel_clone);
                tokio::spawn(async move {
                    let _ = handle_connection(stream, pol, tel).await;
                });
            }
        });

        Ok(Self {
            addr,
            telemetry,
            handle,
        })
    }

    pub fn snapshot(&self) -> ProxyTelemetry {
        self.telemetry.lock().expect("proxy telemetry lock").clone()
    }

    pub fn telemetry_handle(&self) -> Arc<Mutex<ProxyTelemetry>> {
        Arc::clone(&self.telemetry)
    }

    pub fn shutdown(self) {
        self.handle.abort();
    }
}

fn domain_allowed(host: &str, allowed: &[String]) -> bool {
    let normalized = host.split(':').next().unwrap_or(host).to_ascii_lowercase();
    allowed.iter().any(|entry| {
        let e = entry.to_ascii_lowercase();
        normalized == e || normalized.ends_with(&format!(".{e}"))
    })
}

async fn handle_connection(
    mut stream: TcpStream,
    policy: ProxyPolicy,
    telemetry: Arc<Mutex<ProxyTelemetry>>,
) -> std::io::Result<()> {
    let mut buf = [0u8; 4096];
    let n = stream.read(&mut buf).await?;
    if n == 0 {
        return Ok(());
    }
    let req = String::from_utf8_lossy(&buf[..n]);
    let mut is_connect = false;
    let mut target_authority = String::new();
    let mut host = String::new();
    let mut request_cost = policy.default_request_cost_usd;

    for (idx, line) in req.lines().enumerate() {
        if idx == 0 {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 2 && parts[0].eq_ignore_ascii_case("CONNECT") {
                is_connect = true;
                target_authority = parts[1].to_string();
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

    let clean_host = host.split(':').next().unwrap_or(&host).to_ascii_lowercase();

    enum Decision {
        Allow,
        Deny(&'static str, &'static str, String),
    }

    let decision = {
        let mut tel = telemetry.lock().expect("proxy telemetry lock");
        if !clean_host.is_empty() {
            tel.observed_domains.insert(clean_host.clone());
        }
        if clean_host.is_empty() || !domain_allowed(&clean_host, &policy.allowed_domains) {
            tel.egress_violations.push(clean_host.clone());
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
                Ok(mut upstream) => {
                    stream
                        .write_all(b"HTTP/1.1 200 Connection Established\r\nX-Repoforge-Verdict: PASS\r\n\r\n")
                        .await?;
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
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
        proxy.shutdown();
    }
}
