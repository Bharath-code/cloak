use crate::approval::{ApprovalGate, ApprovalOutcome};
use crate::ca::EphemeralCa;
use crate::secrets::{Denied, SecretVault};
use anyhow::{anyhow, Context, Result};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

#[derive(Debug, Clone)]
pub enum AuditEventKind {
    Injected { secret: String, host: String },
    BlockedExfiltration { secret: String, host: String, allowed: Vec<String> },
    ScrubbedResponse { host: String, count: usize },
}

#[derive(Debug, Default)]
pub struct AuditLog {
    pub events: Mutex<Vec<AuditEventKind>>,
}

impl AuditLog {
    pub fn record(&self, event: AuditEventKind, quiet: bool) {
        if !quiet {
            match &event {
                AuditEventKind::Injected { secret, host } => {
                    eprintln!("\x1b[32m[cloak]\x1b[0m INJECTED {secret} -> {host}");
                }
                AuditEventKind::BlockedExfiltration {
                    secret,
                    host,
                    allowed,
                } => {
                    let allowed_str = if allowed.is_empty() {
                        "none".to_string()
                    } else {
                        allowed.join(", ")
                    };
                    eprintln!(
                        "\x1b[31m[cloak] BLOCKED EXFILTRATION:\x1b[0m {secret} -> {host} (allowed: {allowed_str})"
                    );
                }
                AuditEventKind::ScrubbedResponse { host, count } => {
                    eprintln!(
                        "\x1b[36m[cloak]\x1b[0m RE-CLOAKED {count} reflected secret(s) in response from {host}"
                    );
                }
            }
        }
        self.events.lock().unwrap().push(event);
    }

    pub fn summary(&self) -> (usize, usize, usize) {
        let events = self.events.lock().unwrap();
        let mut injected = 0;
        let mut blocked = 0;
        let mut scrubbed = 0;
        for e in events.iter() {
            match e {
                AuditEventKind::Injected { .. } => injected += 1,
                AuditEventKind::BlockedExfiltration { .. } => blocked += 1,
                AuditEventKind::ScrubbedResponse { count, .. } => scrubbed += *count,
            }
        }
        (injected, blocked, scrubbed)
    }
}

pub struct ProxyHandle {
    pub addr: SocketAddr,
    pub audit: Arc<AuditLog>,
    shutdown_tx: tokio::sync::oneshot::Sender<()>,
}

impl ProxyHandle {
    pub fn shutdown(self) {
        let _ = self.shutdown_tx.send(());
    }
}

pub async fn start_proxy(
    ca: Arc<EphemeralCa>,
    vault: Arc<SecretVault>,
    gate: Arc<ApprovalGate>,
    crypto_provider: Arc<CryptoProvider>,
    routes: Arc<Routes>,
    quiet: bool,
) -> Result<ProxyHandle> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .context("Failed to bind local Cloak proxy")?;
    let addr = listener.local_addr()?;

    let mut root_store = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    // Only the built-in demos override DNS, and only they use servers signed by this CA.
    if !routes.dns_overrides.is_empty() {
        root_store.add(ca.ca_der.clone())?;
    }
    let mut client_cfg = ClientConfig::builder_with_provider(crypto_provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tls_connector = TlsConnector::from(Arc::new(client_cfg));

    let audit = Arc::new(AuditLog::default());
    let audit_bg = audit.clone();
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                accepted = listener.accept() => {
                    if let Ok((stream, _peer)) = accepted {
                        let ca = ca.clone();
                        let vault = vault.clone();
                        let gate = gate.clone();
                        let connector = tls_connector.clone();
                        let audit = audit_bg.clone();
                        let routes = routes.clone();
                        tokio::spawn(async move {
                            if let Err(err) = handle_client(stream, ca, vault, gate, connector, audit, routes, quiet).await {
                                if !quiet {
                                    eprintln!("\x1b[33m[cloak proxy debug]\x1b[0m {err:#}");
                                }
                            }
                        });
                    }
                }
            }
        }
    });

    Ok(ProxyHandle {
        addr,
        audit,
        shutdown_tx,
    })
}

/// Where the proxy may connect. The proxy runs outside the sandbox, so without these checks an
/// agent could use it to reach services on this Mac that the sandbox blocks directly.
#[derive(Default)]
pub struct Routes {
    pub dns_overrides: HashMap<String, String>,
    pub local_ports: Vec<u16>,
}

impl Routes {
    /// Resolve once and return only checked addresses, so a second lookup cannot change the answer.
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>> {
        if let Some(ip) = self.dns_overrides.get(&host.to_ascii_lowercase()) {
            return Ok(tokio::net::lookup_host((ip.as_str(), port)).await?.collect());
        }
        let addrs: Vec<_> = tokio::net::lookup_host((host, port)).await?.collect();
        if !self.local_ports.contains(&port) && addrs.iter().any(|a| is_this_machine(a.ip())) {
            return Err(anyhow!("{host}:{port} is on this Mac. Add the port to local_ports in your policy.toml to allow it"));
        }
        Ok(addrs)
    }
}

fn is_this_machine(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    let link_local = match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_unicast_link_local(),
    };
    // Only an address owned by this machine can be bound, which also covers its LAN address.
    ip.is_loopback() || ip.is_unspecified() || link_local || std::net::UdpSocket::bind((ip, 0)).is_ok()
}

async fn resolve_or_refuse(client: &mut TcpStream, routes: &Routes, host: &str, port: u16) -> Result<Vec<SocketAddr>> {
    match routes.resolve(host, port).await {
        Ok(addrs) => Ok(addrs),
        Err(err) => {
            let msg = format!("cloak: {err:#}\n");
            let head = format!("HTTP/1.1 403 Forbidden\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", msg.len());
            client.write_all((head + &msg).as_bytes()).await?;
            Err(err)
        }
    }
}

async fn handle_client(
    mut client: TcpStream,
    ca: Arc<EphemeralCa>,
    vault: Arc<SecretVault>,
    gate: Arc<ApprovalGate>,
    connector: TlsConnector,
    audit: Arc<AuditLog>,
    routes: Arc<Routes>,
    quiet: bool,
) -> Result<()> {
    let head = read_http_head(&mut client).await?;
    if head.is_empty() {
        return Ok(());
    }

    let first_line = String::from_utf8_lossy(
        head.split(|&b| b == b'\n')
            .next()
            .unwrap_or_default(),
    )
    .trim()
    .to_string();

    if first_line.starts_with("CONNECT ") {
        let parts: Vec<&str> = first_line.split_whitespace().collect();
        if parts.len() < 2 {
            return Err(anyhow!("Malformed CONNECT request"));
        }
        let target = parts[1];
        let (host, port) = split_host_port(target, 443);
        let addrs = resolve_or_refuse(&mut client, &routes, &host, port).await?;

        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;

        let server_cfg = ca.server_config_for_host(&host)?;
        let acceptor = TlsAcceptor::from(server_cfg);
        let mut tls_client = acceptor.accept(client).await?;

        // Handle one or more HTTP/1.1 requests inside the MITM tunnel
        let req_bytes = read_full_http_message(&mut tls_client).await?;
        if req_bytes.is_empty() {
            return Ok(());
        }

        let Some((modified_req, had_injection)) =
            process_outbound_request(&req_bytes, &host, true, &vault, &gate, &audit, &mut tls_client, quiet)
                .await?
        else {
            let _ = tls_client.shutdown().await;
            return Ok(());
        };

        let upstream_tcp = TcpStream::connect(&addrs[..]).await?;
        let server_name = ServerName::try_from(host.clone())
            .map_err(|_| anyhow!("Invalid TLS server name: {host}"))?;
        let mut upstream_tls = connector.connect(server_name, upstream_tcp).await?;
        upstream_tls.write_all(&modified_req).await?;
        upstream_tls.flush().await?;

        forward_response_streaming(
            &mut upstream_tls,
            &mut tls_client,
            &vault,
            had_injection,
            &host,
            &audit,
            quiet,
        )
        .await?;
        let _ = tls_client.shutdown().await;
    } else {
        // Plain HTTP proxy request (e.g. GET http://127.0.0.1:8080/path HTTP/1.1)
        let full_req = finish_reading_request(&mut client, head).await?;
        let (host, port, rewritten_req) = parse_plain_proxy_request(&full_req)?;
        let addrs = resolve_or_refuse(&mut client, &routes, &host, port).await?;

        let Some((modified_req, had_injection)) =
            process_outbound_request(&rewritten_req, &host, false, &vault, &gate, &audit, &mut client, quiet)
                .await?
        else {
            return Ok(());
        };

        let mut upstream = TcpStream::connect(&addrs[..]).await?;
        upstream.write_all(&modified_req).await?;
        upstream.flush().await?;

        forward_response_streaming(
            &mut upstream,
            &mut client,
            &vault,
            had_injection,
            &host,
            &audit,
            quiet,
        )
        .await?;
    }

    Ok(())
}

async fn inject_with_gate(
    head: &[u8],
    host: &str,
    https: bool,
    vault: &SecretVault,
    gate: &Arc<ApprovalGate>,
) -> std::result::Result<(Vec<u8>, Vec<String>), Denied> {
    let mut one_time_allowed: Vec<String> = Vec::new();
    loop {
        let denied = match vault.inject_head(head, host, https, |name, h| {
            gate.is_session_allowed(name, h) || one_time_allowed.iter().any(|s| s == name)
        }) {
            Ok(ok) => return Ok(ok),
            Err(d) if !d.approvable => return Err(d),
            Err(d) => d,
        };
        let gate = gate.clone();
        let (secret, target) = (denied.secret.clone(), host.to_ascii_lowercase());
        let reason = format!("Allow sending secret {secret} to unapproved host {target}?");
        let outcome = tokio::task::spawn_blocking(move || gate.request_approval(&secret, &target, &reason))
            .await
            .unwrap_or(ApprovalOutcome::Denied);
        match outcome {
            ApprovalOutcome::Denied => return Err(denied),
            _ => one_time_allowed.push(denied.secret),
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn process_outbound_request<S: AsyncWrite + Unpin>(
    raw_req: &[u8],
    host: &str,
    https: bool,
    vault: &SecretVault,
    gate: &Arc<ApprovalGate>,
    audit: &AuditLog,
    client_stream: &mut S,
    quiet: bool,
) -> Result<Option<(Vec<u8>, bool)>> {
    let header_end = find_header_end(raw_req).unwrap_or(raw_req.len());
    let (head, body) = raw_req.split_at(header_end);

    // ponytail: no WebSocket relay, because frames cannot be scrubbed. Clients fall back to HTTPS.
    if wants_upgrade(head) {
        client_stream
            .write_all(b"HTTP/1.1 426 Upgrade Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await?;
        client_stream.flush().await?;
        return Ok(None);
    }

    let (new_head, injected_names) = match inject_with_gate(head, host, https, vault, gate).await {
        Ok(res) => res,
        Err(denied) => {
            send_blocked_403(client_stream, host, &denied).await?;
            audit.record(
                AuditEventKind::BlockedExfiltration {
                    secret: denied.secret,
                    host: host.to_string(),
                    allowed: denied.allowed_hosts,
                },
                quiet,
            );
            return Ok(None);
        }
    };

    let had_injection = !injected_names.is_empty();
    for secret in injected_names {
        audit.record(AuditEventKind::Injected { secret, host: host.to_string() }, quiet);
    }
    let mut out = rewrite_header_for_upstream(&new_head, body.len());
    out.extend_from_slice(body);
    Ok(Some((out, had_injection)))
}

fn wants_upgrade(head: &[u8]) -> bool {
    String::from_utf8_lossy(head).lines().any(|l| {
        l.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("upgrade") && v.trim().eq_ignore_ascii_case("websocket")
        })
    })
}

/// Forward upstream HTTP responses with true zero-buffer streaming for SSE / chunked / non-secret
/// traffic, while still scrubbing echoed secrets whenever a secret was injected into the request.
async fn forward_response_streaming<U, C>(
    upstream: &mut U,
    client: &mut C,
    vault: &SecretVault,
    had_injection: bool,
    host: &str,
    audit: &AuditLog,
    quiet: bool,
) -> Result<()>
where
    U: AsyncRead + Unpin,
    C: AsyncWrite + Unpin,
{
    // Read response header first (plus any initial body bytes that arrived in the same packet)
    let mut head_buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 4096];
    let mut header_end = None;
    loop {
        if let Some(pos) = find_header_end(&head_buf) {
            header_end = Some(pos);
            break;
        }
        if head_buf.len() > 65536 {
            break;
        }
        match upstream.read(&mut tmp).await {
            Ok(0) => break,
            Ok(n) => head_buf.extend_from_slice(&tmp[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(e.into()),
        }
    }

    let Some(hend) = header_end else {
        if !head_buf.is_empty() {
            client.write_all(&head_buf).await?;
            client.flush().await?;
        }
        return Ok(());
    };

    let raw_head = &head_buf[..hend];
    let initial_body = &head_buf[hend..];
    let is_sse = is_streaming_response(raw_head);
    let content_len = extract_response_content_length(raw_head);

    // Case 1: Fixed Content-Length REST response where a secret was injected -> scrub accurately and update Content-Length
    if had_injection && !is_sse {
        if let Some(cl) = content_len {
            if cl <= 4 * 1024 * 1024 {
                let mut full = head_buf;
                let target = hend + cl;
                while full.len() < target {
                    match upstream.read(&mut tmp).await {
                        Ok(0) => break,
                        Ok(n) => full.extend_from_slice(&tmp[..n]),
                        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                        Err(e) => return Err(e.into()),
                    }
                }
                let (clean_resp, scrubbed) = scrub_http_response(&full, vault);
                if scrubbed > 0 {
                    audit.record(
                        AuditEventKind::ScrubbedResponse {
                            host: host.to_string(),
                            count: scrubbed,
                        },
                        quiet,
                    );
                }
                client.write_all(&clean_resp).await?;
                client.flush().await?;
                return Ok(());
            }
        }
    }

    // Case 2: Streaming response (SSE, chunked LLM stream, or non-injected request)
    // Flush headers immediately and stream every chunk in real time with zero full-body buffering!
    let (clean_head, head_scrubbed) = if had_injection {
        vault.scrub_response(raw_head)
    } else {
        (raw_head.to_vec(), 0)
    };
    let mut total_scrubbed = head_scrubbed;
    client.write_all(&clean_head).await?;
    client.flush().await?;

    let mut remaining = content_len;
    let mut pending = Vec::new();
    let tail_keep = if had_injection {
        vault.max_real_secret_len().saturating_sub(1)
    } else {
        0
    };

    if !initial_body.is_empty() {
        if let Some(rem) = remaining.as_mut() {
            *rem = rem.saturating_sub(initial_body.len());
        }
        if had_injection {
            pending.extend_from_slice(initial_body);
            let (scrubbed_now, count) = vault.scrub_response(&pending);
            total_scrubbed += count;
            if is_sse || remaining == Some(0) || scrubbed_now.len() <= tail_keep {
                // For SSE events, flush complete lines immediately so token streaming has 0 lag
                if let Some(nl) = scrubbed_now.iter().rposition(|&b| b == b'\n') {
                    client.write_all(&scrubbed_now[..=nl]).await?;
                    client.flush().await?;
                    pending = scrubbed_now[nl + 1..].to_vec();
                } else {
                    pending = scrubbed_now;
                }
            } else {
                let split = scrubbed_now.len() - tail_keep;
                client.write_all(&scrubbed_now[..split]).await?;
                client.flush().await?;
                pending = scrubbed_now[split..].to_vec();
            }
        } else {
            client.write_all(initial_body).await?;
            client.flush().await?;
        }
    }

    while remaining.map(|r| r > 0).unwrap_or(true) {
        match upstream.read(&mut tmp).await {
            Ok(0) => break,
            Ok(n) => {
                let chunk = &tmp[..n];
                if let Some(rem) = remaining.as_mut() {
                    *rem = rem.saturating_sub(n);
                }
                if had_injection {
                    pending.extend_from_slice(chunk);
                    let (scrubbed_now, count) = vault.scrub_response(&pending);
                    total_scrubbed += count;
                    if is_sse {
                        if let Some(nl) = scrubbed_now.iter().rposition(|&b| b == b'\n') {
                            client.write_all(&scrubbed_now[..=nl]).await?;
                            client.flush().await?;
                            pending = scrubbed_now[nl + 1..].to_vec();
                        } else {
                            pending = scrubbed_now;
                        }
                    } else if scrubbed_now.len() > tail_keep {
                        let split = scrubbed_now.len() - tail_keep;
                        client.write_all(&scrubbed_now[..split]).await?;
                        client.flush().await?;
                        pending = scrubbed_now[split..].to_vec();
                    } else {
                        pending = scrubbed_now;
                    }
                } else {
                    client.write_all(chunk).await?;
                    client.flush().await?;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(e.into()),
        }
    }

    if !pending.is_empty() {
        let (final_bytes, count) = vault.scrub_response(&pending);
        total_scrubbed += count;
        client.write_all(&final_bytes).await?;
        client.flush().await?;
    }

    if total_scrubbed > 0 {
        audit.record(
            AuditEventKind::ScrubbedResponse {
                host: host.to_string(),
                count: total_scrubbed,
            },
            quiet,
        );
    }
    Ok(())
}

fn is_streaming_response(head: &[u8]) -> bool {
    let low = String::from_utf8_lossy(head).to_ascii_lowercase();
    low.contains("text/event-stream") || low.contains("transfer-encoding: chunked")
}

async fn send_blocked_403<S: AsyncWrite + Unpin>(
    stream: &mut S,
    host: &str,
    denied: &Denied,
) -> Result<()> {
    let body = serde_json::json!({
        "error": "cloak_policy_denied",
        "blocked_secret": denied.secret,
        "target_host": host,
        "allowed_hosts": denied.allowed_hosts,
        "message": format!(
            "Cloak did not send {} to '{host}' because {}. Retrying will not help.",
            denied.secret, denied.reason
        )
    })
    .to_string();
    let resp = format!(
        "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nX-Cloak-Action: blocked\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

fn scrub_http_response(raw_resp: &[u8], vault: &SecretVault) -> (Vec<u8>, usize) {
    let Some(header_end) = find_header_end(raw_resp) else {
        return vault.scrub_response(raw_resp);
    };
    let head = &raw_resp[..header_end];
    let body = &raw_resp[header_end..];
    let (new_head, c1) = vault.scrub_response(head);
    let (new_body, c2) = vault.scrub_response(body);
    let total = c1 + c2;
    if total == 0 {
        return (raw_resp.to_vec(), 0);
    }
    let mut adjusted_head = update_content_length(&new_head, new_body.len());
    adjusted_head.extend_from_slice(&new_body);
    (adjusted_head, total)
}

fn rewrite_header_for_upstream(head: &[u8], body_len: usize) -> Vec<u8> {
    let head_str = String::from_utf8_lossy(head);
    let mut lines: Vec<String> = head_str
        .split("\r\n")
        .filter(|l| !l.is_empty())
        .map(|s| s.to_string())
        .collect();
    if lines.is_empty() {
        return head.to_vec();
    }

    // Force Connection: close and remove Proxy-Connection / Accept-Encoding (so we can scrub plain bodies cleanly)
    let mut has_cl = false;
    lines.retain(|line| {
        let low = line.to_ascii_lowercase();
        !low.starts_with("proxy-connection:")
            && !low.starts_with("connection:")
            && !low.starts_with("accept-encoding:")
    });
    for line in &mut lines {
        if line.to_ascii_lowercase().starts_with("content-length:") {
            *line = format!("Content-Length: {body_len}");
            has_cl = true;
        }
    }
    if !has_cl && body_len > 0 {
        lines.push(format!("Content-Length: {body_len}"));
    }
    lines.push("Accept-Encoding: identity".to_string());
    lines.push("Connection: close".to_string());

    let mut out = lines.join("\r\n");
    out.push_str("\r\n\r\n");
    out.into_bytes()
}

fn update_content_length(head: &[u8], body_len: usize) -> Vec<u8> {
    let head_str = String::from_utf8_lossy(head);
    let mut lines: Vec<String> = head_str
        .split("\r\n")
        .filter(|l| !l.is_empty())
        .map(|s| s.to_string())
        .collect();
    for line in &mut lines {
        if line.to_ascii_lowercase().starts_with("content-length:") {
            *line = format!("Content-Length: {body_len}");
        }
    }
    let mut out = lines.join("\r\n");
    out.push_str("\r\n\r\n");
    out.into_bytes()
}

fn parse_plain_proxy_request(raw: &[u8]) -> Result<(String, u16, Vec<u8>)> {
    let header_end = find_header_end(raw).ok_or_else(|| anyhow!("Incomplete HTTP request"))?;
    let head_str = String::from_utf8_lossy(&raw[..header_end]);
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next().ok_or_else(|| anyhow!("Empty HTTP request"))?;
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 3 {
        return Err(anyhow!("Malformed HTTP request line"));
    }
    let method = parts[0];
    let uri = parts[1];
    let version = parts[2];

    let (host, port, path) = if let Some(rest) = uri.strip_prefix("http://") {
        let (authority, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };
        let (h, p) = split_host_port(authority, 80);
        (h, p, path.to_string())
    } else {
        let mut host_hdr = String::new();
        for l in lines {
            if let Some(v) = l.strip_prefix("Host:").or_else(|| l.strip_prefix("host:")) {
                host_hdr = v.trim().to_string();
                break;
            }
        }
        let (h, p) = split_host_port(&host_hdr, 80);
        (h, p, uri.to_string())
    };

    let rest_after_first = raw
        .windows(2)
        .position(|w| w == b"\r\n")
        .map(|idx| &raw[idx..])
        .unwrap_or(&[]);
    let mut rebuilt = format!("{method} {path} {version}").into_bytes();
    rebuilt.extend_from_slice(rest_after_first);
    Ok((host, port, rebuilt))
}

fn split_host_port(authority: &str, default_port: u16) -> (String, u16) {
    if let Some((h, p)) = authority.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return (h.trim_matches(&['[', ']'][..]).to_string(), port);
        }
    }
    (authority.trim_matches(&['[', ']'][..]).to_string(), default_port)
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

async fn read_http_head<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 1024];
    loop {
        if find_header_end(&buf).is_some() || buf.len() > 65536 {
            break;
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    Ok(buf)
}

async fn finish_reading_request<S: AsyncRead + Unpin>(
    stream: &mut S,
    mut buf: Vec<u8>,
) -> Result<Vec<u8>> {
    let Some(header_end) = find_header_end(&buf) else {
        return Ok(buf);
    };
    let content_len = extract_content_length(&buf[..header_end]);
    let target_len = header_end + content_len;
    let mut tmp = [0u8; 4096];
    while buf.len() < target_len {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    Ok(buf)
}

async fn read_full_http_message<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Vec<u8>> {
    let head = read_http_head(stream).await?;
    if head.is_empty() {
        return Ok(head);
    }
    finish_reading_request(stream, head).await
}

fn extract_response_content_length(head: &[u8]) -> Option<usize> {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut resp = httparse::Response::new(&mut headers);
    let _ = resp.parse(head);
    for h in resp.headers.iter() {
        if h.name.eq_ignore_ascii_case("content-length") {
            if let Ok(s) = std::str::from_utf8(h.value) {
                if let Ok(n) = s.trim().parse::<usize>() {
                    return Some(n);
                }
            }
        }
    }
    None
}

fn extract_content_length(head: &[u8]) -> usize {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers);
    let _ = req.parse(head);
    for h in req.headers.iter() {
        if h.name.eq_ignore_ascii_case("content-length") {
            if let Ok(s) = std::str::from_utf8(h.value) {
                if let Ok(n) = s.trim().parse::<usize>() {
                    return n;
                }
            }
        }
    }
    0
}
