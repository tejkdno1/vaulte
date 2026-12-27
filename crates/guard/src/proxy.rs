use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::dns::resolve_public_ipv4;
use crate::eventlog::EventLog;
use crate::policy::{Policy, normalize_host};
use crate::simulate::{TestCa, answer_http, answer_https};

pub async fn serve_http(
    bind: SocketAddr,
    policy: Arc<Policy>,
    log: Arc<EventLog>,
    upstream: SocketAddr,
    simulator: Option<Arc<TestCa>>,
) -> std::io::Result<()> {
    let listener = TcpListener::bind(bind).await?;
    loop {
        let (stream, _) = listener.accept().await?;
        let policy = policy.clone();
        let log = log.clone();
        let simulator = simulator.clone();
        tokio::spawn(async move {
            let _ = handle_client(stream, policy, log, upstream, simulator).await;
        });
    }
}

async fn handle_client(
    mut client: TcpStream,
    policy: Arc<Policy>,
    log: Arc<EventLog>,
    upstream: SocketAddr,
    simulator: Option<Arc<TestCa>>,
) -> std::io::Result<()> {
    let mut buf = vec![0u8; 8192];
    let mut filled = 0;
    loop {
        let n = client.read(&mut buf[filled..]).await?;
        if n == 0 {
            return Ok(());
        }
        filled += n;
        if header_end(&buf[..filled]).is_some() {
            break;
        }
        if filled == buf.len() {
            write_http(&mut client, 400, "request too large").await?;
            return Ok(());
        }
    }
    let Some(end) = header_end(&buf[..filled]) else {
        write_http(&mut client, 400, "request too large").await?;
        return Ok(());
    };
    let header_text = String::from_utf8_lossy(&buf[..end]).into_owned();
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = split_host_port(target, 443);
        return tunnel(
            client,
            &policy,
            &log,
            upstream,
            simulator,
            TunnelRequest {
                host: &host,
                port,
                connect: true,
                preface: {
                    let leftover = buf[end..filled].to_vec();
                    if leftover.is_empty() {
                        None
                    } else {
                        Some(leftover)
                    }
                },
            },
        )
        .await;
    }

    let host_header = header_text
        .lines()
        .find(|line| line.to_ascii_lowercase().starts_with("host:"))
        .map(|line| line[5..].trim().to_string())
        .unwrap_or_default();
    let (host, port, origin_target) = if let Some(rest) = target.strip_prefix("http://") {
        let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
        let (host, port) = split_host_port(authority, 80);
        let origin = if path.is_empty() {
            "/".into()
        } else {
            format!("/{path}")
        };
        (host, port, origin)
    } else {
        let (host, port) = split_host_port(&host_header, 80);
        (host, port, target.to_string())
    };

    let rewritten = request_preface(&buf[..filled], &origin_target);
    tunnel(
        client,
        &policy,
        &log,
        upstream,
        simulator,
        TunnelRequest {
            host: &host,
            port,
            connect: false,
            preface: Some(rewritten),
        },
    )
    .await
}

struct TunnelRequest<'a> {
    host: &'a str,
    port: u16,
    connect: bool,
    preface: Option<Vec<u8>>,
}

async fn tunnel(
    mut client: TcpStream,
    policy: &Policy,
    log: &EventLog,
    upstream: SocketAddr,
    simulator: Option<Arc<TestCa>>,
    request: TunnelRequest<'_>,
) -> std::io::Result<()> {
    let host = request.host;
    let port = request.port;
    let connect = request.connect;
    let preface = request.preface;
    let host = normalize_host(host);
    let dest = format!("{host}:{port}");
    if policy.should_simulate(&host, port) {
        log.write(
            mode_name(policy),
            "simulate",
            &format!(
                "test mode local answer for {dest}; {}",
                crate::simulate::SIMULATION_LIMITS
            ),
            &dest,
            "http",
        );
        if connect {
            if let Some(ca) = simulator {
                return answer_https(client, &ca, &host).await;
            }
            write_http(&mut client, 403, "test mode simulator missing").await?;
            return Ok(());
        }
        return answer_http(&mut client).await;
    }
    let decision = policy.decide_destination(&host, port);
    if !decision.allow {
        log.write(mode_name(policy), "block", &decision.reason, &dest, "http");
        write_http(&mut client, 403, &decision.reason).await?;
        return Ok(());
    }

    let ip = if let Ok(ip) = host.parse::<Ipv4Addr>() {
        let raw = policy.decide_raw(ip, port);
        if !raw.allow {
            log.write(mode_name(policy), "block", &raw.reason, &dest, "http");
            write_http(&mut client, 403, &raw.reason).await?;
            return Ok(());
        }
        ip
    } else {
        match resolve_public_ipv4(&host, policy, log, upstream).await {
            Ok(ip) => ip,
            Err(reason) => {
                log.write(mode_name(policy), "block", &reason, &dest, "http");
                write_http(&mut client, 403, &reason).await?;
                return Ok(());
            }
        }
    };

    let resolved = policy.decide_resolved(&host, ip);
    if !resolved.allow {
        log.write(mode_name(policy), "block", &resolved.reason, &dest, "http");
        write_http(&mut client, 403, &resolved.reason).await?;
        return Ok(());
    }

    let mut remote = match TcpStream::connect((ip, port)).await {
        Ok(stream) => stream,
        Err(err) => {
            let reason = format!("connect failed: {err}");
            log.write(mode_name(policy), "block", &reason, &dest, "http");
            write_http(&mut client, 502, &reason).await?;
            return Ok(());
        }
    };

    log.write(
        mode_name(policy),
        "allow",
        &format!("{} via {ip}", decision.reason),
        &dest,
        "http",
    );

    if connect {
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
    }
    if let Some(bytes) = preface {
        remote.write_all(&bytes).await?;
    }

    let _ = tokio::io::copy_bidirectional(&mut client, &mut remote).await;
    Ok(())
}

fn rewrite_request(header_text: &str, origin_target: &str) -> Vec<u8> {
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let version = parts.nth(1).unwrap_or("HTTP/1.1");
    let mut out = format!("{method} {origin_target} {version}\r\n");
    for line in lines {
        if line.is_empty() {
            break;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("proxy-connection:") {
            continue;
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
    out.into_bytes()
}

fn split_host_port(value: &str, default_port: u16) -> (String, u16) {
    let value = value.trim();
    if let Some((host, port)) = value.rsplit_once(':')
        && let Ok(port) = port.parse::<u16>()
    {
        return (
            host.trim_matches(|c| c == '[' || c == ']').to_string(),
            port,
        );
    }
    (value.to_string(), default_port)
}

async fn write_http(stream: &mut TcpStream, status: u16, reason: &str) -> std::io::Result<()> {
    let body = format!("{reason}\n");
    let response = format!(
        "HTTP/1.1 {status} blocked\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes()).await
}

fn mode_name(policy: &Policy) -> &'static str {
    match policy.mode {
        crate::policy::Mode::Record => "record",
        crate::policy::Mode::Enforce => "enforce",
    }
}

fn header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|at| at + 4)
}

fn request_preface(buf: &[u8], origin_target: &str) -> Vec<u8> {
    let end = header_end(buf).unwrap_or(buf.len());
    let header_text = String::from_utf8_lossy(&buf[..end]);
    let mut preface = rewrite_request(&header_text, origin_target);
    preface.extend_from_slice(&buf[end..]);
    preface
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn already_read_post_body_stays_with_the_rewritten_headers() {
        let request = b"POST http://example.com/save HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 11\r\n\r\nhello=world";
        let preface = request_preface(request, "/save");
        assert!(
            preface
                .windows(b"hello=world".len())
                .any(|w| w == b"hello=world"),
            "guard dropped the POST body that was already read: {}",
            String::from_utf8_lossy(&preface)
        );
        assert!(
            preface.starts_with(b"POST /save HTTP/1.1\r\n"),
            "{}",
            String::from_utf8_lossy(&preface)
        );
    }
}
