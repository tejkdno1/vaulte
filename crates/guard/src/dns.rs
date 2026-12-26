use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::time::timeout;

use crate::eventlog::EventLog;
use crate::policy::{normalize_host, Policy};

const MAX_DNS: usize = 512;

pub async fn serve_dns(
    bind: SocketAddr,
    policy: Arc<Policy>,
    log: Arc<EventLog>,
    upstream: SocketAddr,
) -> std::io::Result<()> {
    let socket = UdpSocket::bind(bind).await?;
    let mut buf = [0u8; MAX_DNS];
    loop {
        let (len, peer) = socket.recv_from(&mut buf).await?;
        let query = buf[..len].to_vec();
        let policy = policy.clone();
        let log = log.clone();
        let reply = handle_query(&query, &policy, &log, upstream).await;
        if let Some(reply) = reply {
            let _ = socket.send_to(&reply, peer).await;
        }
    }
}

pub async fn resolve_public_ipv4(
    host: &str,
    policy: &Policy,
    log: &EventLog,
    upstream: SocketAddr,
) -> Result<Ipv4Addr, String> {
    let name = normalize_host(host);
    let query = build_query(0x4242, &name, 1);
    let response = upstream_query(&query, upstream)
        .await
        .map_err(|err| format!("upstream DNS failed: {err}"))?;
    let answers = parse_a_records(&response).map_err(|err| format!("bad DNS answer: {err}"))?;
    if answers.is_empty() {
        log.write(
            mode_name(policy),
            "block",
            "no public DNS answer",
            &name,
            "dns",
        );
        return Err("no public DNS answer".into());
    }
    for ip in answers {
        let decision = policy.decide_resolved(&name, ip);
        if decision.allow {
            return Ok(ip);
        }
        log.write(mode_name(policy), "block", &decision.reason, &name, "dns");
    }
    Err("resolved address blocked".into())
}

async fn handle_query(
    query: &[u8],
    policy: &Policy,
    log: &EventLog,
    upstream: SocketAddr,
) -> Option<Vec<u8>> {
    let parsed = parse_question(query).ok()?;
    let name = normalize_host(&parsed.name);
    let decision = policy.decide_dns_query(&name);
    if !decision.allow {
        log.write(
            mode_name(policy),
            "block",
            &decision.reason,
            &name,
            "dns",
        );
        return Some(build_rcode_reply(query, 5));
    }

    if policy.mode == crate::policy::Mode::Record && !policy.name_approved(&name) {
        if parsed.qtype == 28 {
            log.write(
                mode_name(policy),
                "simulate",
                "IPv6 answers are disabled",
                &name,
                "dns",
            );
            return Some(build_rcode_reply(query, 0));
        }
        if parsed.qtype != 1 {
            return Some(build_rcode_reply(query, 4));
        }
        log.write(
            mode_name(policy),
            "simulate",
            &format!(
                "test mode local DNS {name}; query not forwarded; {}",
                crate::simulate::SIMULATION_LIMITS
            ),
            &name,
            "dns",
        );
        return Some(build_a_reply(
            query,
            &[Ipv4Addr::from(crate::simulate::LOCAL_DNS_IP)],
        ));
    }

    if parsed.qtype == 28 {
        log.write(
            mode_name(policy),
            "block",
            "IPv6 answers are disabled",
            &name,
            "dns",
        );
        return Some(build_rcode_reply(query, 0));
    }
    if parsed.qtype != 1 {
        return Some(build_rcode_reply(query, 4));
    }

    let upstream_reply = match upstream_query(query, upstream).await {
        Ok(reply) => reply,
        Err(err) => {
            log.write(
                mode_name(policy),
                "block",
                &format!("upstream DNS failed: {err}"),
                &name,
                "dns",
            );
            return Some(build_rcode_reply(query, 2));
        }
    };

    let answers = parse_a_records(&upstream_reply).unwrap_or_default();
    let mut public = Vec::new();
    for ip in answers {
        let check = policy.decide_resolved(&name, ip);
        if check.allow {
            public.push(ip);
        } else {
            log.write(mode_name(policy), "block", &check.reason, &name, "dns");
        }
    }
    if public.is_empty() {
        log.write(
            mode_name(policy),
            "block",
            "no public address in DNS answer",
            &name,
            "dns",
        );
        return Some(build_rcode_reply(query, 5));
    }
    log.write(
        mode_name(policy),
        "allow",
        &decision.reason,
        &name,
        "dns",
    );
    Some(build_a_reply(query, &public))
}

async fn upstream_query(query: &[u8], upstream: SocketAddr) -> std::io::Result<Vec<u8>> {
    let socket = UdpSocket::bind("0.0.0.0:0").await?;
    socket.send_to(query, upstream).await?;
    let mut buf = [0u8; 1500];
    let (len, _) = timeout(Duration::from_secs(3), socket.recv_from(&mut buf))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "dns timeout"))??;
    Ok(buf[..len].to_vec())
}

struct Question {
    name: String,
    qtype: u16,
}

fn parse_question(packet: &[u8]) -> Result<Question, String> {
    if packet.len() < 12 {
        return Err("short packet".into());
    }
    let (name, offset) = read_name(packet, 12)?;
    if packet.len() < offset + 4 {
        return Err("short question".into());
    }
    let qtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
    Ok(Question { name, qtype })
}

fn parse_a_records(packet: &[u8]) -> Result<Vec<Ipv4Addr>, String> {
    if packet.len() < 12 {
        return Err("short packet".into());
    }
    let qd = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let an = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let mut offset = 12;
    for _ in 0..qd {
        let (_, next) = read_name(packet, offset)?;
        offset = next + 4;
        if offset > packet.len() {
            return Err("truncated question".into());
        }
    }
    let mut answers = Vec::new();
    for _ in 0..an {
        let (_, next) = read_name(packet, offset)?;
        offset = next;
        if packet.len() < offset + 10 {
            return Err("truncated answer".into());
        }
        let rtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let rdlen = u16::from_be_bytes([packet[offset + 8], packet[offset + 9]]) as usize;
        offset += 10;
        if packet.len() < offset + rdlen {
            return Err("truncated rdata".into());
        }
        if rtype == 1 && rdlen == 4 {
            answers.push(Ipv4Addr::new(
                packet[offset],
                packet[offset + 1],
                packet[offset + 2],
                packet[offset + 3],
            ));
        }
        offset += rdlen;
    }
    Ok(answers)
}

fn read_name(packet: &[u8], mut offset: usize) -> Result<(String, usize), String> {
    let mut labels = Vec::new();
    let mut jumped = false;
    let mut end = offset;
    let mut hops = 0;
    loop {
        if offset >= packet.len() {
            return Err("name overflow".into());
        }
        let len = packet[offset];
        if len == 0 {
            if !jumped {
                end = offset + 1;
            }
            break;
        }
        if len & 0xC0 == 0xC0 {
            if offset + 1 >= packet.len() {
                return Err("bad pointer".into());
            }
            let pointer = (((len as usize) & 0x3F) << 8) | packet[offset + 1] as usize;
            if !jumped {
                end = offset + 2;
            }
            offset = pointer;
            jumped = true;
            hops += 1;
            if hops > 10 {
                return Err("pointer loop".into());
            }
            continue;
        }
        offset += 1;
        let label_len = len as usize;
        if offset + label_len > packet.len() {
            return Err("label overflow".into());
        }
        labels.push(String::from_utf8_lossy(&packet[offset..offset + label_len]).into_owned());
        offset += label_len;
        if !jumped {
            end = offset;
        }
    }
    Ok((labels.join("."), end))
}

fn build_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    encode_name(&mut out, name);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out
}

fn build_rcode_reply(query: &[u8], rcode: u8) -> Vec<u8> {
    let mut out = query.to_vec();
    if out.len() < 12 {
        return out;
    }
    out[2] = 0x81;
    out[3] = 0x80 | (rcode & 0x0F);
    out[6] = 0;
    out[7] = 0;
    out[8] = 0;
    out[9] = 0;
    out[10] = 0;
    out[11] = 0;
    out
}

fn build_a_reply(query: &[u8], answers: &[Ipv4Addr]) -> Vec<u8> {
    let question = match parse_question(query) {
        Ok(question) => question,
        Err(_) => return build_rcode_reply(query, 1),
    };
    let mut out = Vec::new();
    out.extend_from_slice(&query[0..2]);
    out.extend_from_slice(&0x8180u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&(answers.len() as u16).to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    encode_name(&mut out, &question.name);
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    for ip in answers {
        out.extend_from_slice(&0xC00Cu16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&30u32.to_be_bytes());
        out.extend_from_slice(&4u16.to_be_bytes());
        out.extend_from_slice(&ip.octets());
    }
    out
}

fn encode_name(out: &mut Vec<u8>, name: &str) {
    for label in name.split('.') {
        if label.is_empty() {
            continue;
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
}

fn mode_name(policy: &Policy) -> &'static str {
    match policy.mode {
        crate::policy::Mode::Record => "record",
        crate::policy::Mode::Enforce => "enforce",
    }
}
