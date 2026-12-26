#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use clap::Parser;

mod dns;
mod eventlog;
mod policy;
mod proxy;
mod simulate;

use eventlog::EventLog;
use policy::{Mode, Policy};
use simulate::TestCa;

#[derive(Parser, Debug)]
#[command(name = "vaulte-guard")]
struct Args {
    #[arg(long, default_value = "enforce")]
    mode: String,
    #[arg(long, default_value = "0.0.0.0:53")]
    dns_listen: SocketAddr,
    #[arg(long, default_value = "0.0.0.0:3128")]
    http_listen: SocketAddr,
    #[arg(long, default_value = "1.1.1.1:53")]
    upstream: SocketAddr,
    #[arg(long = "allow")]
    allow: Vec<String>,
    #[arg(long = "allow-raw")]
    allow_raw: Vec<String>,
    #[arg(long, default_value = "/events/events.jsonl")]
    log: String,
    #[arg(long, default_value_t = false)]
    allow_private_answers: bool,
    #[arg(long, default_value_t = false)]
    forward_unapproved: bool,
}

#[tokio::main]
async fn main() {
    if let Err(err) = run().await {
        eprintln!("{err}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let mode = match args.mode.as_str() {
        "record" => Mode::Record,
        "enforce" => Mode::Enforce,
        other => return Err(format!("unknown mode {other}").into()),
    };
    let mut allow_hosts = BTreeSet::new();
    for item in args.allow {
        let (host, port) = split_allow(&item)?;
        allow_hosts.insert((host, port));
    }
    let mut allow_raw = BTreeSet::new();
    for item in args.allow_raw {
        let (host, port) = split_allow(&item)?;
        allow_raw.insert((host.parse::<Ipv4Addr>()?, port));
    }
    let policy = Arc::new(Policy {
        mode,
        allow_hosts,
        allow_raw,
        allow_private_answers: args.allow_private_answers,
        forward_unapproved: args.forward_unapproved,
    });
    let log = Arc::new(EventLog::new(&args.log));
    log.write(
        args.mode.as_str(),
        "allow",
        "guard started",
        "guard",
        "lifecycle",
    );

    let simulator = if mode == Mode::Record {
        let ca = TestCa::generate()?;
        std::fs::write("/tmp/vaulte-test-ca.pem", ca.cert_pem())?;
        log.write(
            "record",
            "simulate",
            crate::simulate::SIMULATION_LIMITS,
            "guard",
            "lifecycle",
        );
        Some(Arc::new(ca))
    } else {
        None
    };

    let dns_policy = policy.clone();
    let dns_log = log.clone();
    let dns_upstream = args.upstream;
    let dns_listen = args.dns_listen;
    tokio::spawn(async move {
        if let Err(err) = dns::serve_dns(dns_listen, dns_policy, dns_log, dns_upstream).await {
            eprintln!("dns server stopped: {err}");
        }
    });

    proxy::serve_http(args.http_listen, policy, log, args.upstream, simulator).await?;
    Ok(())
}

fn split_allow(item: &str) -> Result<(String, u16), String> {
    let (host, port) = item
        .rsplit_once(':')
        .ok_or_else(|| format!("expected host:port, got {item}"))?;
    Ok((
        policy::normalize_host(host),
        port.parse().map_err(|_| format!("bad port in {item}"))?,
    ))
}
