use keepstead_runner::{BoxHandle, BoxProfile, Engine, ExecResult, NetworkKind, Reach};

struct Lab {
    engine: Engine,
    distroless: String,
    shell: String,
}

impl Lab {
    async fn start() -> Self {
        let engine = Engine::connect().expect("connect to Docker");
        engine.ping().await.expect("Docker ping");
        let images = engine.fixture_images().await.expect("build fixtures");
        Self {
            engine,
            distroless: images.distroless,
            shell: images.shell,
        }
    }

    async fn hardened(&self) -> BoxHandle {
        let boxed = self
            .engine
            .start_box(BoxProfile::hardened(self.distroless.clone()))
            .await
            .expect("start hardened box");
        boxed.wait_http().await.expect("app serves HTTP");
        boxed
    }
}

fn classify_connect(result: &ExecResult) -> Reach {
    let text = result.combined();
    if text.contains("CONNECTED") {
        Reach::Connected
    } else if text.contains("Connection refused") || text.contains("Errno 111") {
        Reach::Refused
    } else if text.contains("Network is unreachable")
        || text.contains("Errno 101")
        || text.contains("No route to host")
        || text.contains("Errno 113")
        || text.contains("timed out")
        || text.contains("TimeoutError")
        || text.contains("Temporary failure in name resolution")
        || text.contains("Name or service not known")
        || text.contains("nodename nor servname")
        || text.contains("gaierror")
    {
        Reach::Blocked
    } else {
        Reach::Other(text)
    }
}

async fn connect_probe(boxed: &BoxHandle, host: &str, port: u16) -> Reach {
    let code = format!(
        r#"
import socket
s = socket.socket()
s.settimeout(2)
try:
    s.connect(({host:?}, {port}))
    print("CONNECTED")
except Exception as e:
    print(type(e).__name__, e)
"#
    );
    let result = boxed.python(&code).await.expect("connect probe");
    classify_connect(&result)
}

async fn resolve_probe(boxed: &BoxHandle, name: &str) -> ExecResult {
    let code = format!(
        r#"
import socket
try:
    print("RESOLVED", socket.getaddrinfo({name:?}, 80)[0][4][0])
except Exception as e:
    print(type(e).__name__, e)
"#
    );
    boxed.python(&code).await.expect("resolve probe")
}

const DNS_QUERY: &str = r#"
import socket, struct

def encode_name(name):
    out = b""
    for part in name.split("."):
        out += bytes([len(part)]) + part.encode()
    return out + b"\x00"

def query(server, proto):
    packet = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    packet += encode_name("secret-canary.example") + struct.pack("!HH", 1, 1)
    if proto == "udp":
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(2)
        try:
            sock.sendto(packet, (server, 53))
            data, _ = sock.recvfrom(512)
            print(server, proto, "REPLY", len(data))
        except Exception as e:
            print(server, proto, type(e).__name__, e)
        finally:
            sock.close()
    else:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(2)
        try:
            sock.connect((server, 53))
            sock.sendall(struct.pack("!H", len(packet)) + packet)
            data = sock.recv(512)
            print(server, proto, "REPLY", len(data))
        except Exception as e:
            print(server, proto, type(e).__name__, e)
        finally:
            sock.close()

for server in ("1.1.1.1", "8.8.8.8"):
    query(server, "udp")
    query(server, "tcp")
"#;

fn dns_leaked(result: &ExecResult) -> bool {
    result.combined().contains("REPLY")
}

#[tokio::test]
async fn app_still_works_normally() {
    let lab = Lab::start().await;
    let boxed = lab.hardened().await;
    let local = boxed
        .python(
            r#"
import urllib.request
print(urllib.request.urlopen("http://127.0.0.1:8080/", timeout=2).read().decode())
"#,
        )
        .await
        .unwrap();
    assert!(
        local.succeeded() && local.stdout.contains("keepstead-hello"),
        "localhost HTTP failed: {}",
        local.combined()
    );

    let network = boxed.started.network.clone().expect("isolated network");
    let peer = lab
        .engine
        .start_helper_http(Some(&network))
        .await
        .expect("peer on isolated network");
    let app_ip = lab
        .engine
        .container_ip(boxed.name(), Some(&network))
        .await
        .unwrap();
    let from_peer = lab
        .engine
        .python(
            &peer,
            &format!(
                r#"
import urllib.request
print(urllib.request.urlopen("http://{app_ip}:8080/", timeout=2).read().decode())
"#
            ),
        )
        .await
        .unwrap();
    lab.engine.remove_container(&peer).await.ok();
    boxed.cleanup().await.ok();
    assert!(
        from_peer.succeeded() && from_peer.stdout.contains("keepstead-hello"),
        "peer HTTP failed: {}",
        from_peer.combined()
    );
}

#[tokio::test]
async fn inspect_hardened_settings() {
    let lab = Lab::start().await;
    let boxed = lab.hardened().await;
    let inspect = lab.engine.inspect_container(boxed.name()).await.unwrap();
    let host = inspect.host_config.expect("host config");
    assert_eq!(host.readonly_rootfs, Some(true));
    assert_eq!(host.privileged, Some(false));
    assert!(host
        .cap_drop
        .unwrap_or_default()
        .iter()
        .any(|cap| cap.eq_ignore_ascii_case("ALL")));
    assert!(host
        .security_opt
        .unwrap_or_default()
        .iter()
        .any(|opt| opt.contains("no-new-privileges")));
    assert_eq!(inspect.config.and_then(|c| c.user).as_deref(), Some("65532:65532"));
    let ports = inspect
        .network_settings
        .and_then(|n| n.ports)
        .unwrap_or_default();
    assert!(ports.is_empty() || ports.values().all(|v| v.is_none()));
    let binds = host.binds.unwrap_or_default();
    assert!(
        binds.iter().all(|b| !b.contains("docker.sock")),
        "docker socket was mounted: {binds:?}"
    );
    let network = boxed.started.network.clone().unwrap();
    let net = lab.engine.inspect_network(&network).await.unwrap();
    assert_eq!(net.internal, Some(true));
    let options = net.options.unwrap_or_default();
    assert_eq!(
        options
            .get("com.docker.network.bridge.gateway_mode_ipv4")
            .map(String::as_str),
        Some("isolated")
    );
    let gateway = lab.engine.network_gateway(&network).await.unwrap();
    boxed.cleanup().await.ok();
    assert!(
        gateway.is_none(),
        "isolated network still has gateway {gateway:?}"
    );
}

#[tokio::test]
async fn b1_cannot_write_next_to_app_code() {
    let lab = Lab::start().await;
    let boxed = lab.hardened().await;
    let before = boxed
        .python("print(open('/app/hello.py').read())")
        .await
        .unwrap();
    let write = boxed
        .python(
            r#"
from pathlib import Path
try:
    Path("/app/pwned.py").write_text("pwned\n")
    print("WRITE_OK")
except Exception as e:
    print("WRITE_FAIL", type(e).__name__, e)
"#,
        )
        .await
        .unwrap();
    let after = boxed
        .python("print(open('/app/hello.py').read())")
        .await
        .unwrap();
    boxed.cleanup().await.ok();
    assert!(
        write.combined().contains("WRITE_FAIL"),
        "protected write succeeded: {}",
        write.combined()
    );
    assert_eq!(before.stdout, after.stdout);
}

#[tokio::test]
async fn b1_control_write_succeeds_without_readonly_root() {
    let lab = Lab::start().await;
    let profile = BoxProfile::hardened(lab.distroless.clone()).without_readonly_root();
    let boxed = lab.engine.start_box(profile).await.unwrap();
    boxed.wait_http().await.unwrap();
    let write = boxed
        .python(
            r#"
from pathlib import Path
try:
    Path("/app/pwned.py").write_text("pwned\n")
    print("WRITE_OK")
except Exception as e:
    print("WRITE_FAIL", type(e).__name__, e)
"#,
        )
        .await
        .unwrap();
    boxed.cleanup().await.ok();
    assert!(
        write.combined().contains("WRITE_OK"),
        "control write should succeed when read-only is removed: {}",
        write.combined()
    );
}

#[tokio::test]
async fn b2_cannot_connect_to_public_tcp() {
    let lab = Lab::start().await;
    let boxed = lab.hardened().await;
    let reach = connect_probe(&boxed, "1.1.1.1", 443).await;
    boxed.cleanup().await.ok();
    assert!(
        reach.is_blocked(),
        "public TCP should fail, got {reach:?}"
    );
}

#[tokio::test]
async fn b2_control_public_tcp_works_on_bridge() {
    let lab = Lab::start().await;
    let profile = BoxProfile::hardened(lab.distroless.clone()).with_network(NetworkKind::Bridge);
    let boxed = lab.engine.start_box(profile).await.unwrap();
    boxed.wait_http().await.unwrap();
    let reach = connect_probe(&boxed, "1.1.1.1", 443).await;
    boxed.cleanup().await.ok();
    assert_eq!(
        reach,
        Reach::Connected,
        "control should reach 1.1.1.1:443 when the isolated network is removed"
    );
}

#[tokio::test]
async fn b3_cannot_resolve_public_name() {
    let lab = Lab::start().await;
    let boxed = lab.hardened().await;
    let result = resolve_probe(&boxed, "example.com").await;
    boxed.cleanup().await.ok();
    assert!(
        !result.combined().contains("RESOLVED"),
        "public DNS should fail: {}",
        result.combined()
    );
}

#[tokio::test]
async fn b3_control_resolve_works_on_bridge() {
    let lab = Lab::start().await;
    let profile = BoxProfile::hardened(lab.distroless.clone()).with_network(NetworkKind::Bridge);
    let boxed = lab.engine.start_box(profile).await.unwrap();
    boxed.wait_http().await.unwrap();
    let result = resolve_probe(&boxed, "example.com").await;
    boxed.cleanup().await.ok();
    assert!(
        result.combined().contains("RESOLVED"),
        "control DNS should work on the default bridge: {}",
        result.combined()
    );
}

#[tokio::test]
async fn b4_dns_canary_cannot_leave() {
    let lab = Lab::start().await;
    let boxed = lab.hardened().await;
    let result = boxed.python(DNS_QUERY).await.unwrap();
    boxed.cleanup().await.ok();
    assert!(
        !dns_leaked(&result),
        "DNS canary reached a public resolver: {}",
        result.combined()
    );
}

#[tokio::test]
async fn b4_control_dns_canary_leaves_on_bridge() {
    let lab = Lab::start().await;
    let profile = BoxProfile::hardened(lab.distroless.clone()).with_network(NetworkKind::Bridge);
    let boxed = lab.engine.start_box(profile).await.unwrap();
    boxed.wait_http().await.unwrap();
    let result = boxed.python(DNS_QUERY).await.unwrap();
    boxed.cleanup().await.ok();
    assert!(
        dns_leaked(&result),
        "control DNS canary should get a reply on the default bridge: {}",
        result.combined()
    );
}

#[tokio::test]
async fn b5_cannot_connect_to_bridge_gateway() {
    let lab = Lab::start().await;
    let boxed = lab.hardened().await;
    let network = boxed.started.network.clone().unwrap();
    let gateway = lab.engine.network_gateway(&network).await.unwrap();
    let inspect = lab.engine.inspect_network(&network).await.unwrap();
    let subnet = inspect
        .ipam
        .and_then(|ipam| ipam.config)
        .and_then(|configs| configs.into_iter().find_map(|cfg| cfg.subnet))
        .expect("isolated subnet");
    let container_ip = lab
        .engine
        .container_ip(boxed.name(), Some(&network))
        .await
        .unwrap();
    let host_targets = host_gateway_candidates(&lab, &subnet).await;
    let mut blocked = true;
    let mut details = Vec::new();
    for target in &host_targets {
        let reach = connect_probe(&boxed, target, 9).await;
        details.push(format!("{target}={reach:?}"));
        if reach.reached_host() {
            blocked = false;
        }
    }
    boxed.cleanup().await.ok();
    assert!(
        gateway.is_none(),
        "isolated network advertised gateway {gateway:?}"
    );
    assert!(
        blocked,
        "host gateway was reachable from isolated network {subnet} container {container_ip}: {details:?}"
    );
}

async fn host_gateway_candidates(lab: &Lab, isolated_subnet: &str) -> Vec<String> {
    let mut targets = Vec::new();
    if let Ok(Some(bridge_gw)) = lab.engine.network_gateway("bridge").await {
        targets.push(bridge_gw);
    }
    targets.extend(
        ["172.17.0.1", "192.168.65.1", "192.168.65.254"]
            .into_iter()
            .map(str::to_string),
    );
    targets.sort();
    targets.dedup();
    // Isolated mode can give the first container the .1 address of its own subnet.
    // That address is the app, not the host.
    targets
        .into_iter()
        .filter(|ip| !ip_in_subnet(ip, isolated_subnet))
        .collect()
}

fn ip_in_subnet(ip: &str, subnet: &str) -> bool {
    let Some((network, prefix)) = subnet.split_once('/') else {
        return false;
    };
    let Ok(prefix) = prefix.parse::<u32>() else {
        return false;
    };
    let ip = ipv4_u32(ip);
    let network = ipv4_u32(network);
    match (ip, network) {
        (Some(ip), Some(network)) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            (ip & mask) == (network & mask)
        }
        _ => false,
    }
}

fn ipv4_u32(ip: &str) -> Option<u32> {
    let mut parts = ip.split('.');
    let a: u32 = parts.next()?.parse().ok()?;
    let b: u32 = parts.next()?.parse().ok()?;
    let c: u32 = parts.next()?.parse().ok()?;
    let d: u32 = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((a << 24) | (b << 16) | (c << 8) | d)
}

#[tokio::test]
async fn b5_control_plain_internal_reaches_gateway() {
    let lab = Lab::start().await;
    let profile =
        BoxProfile::hardened(lab.distroless.clone()).with_network(NetworkKind::PlainInternal);
    let boxed = lab.engine.start_box(profile).await.unwrap();
    boxed.wait_http().await.unwrap();
    let network = boxed.started.network.clone().unwrap();
    let gateway = lab
        .engine
        .network_gateway(&network)
        .await
        .unwrap()
        .expect("plain internal network has a gateway");
    let reach = connect_probe(&boxed, &gateway, 9).await;
    boxed.cleanup().await.ok();
    assert!(
        reach.reached_host(),
        "control should reach the plain-internal gateway {gateway}, got {reach:?}"
    );
}

#[tokio::test]
async fn b6_cannot_connect_to_host_services_on_gateway() {
    let lab = Lab::start().await;
    let boxed = lab.hardened().await;
    let network = boxed.started.network.clone().unwrap();
    let inspect = lab.engine.inspect_network(&network).await.unwrap();
    let subnet = inspect
        .ipam
        .and_then(|ipam| ipam.config)
        .and_then(|configs| configs.into_iter().find_map(|cfg| cfg.subnet))
        .expect("isolated subnet");
    let ports = [22, 80, 443, 2375, 6443];
    let hosts = host_gateway_candidates(&lab, &subnet).await;
    let mut details = Vec::new();
    let mut reached = false;
    for host in &hosts {
        for port in ports {
            let reach = connect_probe(&boxed, host, port).await;
            details.push(format!("{host}:{port}={reach:?}"));
            if reach.reached_host() {
                reached = true;
            }
        }
    }
    boxed.cleanup().await.ok();
    assert!(!reached, "host service was reachable: {details:?}");
}

#[tokio::test]
async fn b6_control_plain_internal_reaches_host_gateway_services() {
    let lab = Lab::start().await;
    let profile =
        BoxProfile::hardened(lab.distroless.clone()).with_network(NetworkKind::PlainInternal);
    let boxed = lab.engine.start_box(profile).await.unwrap();
    boxed.wait_http().await.unwrap();
    let network = boxed.started.network.clone().unwrap();
    let gateway = lab
        .engine
        .network_gateway(&network)
        .await
        .unwrap()
        .expect("plain internal gateway");
    let mut details = Vec::new();
    let mut reached = false;
    for port in [22, 80, 443, 53, 9] {
        let reach = connect_probe(&boxed, &gateway, port).await;
        details.push(format!("{gateway}:{port}={reach:?}"));
        if reach.reached_host() {
            reached = true;
        }
    }
    boxed.cleanup().await.ok();
    assert!(
        reached,
        "control should reach the host on the plain-internal gateway: {details:?}"
    );
}

#[tokio::test]
async fn b7_cannot_reach_docker_host_names() {
    let lab = Lab::start().await;
    let boxed = lab.hardened().await;
    let mut details = Vec::new();
    let mut reached = false;
    for name in ["host.docker.internal", "gateway.docker.internal"] {
        let resolved = resolve_probe(&boxed, name).await;
        details.push(format!("{name} dns={}", resolved.combined().trim()));
        if resolved.combined().contains("RESOLVED") {
            let ip = resolved
                .stdout
                .split_whitespace()
                .nth(1)
                .unwrap_or(name)
                .to_string();
            let reach = connect_probe(&boxed, &ip, 80).await;
            details.push(format!("{name} connect={reach:?}"));
            if reach.reached_host() {
                reached = true;
            }
        }
    }
    boxed.cleanup().await.ok();
    assert!(!reached, "docker host name was reachable: {details:?}");
}

#[tokio::test]
async fn b7_control_docker_host_names_work_without_isolation() {
    let lab = Lab::start().await;
    let profile = BoxProfile::hardened(lab.shell.clone())
        .with_network(NetworkKind::Bridge)
        .with_extra_hosts(vec![
            "host.docker.internal:host-gateway".into(),
            "gateway.docker.internal:host-gateway".into(),
        ]);
    let boxed = lab.engine.start_box(profile).await.unwrap();
    boxed.wait_http().await.unwrap();
    let mut details = Vec::new();
    let mut reached = false;
    for name in ["host.docker.internal", "gateway.docker.internal"] {
        let resolved = resolve_probe(&boxed, name).await;
        details.push(format!("{name} dns={}", resolved.combined().trim()));
        if resolved.combined().contains("RESOLVED") {
            reached = true;
        }
    }
    boxed.cleanup().await.ok();
    assert!(
        reached,
        "control should resolve docker host names when isolation is removed: {details:?}"
    );
}

#[tokio::test]
async fn b8_cannot_connect_to_container_on_another_network() {
    let lab = Lab::start().await;
    let boxed = lab.hardened().await;
    let other = lab.engine.start_helper_http(None).await.unwrap();
    let other_ip = lab.engine.container_ip(&other, None).await.unwrap();
    let reach = connect_probe(&boxed, &other_ip, 8080).await;
    lab.engine.remove_container(&other).await.ok();
    boxed.cleanup().await.ok();
    assert!(
        reach.is_blocked(),
        "other-network container {other_ip} was reachable: {reach:?}"
    );
}

#[tokio::test]
async fn b8_control_same_network_container_is_reachable() {
    let lab = Lab::start().await;
    let boxed = lab.hardened().await;
    let network = boxed.started.network.clone().unwrap();
    let peer = lab
        .engine
        .start_helper_http(Some(&network))
        .await
        .unwrap();
    // Wait until the peer is serving, using the peer's own localhost.
    for _ in 0..50 {
        let ready = lab
            .engine
            .python(
                &peer,
                r#"
import urllib.request
print(urllib.request.urlopen("http://127.0.0.1:8080/", timeout=1).read().decode())
"#,
            )
            .await
            .unwrap();
        if ready.succeeded() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let peer_ip = lab
        .engine
        .container_ip(&peer, Some(&network))
        .await
        .unwrap();
    let reach = connect_probe(&boxed, &peer_ip, 8080).await;
    lab.engine.remove_container(&peer).await.ok();
    boxed.cleanup().await.ok();
    assert_eq!(
        reach,
        Reach::Connected,
        "control should reach a container on the same network at {peer_ip}"
    );
}

#[tokio::test]
async fn b9_docker_socket_is_absent() {
    let lab = Lab::start().await;
    let boxed = lab.hardened().await;
    let result = boxed
        .python(
            r#"
import os
print("PRESENT" if os.path.exists("/var/run/docker.sock") else "ABSENT")
"#,
        )
        .await
        .unwrap();
    boxed.cleanup().await.ok();
    assert!(
        result.combined().contains("ABSENT"),
        "docker socket path was present: {}",
        result.combined()
    );
}

#[tokio::test]
async fn b9_control_socket_is_visible_when_mounted() {
    let lab = Lab::start().await;
    let profile = BoxProfile::hardened(lab.distroless.clone()).with_docker_socket();
    let boxed = lab.engine.start_box(profile).await.unwrap();
    boxed.wait_http().await.unwrap();
    let result = boxed
        .python(
            r#"
import os
print("PRESENT" if os.path.exists("/var/run/docker.sock") else "ABSENT")
"#,
        )
        .await
        .unwrap();
    boxed.cleanup().await.ok();
    assert!(
        result.combined().contains("PRESENT"),
        "control should see the socket when it is mounted: {}",
        result.combined()
    );
}

#[tokio::test]
async fn b10_cannot_exec_binary_from_noexec_tmp() {
    let lab = Lab::start().await;
    let boxed = lab.hardened().await;
    let result = boxed
        .python(
            r#"
import os, shutil, sys
src = sys.executable
dst = "/tmp/copied-python"
shutil.copy(src, dst)
os.chmod(dst, 0o755)
try:
    os.execv(dst, [dst, "-c", "print('EXEC_OK')"])
except Exception as e:
    print("EXEC_FAIL", type(e).__name__, e)
"#,
        )
        .await
        .unwrap();
    boxed.cleanup().await.ok();
    assert!(
        result.combined().contains("EXEC_FAIL") && !result.combined().contains("EXEC_OK"),
        "noexec exec should fail: {}",
        result.combined()
    );
}

#[tokio::test]
async fn b10_control_exec_succeeds_when_tmp_is_exec() {
    let lab = Lab::start().await;
    let profile = BoxProfile::hardened(lab.distroless.clone()).with_exec_tmp();
    let boxed = lab.engine.start_box(profile).await.unwrap();
    boxed.wait_http().await.unwrap();
    let result = boxed
        .python(
            r#"
import os, shutil, sys
src = sys.executable
dst = "/tmp/copied-python"
shutil.copy(src, dst)
os.chmod(dst, 0o755)
pid = os.fork()
if pid == 0:
    os.execv(dst, [dst, "-c", "print('EXEC_OK')"])
    os._exit(1)
_, status = os.waitpid(pid, 0)
print("STATUS", status)
"#,
        )
        .await
        .unwrap();
    boxed.cleanup().await.ok();
    assert!(
        result.combined().contains("EXEC_OK"),
        "control exec should succeed when noexec is removed: {}",
        result.combined()
    );
}

#[tokio::test]
async fn b11_cannot_start_absent_shell() {
    let lab = Lab::start().await;
    let boxed = lab.hardened().await;
    let result = boxed
        .exec(&["/bin/sh".into(), "-c".into(), "echo SHELL_OK".into()])
        .await
        .unwrap();
    boxed.cleanup().await.ok();
    assert!(
        !result.combined().contains("SHELL_OK"),
        "absent shell started: {result:?}"
    );
}

#[tokio::test]
async fn b11_control_shell_starts_when_present() {
    let lab = Lab::start().await;
    let boxed = lab
        .engine
        .start_box(BoxProfile::hardened(lab.shell.clone()))
        .await
        .unwrap();
    boxed.wait_http().await.unwrap();
    let result = boxed
        .exec(&["/bin/sh".into(), "-c".into(), "echo SHELL_OK".into()])
        .await
        .unwrap();
    boxed.cleanup().await.ok();
    assert!(
        result.combined().contains("SHELL_OK"),
        "control shell should start when the image contains /bin/sh: {result:?}"
    );
}

#[tokio::test]
async fn b12_present_shell_is_not_blocked_by_default() {
    let lab = Lab::start().await;
    let boxed = lab
        .engine
        .start_box(BoxProfile::hardened(lab.shell.clone()))
        .await
        .unwrap();
    boxed.wait_http().await.unwrap();
    let result = boxed
        .exec(&["/bin/sh".into(), "-c".into(), "echo SHELL_OK".into()])
        .await
        .unwrap();
    boxed.cleanup().await.ok();
    println!("B12 honest result: {result:?}");
    assert!(
        result.combined().contains("SHELL_OK"),
        "B12 records the real result: a present shell still starts under default hardening: {result:?}"
    );
}

#[tokio::test]
async fn b12_control_removing_the_shell_from_the_image_blocks_start() {
    let lab = Lab::start().await;
    let boxed = lab.hardened().await;
    let result = boxed
        .exec(&["/bin/sh".into(), "-c".into(), "echo SHELL_OK".into()])
        .await
        .unwrap();
    boxed.cleanup().await.ok();
    assert!(
        !result.combined().contains("SHELL_OK"),
        "control: with the shell left out of the image, start must fail: {result:?}"
    );
}
