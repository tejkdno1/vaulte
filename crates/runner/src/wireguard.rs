use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::Duration;

use crate::engine::EngineError;
use crate::secrets::state_key;

pub const WG_IMAGE: &str = "lscr.io/linuxserver/wireguard@sha256:86067540fddbd991baa16ddb21ece0f51af2fad829ab2221c443d3e6b243bff3";

pub fn wg_dir(state_dir: &Path) -> PathBuf {
    vaulte_support_dir()
        .join("wireguard")
        .join(state_key(state_dir))
}

pub fn prepare_wireguard(state_dir: &Path) -> Result<WireGuardPublic, EngineError> {
    require_wg()?;
    let dir = wg_dir(state_dir);
    fs::create_dir_all(&dir).map_err(|err| EngineError::Message(err.to_string()))?;
    set_mode(&dir, 0o700)?;
    let server_priv = dir.join("server.key");
    let client_priv = dir.join("client.key");
    if !server_priv.is_file() {
        write_private_key(&server_priv)?;
    }
    if !client_priv.is_file() {
        write_private_key(&client_priv)?;
    }
    let server_pub = public_key(&server_priv)?;
    let client_pub = public_key(&client_priv)?;
    fs::write(dir.join("server.pub"), format!("{server_pub}\n"))
        .map_err(|err| EngineError::Message(err.to_string()))?;
    fs::write(dir.join("client.pub"), format!("{client_pub}\n"))
        .map_err(|err| EngineError::Message(err.to_string()))?;
    write_docker_configs(&dir, &server_priv, &client_priv, &server_pub, &client_pub)?;
    Ok(WireGuardPublic {
        dir,
        server_public: server_pub,
        client_public: client_pub,
    })
}

/// Handshake between two containers. Does not start a tunnel on this Mac.
pub fn docker_handshake_check(state_dir: &Path) -> Result<String, EngineError> {
    let public = prepare_wireguard(state_dir)?;
    let net = format!("vaulte-wg-{}", state_key(state_dir));
    let server = format!("{net}-server");
    let client = format!("{net}-client");
    cleanup_wg_docker(&net, &server, &client);
    let result = run_handshake(&public.dir, &net, &server, &client);
    cleanup_wg_docker(&net, &server, &client);
    result
}

#[derive(Clone, Debug)]
pub struct WireGuardPublic {
    pub dir: PathBuf,
    pub server_public: String,
    pub client_public: String,
}

fn run_handshake(dir: &Path, net: &str, server: &str, client: &str) -> Result<String, EngineError> {
    docker(&["network", "create", net])?;
    docker(&[
        "run",
        "-d",
        "--name",
        server,
        "--network",
        net,
        "--cap-add",
        "NET_ADMIN",
        "--sysctl",
        "net.ipv4.ip_forward=1",
        "--memory",
        "128m",
        "-v",
        &format!("{}:/config:ro", dir.display()),
        "--entrypoint",
        "sh",
        WG_IMAGE,
        "-c",
        "ip link add wg0 type wireguard && wg setconf wg0 /config/server.docker.conf && ip addr add 10.87.0.1/24 dev wg0 && ip link set wg0 up && sleep 120",
    ])?;
    wait_running(server)?;
    thread::sleep(Duration::from_millis(800));
    docker(&[
        "run",
        "-d",
        "--name",
        client,
        "--network",
        net,
        "--cap-add",
        "NET_ADMIN",
        "--memory",
        "128m",
        "-v",
        &format!("{}:/config:ro", dir.display()),
        "--entrypoint",
        "sh",
        WG_IMAGE,
        "-c",
        "ip link add wg0 type wireguard && wg setconf wg0 /config/client.docker.conf && ip addr add 10.87.0.2/24 dev wg0 && ip link set wg0 up && sleep 120",
    ])?;
    wait_running(client)?;
    let server_ip = container_ip(server, net)?;
    let endpoint_conf = format!(
        "[Interface]\nPrivateKey = {}\nListenPort = 51820\n[Peer]\nPublicKey = {}\nAllowedIPs = 10.87.0.1/32\nEndpoint = {server_ip}:51820\nPersistentKeepalive = 5\n",
        fs::read_to_string(dir.join("client.key"))
            .map_err(|err| EngineError::Message(err.to_string()))?
            .trim(),
        fs::read_to_string(dir.join("server.pub"))
            .map_err(|err| EngineError::Message(err.to_string()))?
            .trim(),
    );
    let client_conf_path = dir.join("client.live.conf");
    fs::write(&client_conf_path, endpoint_conf)
        .map_err(|err| EngineError::Message(err.to_string()))?;
    set_mode(&client_conf_path, 0o600)?;
    docker(&[
        "cp",
        client_conf_path.to_str().unwrap_or(""),
        &format!("{client}:/tmp/client.live.conf"),
    ])?;
    docker(&[
        "exec",
        client,
        "sh",
        "-c",
        "wg setconf wg0 /tmp/client.live.conf",
    ])?;
    let mut ping_ok = false;
    let mut last = String::new();
    for _ in 0..15 {
        let output = Command::new("docker")
            .args(["exec", client, "ping", "-c", "1", "-W", "2", "10.87.0.1"])
            .output()
            .map_err(|err| EngineError::Message(format!("docker failed to start: {err}")))?;
        last = String::from_utf8_lossy(&output.stdout).into_owned()
            + &String::from_utf8_lossy(&output.stderr);
        if output.status.success() {
            ping_ok = true;
            break;
        }
        thread::sleep(Duration::from_millis(400));
    }
    let _ = fs::remove_file(&client_conf_path);
    if !ping_ok {
        return Err(EngineError::Message(format!(
            "WireGuard handshake inside Docker failed: {last}"
        )));
    }
    Ok("WireGuard handshake succeeded between two containers. This Mac's network was left unchanged.".into())
}

fn write_docker_configs(
    dir: &Path,
    server_priv: &Path,
    client_priv: &Path,
    server_pub: &str,
    client_pub: &str,
) -> Result<(), EngineError> {
    let server_key =
        fs::read_to_string(server_priv).map_err(|err| EngineError::Message(err.to_string()))?;
    let client_key =
        fs::read_to_string(client_priv).map_err(|err| EngineError::Message(err.to_string()))?;
    let server_conf = format!(
        "[Interface]\nPrivateKey = {}\nListenPort = 51820\n[Peer]\nPublicKey = {client_pub}\nAllowedIPs = 10.87.0.2/32\n",
        server_key.trim()
    );
    let client_conf = format!(
        "[Interface]\nPrivateKey = {}\n[Peer]\nPublicKey = {server_pub}\nAllowedIPs = 10.87.0.1/32\nEndpoint = 127.0.0.1:51820\n",
        client_key.trim()
    );
    fs::write(dir.join("server.docker.conf"), server_conf)
        .map_err(|err| EngineError::Message(err.to_string()))?;
    fs::write(dir.join("client.docker.conf"), &client_conf)
        .map_err(|err| EngineError::Message(err.to_string()))?;
    fs::write(dir.join("client.mac-unused.conf"), client_conf)
        .map_err(|err| EngineError::Message(err.to_string()))?;
    set_mode(&dir.join("server.docker.conf"), 0o600)?;
    set_mode(&dir.join("client.docker.conf"), 0o600)?;
    set_mode(&dir.join("client.mac-unused.conf"), 0o600)?;
    Ok(())
}

fn write_private_key(path: &Path) -> Result<(), EngineError> {
    let output = Command::new(wg_bin()?)
        .arg("genkey")
        .output()
        .map_err(|err| EngineError::Message(format!("wg failed to start: {err}")))?;
    if !output.status.success() {
        return Err(EngineError::Message("wg genkey failed".into()));
    }
    fs::write(path, output.stdout).map_err(|err| EngineError::Message(err.to_string()))?;
    set_mode(path, 0o600)?;
    Ok(())
}

fn public_key(private: &Path) -> Result<String, EngineError> {
    let key = fs::read(private).map_err(|err| EngineError::Message(err.to_string()))?;
    let mut child = Command::new(wg_bin()?)
        .arg("pubkey")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .map_err(|err| EngineError::Message(format!("wg failed to start: {err}")))?;
    if let Some(stdin) = child.stdin.as_mut() {
        use std::io::Write;
        stdin
            .write_all(&key)
            .map_err(|err| EngineError::Message(err.to_string()))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|err| EngineError::Message(err.to_string()))?;
    if !output.status.success() {
        return Err(EngineError::Message("wg pubkey failed".into()));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

fn container_ip(name: &str, network: &str) -> Result<String, EngineError> {
    let output = Command::new("docker")
        .args([
            "inspect",
            "-f",
            &format!("{{{{(index .NetworkSettings.Networks \"{network}\").IPAddress}}}}"),
            name,
        ])
        .output()
        .map_err(|err| EngineError::Message(format!("docker failed to start: {err}")))?;
    let ip = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if !output.status.success() || ip.is_empty() {
        return Err(EngineError::Message(
            "could not read the WireGuard container address".into(),
        ));
    }
    Ok(ip)
}

fn wait_running(name: &str) -> Result<(), EngineError> {
    for _ in 0..20 {
        let output = Command::new("docker")
            .args(["inspect", "-f", "{{.State.Running}}", name])
            .output()
            .map_err(|err| EngineError::Message(format!("docker failed to start: {err}")))?;
        if String::from_utf8_lossy(&output.stdout).trim() == "true" {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(150));
    }
    let logs = Command::new("docker")
        .args(["logs", name])
        .output()
        .ok()
        .map(|out| {
            String::from_utf8_lossy(&out.stdout).into_owned()
                + &String::from_utf8_lossy(&out.stderr)
        })
        .unwrap_or_default();
    Err(EngineError::Message(format!(
        "WireGuard container {name} did not stay running: {logs}"
    )))
}

fn docker(args: &[&str]) -> Result<(), EngineError> {
    let output = Command::new("docker")
        .args(args)
        .output()
        .map_err(|err| EngineError::Message(format!("docker failed to start: {err}")))?;
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr);
        let line = err.lines().next().unwrap_or("docker failed");
        return Err(EngineError::Message(format!("docker: {line}")));
    }
    Ok(())
}

fn cleanup_wg_docker(net: &str, server: &str, client: &str) {
    let _ = Command::new("docker")
        .args(["rm", "-f", server, client])
        .output();
    let _ = Command::new("docker").args(["network", "rm", net]).output();
}

fn require_wg() -> Result<(), EngineError> {
    wg_bin()?;
    Ok(())
}

fn wg_bin() -> Result<PathBuf, EngineError> {
    let path = PathBuf::from("/opt/homebrew/bin/wg");
    if path.is_file() {
        return Ok(path);
    }
    let local = PathBuf::from("/usr/bin/wg");
    if local.is_file() {
        return Ok(local);
    }
    Err(EngineError::Message(
        "wg is missing. Install wireguard-tools first.".into(),
    ))
}

fn vaulte_support_dir() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
        PathBuf::from(home).join("Library/Application Support/Vaulte")
    }
    #[cfg(not(target_os = "macos"))]
    {
        PathBuf::from("/var/lib/vaulte")
    }
}

fn set_mode(path: &Path, mode: u32) -> Result<(), EngineError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .map_err(|err| EngineError::Message(err.to_string()))?;
    }
    let _ = (path, mode);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn prepared_wireguard_files_keep_private_keys_off_the_printed_summary() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vaulte-wg-{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        let public = prepare_wireguard(&dir).unwrap();
        let server_key = fs::read_to_string(public.dir.join("server.key")).unwrap();
        let summary = format!("{} {}", public.server_public, public.client_public);
        let mac_conf = fs::read_to_string(public.dir.join("client.mac-unused.conf")).unwrap();
        let _ = fs::remove_dir_all(&public.dir);
        let _ = fs::remove_dir_all(&dir);
        assert!(!summary.contains(server_key.trim()));
        assert!(mac_conf.contains("AllowedIPs = 10.87.0.1/32"));
        assert!(!mac_conf.contains("0.0.0.0/0"));
    }
}
