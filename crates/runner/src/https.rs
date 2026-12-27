use std::collections::BTreeSet;
use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::engine::EngineError;
use crate::secrets::state_key;

pub const HTTPS_HOST_PORT: u16 = 18443;
pub const CADDY_IMAGE: &str =
    "caddy:2.11.9@sha256:ba5419d52b77fc3e52d78418342ed27f009d9d36dbae790d12a5dfbbde1b4ab7";
const CADDY_LISTEN_PORT: u16 = 8443;

pub fn https_port_for(state_dir: &Path) -> Result<u16, EngineError> {
    fs::create_dir_all(state_dir).map_err(|err| EngineError::Message(err.to_string()))?;
    let claimed = claimed_ports(state_dir);
    if let Some(port) = stored_port(state_dir)
        && !claimed.contains(&port)
    {
        return Ok(port);
    }
    for port in HTTPS_HOST_PORT..HTTPS_HOST_PORT.saturating_add(200) {
        if claimed.contains(&port) {
            continue;
        }
        if port_free(port) {
            fs::write(state_dir.join("https-port"), format!("{port}\n"))
                .map_err(|err| EngineError::Message(err.to_string()))?;
            return Ok(port);
        }
    }
    Err(EngineError::Message(
        "no free localhost HTTPS port is available for this box".into(),
    ))
}

fn stored_port(state_dir: &Path) -> Option<u16> {
    let text = fs::read_to_string(state_dir.join("https-port")).ok()?;
    text.trim().parse().ok()
}

fn claimed_ports(state_dir: &Path) -> BTreeSet<u16> {
    let mut claimed = BTreeSet::new();
    let Some(parent) = state_dir.parent() else {
        return claimed;
    };
    let Ok(entries) = fs::read_dir(parent) else {
        return claimed;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path == state_dir || !path.is_dir() {
            continue;
        }
        if let Some(port) = stored_port(&path) {
            claimed.insert(port);
        }
    }
    claimed
}

fn port_free(port: u16) -> bool {
    TcpListener::bind(("127.0.0.1", port)).is_ok()
}

pub fn tls_dir(state_dir: &Path) -> PathBuf {
    vaulte_support_dir()
        .join("tls-local")
        .join(state_key(state_dir))
}

pub fn ca_cert_path(state_dir: &Path) -> PathBuf {
    tls_dir(state_dir).join("ca.crt")
}

pub fn ensure_local_cert(state_dir: &Path) -> Result<PathBuf, EngineError> {
    let dir = tls_dir(state_dir);
    fs::create_dir_all(&dir).map_err(|err| EngineError::Message(err.to_string()))?;
    set_mode(&dir, 0o700)?;
    let ca_key = dir.join("ca.key");
    let ca_crt = dir.join("ca.crt");
    let srv_key = dir.join("localhost.key");
    let srv_crt = dir.join("localhost.crt");
    if !(ca_key.is_file() && ca_crt.is_file() && srv_key.is_file() && srv_crt.is_file()) {
        make_local_cert(&dir)?;
    }
    set_mode(&ca_key, 0o600)?;
    set_mode(&srv_key, 0o600)?;
    set_mode(&ca_crt, 0o644)?;
    set_mode(&srv_crt, 0o644)?;
    write_caddyfile(state_dir, "127.0.0.1")?;
    Ok(dir)
}

pub fn write_caddyfile(state_dir: &Path, app_ip: &str) -> Result<PathBuf, EngineError> {
    let dir = tls_dir(state_dir);
    fs::create_dir_all(&dir).map_err(|err| EngineError::Message(err.to_string()))?;
    let path = dir.join("Caddyfile");
    let text = caddyfile_text(app_ip);
    if text.to_ascii_lowercase().contains("acme")
        || text.contains("letsencrypt")
        || text.contains("on_demand")
    {
        return Err(EngineError::Message(
            "local Caddyfile must not request a public certificate".into(),
        ));
    }
    fs::write(&path, text).map_err(|err| EngineError::Message(err.to_string()))?;
    set_mode(&path, 0o644)?;
    Ok(path)
}

pub fn caddyfile_text(app_ip: &str) -> String {
    format!(
        "{{\n\
         \tauto_https off\n\
         \tadmin off\n\
         \tpersist_config off\n\
         }}\n\
         \n\
         :{CADDY_LISTEN_PORT} {{\n\
         \ttls /certs/localhost.crt /certs/localhost.key\n\
         \trequest_body {{\n\
         \t\tmax_size 1MB\n\
         \t}}\n\
         \treverse_proxy {app_ip}:8080\n\
         }}\n"
    )
}

pub fn caddy_listen_port() -> u16 {
    CADDY_LISTEN_PORT
}

fn make_local_cert(dir: &Path) -> Result<(), EngineError> {
    let ca_key = dir.join("ca.key");
    let ca_crt = dir.join("ca.crt");
    let srv_key = dir.join("localhost.key");
    let csr = dir.join("localhost.csr");
    let srv_crt = dir.join("localhost.crt");
    let ext = dir.join("localhost.ext");
    fs::write(
        &ext,
        "subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n",
    )
    .map_err(|err| EngineError::Message(err.to_string()))?;
    run_openssl(&[
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-sha256",
        "-days",
        "30",
        "-nodes",
        "-subj",
        "/CN=Vaulte local test CA",
        "-keyout",
        ca_key.to_str().unwrap_or("ca.key"),
        "-out",
        ca_crt.to_str().unwrap_or("ca.crt"),
    ])?;
    run_openssl(&[
        "req",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-subj",
        "/CN=localhost",
        "-keyout",
        srv_key.to_str().unwrap_or("localhost.key"),
        "-out",
        csr.to_str().unwrap_or("localhost.csr"),
    ])?;
    run_openssl(&[
        "x509",
        "-req",
        "-in",
        csr.to_str().unwrap_or("localhost.csr"),
        "-CA",
        ca_crt.to_str().unwrap_or("ca.crt"),
        "-CAkey",
        ca_key.to_str().unwrap_or("ca.key"),
        "-CAcreateserial",
        "-out",
        srv_crt.to_str().unwrap_or("localhost.crt"),
        "-days",
        "30",
        "-sha256",
        "-extfile",
        ext.to_str().unwrap_or("localhost.ext"),
    ])?;
    let _ = fs::remove_file(csr);
    let _ = fs::remove_file(ext);
    let _ = fs::remove_file(dir.join("ca.srl"));
    Ok(())
}

fn run_openssl(args: &[&str]) -> Result<(), EngineError> {
    let output = Command::new("openssl")
        .args(args)
        .output()
        .map_err(|err| EngineError::Message(format!("openssl failed to start: {err}")))?;
    if !output.status.success() {
        return Err(EngineError::Message(
            "openssl could not create the local test certificate".into(),
        ));
    }
    Ok(())
}

fn vaulte_support_dir() -> PathBuf {
    crate::secrets::vaulte_support_dir()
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

    #[test]
    fn local_caddyfile_uses_a_test_certificate_and_skips_public_acme() {
        let text = caddyfile_text("172.18.0.4");
        assert!(text.contains("tls /certs/localhost.crt /certs/localhost.key"));
        assert!(text.contains("auto_https off"));
        assert!(text.contains("reverse_proxy 172.18.0.4:8080"));
        assert!(!text.to_ascii_lowercase().contains("acme"));
        assert!(!text.contains("letsencrypt"));
        assert!(!text.contains(":443"));
    }

    #[test]
    fn each_box_gets_its_own_https_port() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("vaulte-ports-{nanos}"));
        let first = root.join("box-a");
        let second = root.join("box-b");
        fs::create_dir_all(&first).unwrap();
        fs::create_dir_all(&second).unwrap();
        let port_a = https_port_for(&first).unwrap();
        let port_b = https_port_for(&second).unwrap();
        assert_ne!(
            port_a, port_b,
            "two boxes were given the same HTTPS port {port_a}"
        );
    }
}
