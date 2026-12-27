use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use vaulte_runner::{
    Engine, approve_keep_rules, approve_learned, ca_cert_path, caddy_listen_port, confirm, deploy,
    load_running, review_text, rollback, run_test_app, stop_running,
};

fn todo_dir(version: &str) -> PathBuf {
    Engine::workspace_root()
        .join("examples/todo/versions")
        .join(version)
}

fn state_dir() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    Engine::workspace_root()
        .join("target")
        .join("m4-state")
        .join(format!("{nanos}"))
}

async fn engine() -> Engine {
    let engine = Engine::connect().unwrap();
    engine.ping().await.unwrap();
    engine.fixture_guard_images().await.unwrap();
    engine
}

async fn cleanup(engine: &Engine, dir: &std::path::Path) {
    if let Ok(running) = load_running(dir) {
        stop_running(engine, &running).await;
    }
}

fn http_get(dir: &Path, path: &str) -> String {
    for _ in 0..20 {
        if let Some(body) = try_http_get(dir, path)
            && (body.contains("200") || body.contains("Todo"))
        {
            return body;
        }
        std::thread::sleep(std::time::Duration::from_millis(150));
    }
    try_http_get(dir, path).unwrap_or_default()
}

fn box_port(dir: &Path) -> u16 {
    load_running(dir)
        .ok()
        .map(|running| running.front_port)
        .filter(|port| *port != 0)
        .unwrap_or(18443)
}

fn try_http_get(dir: &Path, path: &str) -> Option<String> {
    let url = format!("https://127.0.0.1:{}{path}", box_port(dir));
    let output = Command::new("curl")
        .args([
            "-fsS",
            "-D",
            "-",
            "--max-time",
            "20",
            "--cacert",
            ca_cert_path(dir).to_str()?,
            &url,
        ])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn http_post(dir: &Path, path: &str, form: &str) -> String {
    let url = format!("https://127.0.0.1:{}{path}", box_port(dir));
    let output = Command::new("curl")
        .args([
            "-fsS",
            "-D",
            "-",
            "--max-time",
            "10",
            "--cacert",
            ca_cert_path(dir).to_str().unwrap(),
            "-X",
            "POST",
            "-H",
            "Content-Type: application/x-www-form-urlencoded",
            "--data",
            form,
            &url,
        ])
        .output()
        .expect("HTTPS post through Caddy");
    String::from_utf8_lossy(&output.stdout).into_owned()
}

async fn deploy_todo(engine: &Engine, dir: &std::path::Path, version: &str) -> String {
    let test = run_test_app(engine, dir, &todo_dir(version)).await.unwrap();
    approve_learned(dir, &test.digest).unwrap();
    deploy(engine, dir).await.unwrap();
    test.digest
}

#[tokio::test]
async fn cli_can_test_the_todo_folder() {
    let engine = engine().await;
    let dir = state_dir();
    let test = run_test_app(&engine, &dir, &todo_dir("v0")).await.unwrap();
    assert!(test.fake_data && test.used_test_key && test.mode == "record");
    assert!(
        test.destinations
            .iter()
            .any(|dest| dest == "example.com:443"),
        "todo test hid the outside destination: {:?}",
        test.destinations
    );
}

#[tokio::test]
async fn p1_localhost_front_opens_the_boxed_app() {
    let engine = engine().await;
    let dir = state_dir();
    deploy_todo(&engine, &dir, "v0").await;
    let page = http_get(&dir, "/");
    cleanup(&engine, &dir).await;
    assert!(
        page.contains("Todo"),
        "HTTPS door did not return the app: {page}"
    );
    assert!(
        page.contains("Buy oat milk"),
        "HTTPS door did not return fake todo data: {page}"
    );
}

#[tokio::test]
async fn p1_control_app_itself_has_no_published_port() {
    let engine = engine().await;
    let dir = state_dir();
    deploy_todo(&engine, &dir, "v0").await;
    let running = load_running(&dir).unwrap();
    let inspect = engine.inspect_container(&running.app).await.unwrap();
    cleanup(&engine, &dir).await;
    let published = inspect
        .network_settings
        .and_then(|settings| settings.ports)
        .unwrap_or_default();
    let has_host_port = published.values().flatten().flatten().any(|bind| {
        bind.host_port
            .as_deref()
            .is_some_and(|port| !port.is_empty())
    });
    assert!(!has_host_port, "app container published a host port");
}

#[tokio::test]
async fn p2_front_proxy_is_localhost_only() {
    let engine = engine().await;
    let dir = state_dir();
    deploy_todo(&engine, &dir, "v0").await;
    let running = load_running(&dir).unwrap();
    let ips = engine.published_host_ips(&running.front).await.unwrap();
    cleanup(&engine, &dir).await;
    assert!(
        !ips.is_empty() && ips.iter().all(|ip| ip == "127.0.0.1"),
        "HTTPS door was not limited to localhost: {ips:?}"
    );
}

#[tokio::test]
async fn p3_app_still_cannot_reach_the_internet_directly() {
    let engine = engine().await;
    let dir = state_dir();
    deploy_todo(&engine, &dir, "v0").await;
    let running = load_running(&dir).unwrap();
    let result = engine
        .python(
            &running.app,
            r#"
import socket
s = socket.socket()
s.settimeout(2)
try:
    s.connect(("1.1.1.1", 443))
    print("CONNECTED")
except Exception as e:
    print(type(e).__name__, e)
"#,
        )
        .await
        .unwrap();
    cleanup(&engine, &dir).await;
    assert!(
        !result.combined().contains("CONNECTED"),
        "app reached the internet directly: {}",
        result.combined()
    );
}

#[tokio::test]
async fn p4_front_proxy_is_not_an_outbound_path_for_the_app() {
    let engine = engine().await;
    let dir = state_dir();
    deploy_todo(&engine, &dir, "v0").await;
    let running = load_running(&dir).unwrap();
    let proxy_ip = engine
        .container_ip(&running.front, Some(&running.internal))
        .await
        .unwrap();
    let listen = caddy_listen_port();
    let result = engine
        .python(
            &running.app,
            &format!(
                r#"
import socket
s = socket.socket()
s.settimeout(3)
s.connect(({proxy_ip:?}, {listen}))
s.sendall(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
print(s.recv(200).decode("utf-8", "replace"))
"#
            ),
        )
        .await
        .unwrap();
    cleanup(&engine, &dir).await;
    let text = result.combined();
    assert!(
        !text.contains("200 Connection established") && !text.contains("HTTP/1.1 200"),
        "HTTPS door acted as an outbound tunnel: {text}"
    );
}

#[tokio::test]
async fn data_survives_update_and_rollback() {
    let engine = engine().await;
    let dir = state_dir();
    deploy_todo(&engine, &dir, "v0").await;
    http_post(&dir, "/add", "title=keep-me");
    let after_add = http_get(&dir, "/");
    assert!(after_add.contains("keep-me"), "{after_add}");

    let v1 = run_test_app(&engine, &dir, &todo_dir("v1")).await.unwrap();
    approve_learned(&dir, &v1.digest).unwrap();
    deploy(&engine, &dir).await.unwrap();
    let after_update = http_get(&dir, "/");
    assert!(
        after_update.contains("keep-me"),
        "todo data did not survive the update: {after_update}"
    );
    assert!(
        after_update.contains("My Todo List"),
        "updated text was missing: {after_update}"
    );

    rollback(&engine, &dir).await.unwrap();
    let after_rollback = http_get(&dir, "/");
    cleanup(&engine, &dir).await;
    assert!(
        after_rollback.contains("keep-me"),
        "todo data did not survive rollback: {after_rollback}"
    );
}

#[tokio::test]
async fn bad_update_can_keep_previous_rules() {
    let engine = engine().await;
    let dir = state_dir();
    deploy_todo(&engine, &dir, "v4").await;
    let v5 = run_test_app(&engine, &dir, &todo_dir("v5")).await.unwrap();
    assert!(
        v5.destinations
            .iter()
            .any(|dest| dest.starts_with("example.org")),
        "bad update destination was hidden: {:?}",
        v5.destinations
    );
    let events = std::fs::read_to_string(dir.join("last-test-events.jsonl")).unwrap();
    assert!(
        events.contains("example.org:443") && events.contains("\"decision\":\"simulate\""),
        "bad update test did not keep example.org local: {events}"
    );
    assert!(
        !events.contains("approved host example.org")
            && !events.contains("record mode public destination example.org"),
        "bad update test sent example.org to the internet: {events}"
    );
    let approved = approve_keep_rules(&dir, &v5.digest).unwrap();
    assert!(
        approved
            .allow
            .iter()
            .all(|dest| !dest.starts_with("example.org")),
        "keep-rules approved the unknown address: {:?}",
        approved.allow
    );
    deploy(&engine, &dir).await.unwrap();
    let page = http_get(&dir, "/");
    cleanup(&engine, &dir).await;
    assert!(
        page.contains("example.org") && page.contains("failed"),
        "bad update was not blocked: {page}"
    );
}

#[tokio::test]
async fn confirm_deploys_a_code_change_with_the_same_rules() {
    let engine = engine().await;
    let dir = state_dir();
    deploy_todo(&engine, &dir, "v0").await;
    let v1 = run_test_app(&engine, &dir, &todo_dir("v1")).await.unwrap();
    let review = review_text(&dir).unwrap();
    assert!(review.contains("Code changed: yes"), "{review}");
    assert!(review.contains("Next: vaulte confirm"), "{review}");
    let running = confirm(&engine, &dir).await.unwrap();
    let page = http_get(&dir, "/");
    cleanup(&engine, &dir).await;
    assert_eq!(running.digest, v1.digest);
    assert!(page.contains("My Todo List"), "{page}");
}
