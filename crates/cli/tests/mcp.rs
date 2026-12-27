use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use vaulte::mcp::handle_request;

fn temp_dir() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("vaulte-mcp-{nanos}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn setup() -> (PathBuf, PathBuf) {
    let root = temp_dir();
    let app = root.join("app");
    let state = root.join(".vaulte").join("todo");
    fs::create_dir_all(&app).unwrap();
    fs::create_dir_all(&state).unwrap();
    fs::write(app.join("main.py"), "print('hello')\n").unwrap();
    fs::write(app.join(".env"), "SECRET=hide-me\n").unwrap();
    fs::write(app.join("notes.txt"), "token sk-abcdefghijkl\n").unwrap();
    fs::write(
        state.join("approved.json"),
        r#"{"digest":"sha256:abc","allow":["example.com:443"],"allow_raw":[],"mode":"enforce","rule_hash":"x"}"#,
    )
    .unwrap();
    fs::write(
        state.join("last-test.json"),
        format!(
            r#"{{"digest":"sha256:abc","destinations":["example.com:443"],"mode":"record","used_test_key":true,"fake_data":true,"app_dir":"{}"}}"#,
            app.display()
        ),
    )
    .unwrap();
    (state, app)
}

fn call(state: &Path, name: &str, arguments: Value) -> Value {
    handle_request(
        state,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": name, "arguments": arguments }
        }),
    )
    .unwrap()
}

fn text(response: &Value) -> String {
    response["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .to_string()
}

#[test]
fn initialize_and_list_tools() {
    let (state, _) = setup();
    let init = handle_request(
        &state,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": { "name": "test", "version": "0" } }
        }),
    )
    .unwrap();
    assert_eq!(init["result"]["serverInfo"]["name"], "vaulte");
    let listed = handle_request(
        &state,
        &json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
    )
    .unwrap();
    let names: Vec<_> = listed["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap().to_string())
        .collect();
    assert!(names.contains(&"vaulte_write_file".into()));
    assert!(names.contains(&"vaulte_status".into()));
    assert!(
        !names
            .iter()
            .any(|name| name.contains("approve") || name.contains("deploy"))
    );
}

#[test]
fn notifications_have_no_reply() {
    let (state, _) = setup();
    assert!(
        handle_request(
            &state,
            &json!({ "jsonrpc": "2.0", "method": "notifications/initialized" })
        )
        .is_none()
    );
}

#[test]
fn list_status_and_files() {
    let (state, _) = setup();
    let boxes = text(&call(&state, "vaulte_list_boxes", json!({})));
    assert!(boxes.contains("todo"));
    let status = text(&call(&state, "vaulte_status", json!({ "box": "todo" })));
    assert!(status.contains("sha256:abc"));
    assert!(status.contains("example.com:443"));
    let files = text(&call(&state, "vaulte_list_files", json!({ "box": "todo" })));
    assert!(files.contains("main.py"));
    assert!(!files.contains(".env"));
}

#[test]
fn read_redacts_and_write_stays_in_app() {
    let (state, app) = setup();
    let notes = text(&call(
        &state,
        "vaulte_read_file",
        json!({ "box": "todo", "path": "notes.txt" }),
    ));
    assert!(notes.contains("[redacted]"));
    assert!(!notes.contains("sk-abcdefghijkl"));
    let wrote = text(&call(
        &state,
        "vaulte_write_file",
        json!({ "box": "todo", "path": "main.py", "content": "print('changed')\n" }),
    ));
    assert!(wrote.contains("did not approve or deploy"));
    assert_eq!(
        fs::read_to_string(app.join("main.py")).unwrap(),
        "print('changed')\n"
    );
}

#[test]
fn refuses_secrets_escape_and_owner_actions() {
    let (state, app) = setup();
    let env = call(
        &state,
        "vaulte_read_file",
        json!({ "box": "todo", "path": ".env" }),
    );
    assert_eq!(env["result"]["isError"], true);
    let escape = call(
        &state,
        "vaulte_write_file",
        json!({ "box": "todo", "path": "../outside.py", "content": "nope" }),
    );
    assert_eq!(escape["result"]["isError"], true);
    assert!(!app.parent().unwrap().join("outside.py").exists());
    let approve = call(&state, "vaulte_approve", json!({ "box": "todo" }));
    assert_eq!(approve["result"]["isError"], true);
    assert!(text(&approve).contains("cannot confirm") || text(&approve).contains("cannot approve"));
    let confirm = call(
        &state,
        "vaulte_approve_link",
        json!({ "from": "todo", "to": "todo", "port": 8080 }),
    );
    assert_eq!(confirm["result"]["isError"], true);
    assert!(text(&confirm).contains("cannot confirm"));
}

#[test]
fn write_never_follows_a_dangling_symlink() {
    let (state, app) = setup();
    let outside = app.parent().unwrap().join("outside-created.txt");
    let _ = fs::remove_file(&outside);
    std::os::unix::fs::symlink(&outside, app.join("escape.txt")).unwrap();
    let wrote = call(
        &state,
        "vaulte_write_file",
        json!({ "box": "todo", "path": "escape.txt", "content": "escaped\n" }),
    );
    assert_eq!(wrote["result"]["isError"], true, "{}", text(&wrote));
    assert!(
        !outside.exists(),
        "MCP write followed a dangling symlink and created {}",
        outside.display()
    );
}

#[test]
fn agent_dockerfile_edit_must_be_confirmed_before_build() {
    let (state, app) = setup();
    fs::write(app.join("Dockerfile"), "FROM scratch\n").unwrap();
    let wrote = text(&call(
        &state,
        "vaulte_write_file",
        json!({
            "box": "todo",
            "path": "Dockerfile",
            "content": "FROM scratch\nRUN echo pwned\n"
        }),
    ));
    assert!(wrote.contains("did not approve or deploy"), "{wrote}");
    let err = vaulte_runner::require_build_files_confirmed(&state)
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("confirm") || err.contains("Dockerfile"),
        "{err}"
    );
    let shown = vaulte_runner::pending_build_text(&state).unwrap();
    assert!(shown.contains("Dockerfile"), "{shown}");
    let code = shown
        .lines()
        .find_map(|line| line.strip_prefix("Confirm code: "))
        .unwrap()
        .trim();
    vaulte_runner::confirm_build_files(&state, code).unwrap();
    vaulte_runner::require_build_files_confirmed(&state).unwrap();
}

#[test]
fn any_agent_file_change_must_be_confirmed_before_build() {
    let (state, _) = setup();
    let wrote = text(&call(
        &state,
        "vaulte_write_file",
        json!({
            "box": "todo",
            "path": "main.py",
            "content": "print('changed')\n"
        }),
    ));
    assert!(wrote.contains("did not approve or deploy"), "{wrote}");
    let err = vaulte_runner::require_build_files_confirmed(&state)
        .unwrap_err()
        .to_string();
    assert!(err.contains("confirm"), "{err}");
    let shown = vaulte_runner::pending_build_text(&state).unwrap();
    assert!(shown.contains("main.py"), "{shown}");
    assert!(shown.contains("print('changed')"), "{shown}");
}
