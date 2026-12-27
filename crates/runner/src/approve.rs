use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::buildgate::require_build_files_confirmed;
use crate::engine::{Engine, EngineError};
use crate::guarded::{BoxStartOptions, GuardConfig};
use crate::https::{
    ca_cert_path, caddy_listen_port, ensure_local_cert, https_port_for, write_caddyfile,
};

pub const TEST_KEY: &str = "vaulte-test-key-not-for-production";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TestRecord {
    pub digest: String,
    pub destinations: Vec<String>,
    pub mode: String,
    pub used_test_key: bool,
    pub fake_data: bool,
    #[serde(default)]
    pub app_dir: String,
    #[serde(default)]
    pub exercised: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Approved {
    pub digest: String,
    pub allow: Vec<String>,
    pub allow_raw: Vec<String>,
    pub mode: String,
    pub rule_hash: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Running {
    pub digest: String,
    pub rule_hash: String,
    pub app: String,
    pub guard: String,
    pub internal: String,
    pub egress: String,
    pub log_dir: String,
    #[serde(default)]
    pub front: String,
    #[serde(default)]
    pub door: String,
    #[serde(default)]
    pub front_port: u16,
}

pub fn default_state_dir() -> PathBuf {
    Engine::workspace_root().join(".vaulte").join("hello")
}

pub fn state_dir_for_app(app_dir: &Path) -> PathBuf {
    let name = app_state_name(app_dir);
    Engine::workspace_root().join(".vaulte").join(name)
}

fn app_state_name(app_dir: &Path) -> String {
    let folder = app_dir
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("app");
    if folder.starts_with('v')
        && app_dir
            .parent()
            .and_then(|parent| parent.file_name())
            .and_then(|name| name.to_str())
            == Some("versions")
    {
        app_dir
            .parent()
            .and_then(|parent| parent.parent())
            .and_then(|parent| parent.file_name())
            .and_then(|name| name.to_str())
            .unwrap_or("todo")
            .to_string()
    } else {
        folder.to_string()
    }
}

pub async fn run_test(
    engine: &Engine,
    state_dir: &Path,
    variant: &str,
) -> Result<TestRecord, EngineError> {
    fs::create_dir_all(state_dir).map_err(|err| EngineError::Message(err.to_string()))?;
    require_build_files_confirmed(state_dir)?;
    crate::buildgate::consume_build_confirmation(state_dir)?;
    let dir = if variant == "v2" {
        Engine::workspace_root().join("fixtures/python-hello-outbound-v2")
    } else {
        Engine::workspace_root().join("fixtures/python-hello-outbound")
    };
    let (_tag, digest) = engine.build_m3_fixture(variant).await?;
    finish_test(engine, state_dir, digest, false, &dir).await
}

pub async fn run_test_app(
    engine: &Engine,
    state_dir: &Path,
    app_dir: &Path,
) -> Result<TestRecord, EngineError> {
    fs::create_dir_all(state_dir).map_err(|err| EngineError::Message(err.to_string()))?;
    require_build_files_confirmed(state_dir)?;
    crate::buildgate::consume_build_confirmation(state_dir)?;
    let (_tag, digest) = engine.build_python_app(app_dir).await?;
    finish_test(engine, state_dir, digest, true, app_dir).await
}

async fn finish_test(
    engine: &Engine,
    state_dir: &Path,
    digest: String,
    folder_app: bool,
    app_dir: &Path,
) -> Result<TestRecord, EngineError> {
    let test_data = state_dir.join("test-data");
    let options = if folder_app {
        BoxStartOptions {
            data_dir: Some(test_data),
            secrets_dir: None,
            front_port: None,
        }
    } else {
        BoxStartOptions::default()
    };
    let mut config = GuardConfig::record();
    if let Ok(approved) = load_approved(state_dir) {
        config.allow = approved.allow;
    }
    let boxed = engine
        .start_guarded_with_options(
            digest.clone(),
            config,
            vec![
                format!("VAULTE_TEST_KEY={TEST_KEY}"),
                "VAULTE_DATA=fake".into(),
                "VAULTE_MODE=test".into(),
            ],
            options,
        )
        .await?;
    let specs = load_test_request_specs(app_dir, folder_app)?;
    let labels = specs
        .iter()
        .map(|item| format!("{} {}", item.method, item.path))
        .collect::<Vec<_>>();
    let probe = boxed.app.python(&probe_script(&specs)).await?;
    let exercised = mark_exercised_from_probe(&labels, &probe.stderr, &probe.stdout);
    let events = boxed.events();
    boxed.cleanup().await.ok();
    if folder_app {
        if !probe.combined().contains("ok") {
            return Err(EngineError::Message(format!(
                "test app did not answer: {}",
                probe.combined()
            )));
        }
    } else if !probe.combined().contains("vaulte-hello") {
        return Err(EngineError::Message(format!(
            "test app did not answer: {}",
            probe.combined()
        )));
    }
    let destinations = destinations_from_events(&events);
    let record = TestRecord {
        digest,
        destinations,
        mode: "record".into(),
        used_test_key: true,
        fake_data: true,
        app_dir: vaulte_checks::resolve_app_dir(app_dir)
            .to_string_lossy()
            .into_owned(),
        exercised,
    };
    write_json(&state_dir.join("last-test.json"), &record)?;
    fs::write(state_dir.join("last-test-events.jsonl"), events)
        .map_err(|err| EngineError::Message(err.to_string()))?;
    Ok(record)
}

pub fn review_text(state_dir: &Path) -> Result<String, EngineError> {
    let test = load_test(state_dir)?;
    let approved = load_approved(state_dir).ok();
    let approved_set: BTreeSet<String> = approved
        .as_ref()
        .map(|item| item.allow.iter().cloned().collect())
        .unwrap_or_default();
    let mut new_destinations = Vec::new();
    let mut known = Vec::new();
    for dest in &test.destinations {
        if approved_set.contains(dest) {
            known.push(dest.clone());
        } else {
            new_destinations.push(dest.clone());
        }
    }

    let mut out = String::new();
    out.push_str("vaulte review\n\n");
    out.push_str("New outside destinations:\n");
    if new_destinations.is_empty() {
        out.push_str("- none\n");
    } else {
        for dest in &new_destinations {
            out.push_str(&format!("- {dest}\n"));
        }
    }
    out.push_str("\nAlready approved destinations:\n");
    if known.is_empty() {
        out.push_str("- none\n");
    } else {
        for dest in &known {
            out.push_str(&format!("- {dest}\n"));
        }
    }
    out.push_str(&format!("\nTested image: {}\n", test.digest));
    out.push_str("Test run: record mode, fake data, test key\n");
    out.push_str("Exercised:\n");
    if test.exercised.is_empty() {
        out.push_str("- none recorded\n");
    } else {
        for item in &test.exercised {
            out.push_str(&format!("- {item}\n"));
        }
    }
    out.push_str("Unapproved destinations were answered locally and not sent to the internet.\n");
    out.push_str("This local answer cannot simulate the real certificate, status, body, availability, or side effects of the destination.\n");
    match &approved {
        Some(approved) if approved.digest == test.digest => {
            out.push_str("Code changed: no\n");
            out.push_str("Approval: this tested image is approved\n");
        }
        Some(approved) => {
            out.push_str("Code changed: yes\n");
            out.push_str(&format!("Last approved image: {}\n", approved.digest));
            out.push_str("This new test is not approved yet.\n");
        }
        None => {
            out.push_str("Code changed: yes\n");
            out.push_str("Approval: none\n");
        }
    }
    if confirm_ready(state_dir).is_ok() {
        out.push_str("Rules: unchanged\n");
        out.push_str("Next: vaulte confirm\n");
    } else if !new_destinations.is_empty() {
        out.push_str("Rules: new destinations need a full approval\n");
    }
    out.push_str("Nothing learned is allowed until you approve it.\n");
    out.push_str(&crate::gate::check_summary(state_dir));
    out.push_str("Linux is untested. Nothing is approved for production.\n");
    Ok(out)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TestRequest {
    method: String,
    path: String,
    body: String,
    content_type: String,
}

pub fn load_test_requests(app_dir: &Path, folder_app: bool) -> Vec<String> {
    load_test_request_specs(app_dir, folder_app)
        .unwrap_or_else(|_| default_test_requests(folder_app))
        .into_iter()
        .map(|item| format!("{} {}", item.method, item.path))
        .collect()
}

fn default_test_requests(folder_app: bool) -> Vec<TestRequest> {
    if folder_app {
        vec![
            TestRequest {
                method: "GET".into(),
                path: "/health".into(),
                body: String::new(),
                content_type: String::new(),
            },
            TestRequest {
                method: "GET".into(),
                path: "/".into(),
                body: String::new(),
                content_type: String::new(),
            },
        ]
    } else {
        vec![TestRequest {
            method: "GET".into(),
            path: "/touch".into(),
            body: String::new(),
            content_type: String::new(),
        }]
    }
}

fn load_test_request_specs(
    app_dir: &Path,
    folder_app: bool,
) -> Result<Vec<TestRequest>, EngineError> {
    let mut requests = default_test_requests(folder_app);
    let path = app_dir.join("vaulte-test.json");
    if !path.is_file() {
        return Ok(requests);
    }
    let text = fs::read_to_string(&path).map_err(|err| EngineError::Message(err.to_string()))?;
    let value: serde_json::Value =
        serde_json::from_str(&text).map_err(|err| EngineError::Message(err.to_string()))?;
    let Some(items) = value.get("requests").and_then(|item| item.as_array()) else {
        return Err(EngineError::Message(
            "vaulte-test.json needs a requests list".into(),
        ));
    };
    for item in items {
        let method = item
            .get("method")
            .and_then(|value| value.as_str())
            .unwrap_or("GET")
            .to_ascii_uppercase();
        if !matches!(method.as_str(), "GET" | "POST" | "PUT" | "PATCH" | "DELETE") {
            return Err(EngineError::Message(format!(
                "vaulte-test.json method {method} is not allowed"
            )));
        }
        let path = item
            .get("path")
            .and_then(|value| value.as_str())
            .unwrap_or("")
            .to_string();
        if !safe_test_path(&path) {
            return Err(EngineError::Message(format!(
                "vaulte-test.json path {path} is not a simple local path"
            )));
        }
        let body = item
            .get("body")
            .and_then(|value| value.as_str())
            .unwrap_or("")
            .to_string();
        if body.len() > 8_192 {
            return Err(EngineError::Message(
                "vaulte-test.json body is too large".into(),
            ));
        }
        let content_type = item
            .get("content_type")
            .and_then(|value| value.as_str())
            .unwrap_or(if body.is_empty() {
                ""
            } else {
                "application/x-www-form-urlencoded"
            })
            .to_string();
        if content_type.contains('\n') || content_type.contains('\r') {
            return Err(EngineError::Message(
                "vaulte-test.json content_type is not allowed".into(),
            ));
        }
        let request = TestRequest {
            method,
            path,
            body,
            content_type,
        };
        if !requests
            .iter()
            .any(|existing| existing.method == request.method && existing.path == request.path)
        {
            requests.push(request);
        }
    }
    Ok(requests)
}

fn safe_test_path(path: &str) -> bool {
    path.starts_with('/')
        && path.len() <= 200
        && !path.contains("..")
        && path.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'/' | b'-' | b'_' | b'.' | b'~' | b'?' | b'=' | b'&' | b'%' | b':'
                )
        })
}

pub fn mark_exercised_from_probe(
    requests: &[String],
    probe_stderr: &str,
    _probe_stdout: &str,
) -> Vec<String> {
    mark_exercised(requests, probe_stderr)
}

pub fn mark_exercised(requests: &[String], probe_stderr: &str) -> Vec<String> {
    requests
        .iter()
        .map(|label| {
            let prefix = format!("RESULT vaulte-probe {label} ");
            let status = probe_stderr.lines().find_map(|line| {
                line.strip_prefix(&prefix)
                    .and_then(|rest| rest.split_whitespace().next())
                    .and_then(|code| code.parse::<u16>().ok())
            });
            match status {
                Some(code) if (200..400).contains(&code) => format!("{label} passed"),
                _ => format!("{label} failed"),
            }
        })
        .collect()
}

fn probe_script(requests: &[TestRequest]) -> String {
    let mut out = String::from("import sys\nimport urllib.request\nimport urllib.error\n");
    for request in requests {
        let data = if request.body.is_empty() {
            "None".into()
        } else {
            let encoded = serde_json::to_string(&request.body).unwrap_or_else(|_| "\"\"".into());
            format!("{encoded}.encode()")
        };
        out.push_str(&format!(
            "req = urllib.request.Request('http://127.0.0.1:8080{}', data={}, method={:?})\n",
            request.path, data, request.method
        ));
        if !request.content_type.is_empty() {
            out.push_str(&format!(
                "req.add_header('Content-Type', {:?})\n",
                request.content_type
            ));
        }
        out.push_str(&format!(
            "print('EXERCISED {} {}')\n",
            request.method, request.path
        ));
        let label = format!("{} {}", request.method, request.path);
        out.push_str(&format!(
            "try:\n    resp = urllib.request.urlopen(req, timeout=20)\n    print('RESULT vaulte-probe {label} {{}}'.format(resp.status), file=sys.stderr)\n    print(resp.read().decode())\nexcept urllib.error.HTTPError as err:\n    print('RESULT vaulte-probe {label} {{}}'.format(err.code), file=sys.stderr)\n    print(err.read().decode())\nexcept Exception as err:\n    print('RESULT vaulte-probe {label} 0', file=sys.stderr)\n    print(err)\n",
        ));
    }
    out
}

pub fn confirm_ready(state_dir: &Path) -> Result<TestRecord, EngineError> {
    let test = load_test(state_dir)?;
    if test.mode != "record" || !test.used_test_key || !test.fake_data {
        return Err(EngineError::Message(
            "confirm requires a record-mode test with fake data and a test key".into(),
        ));
    }
    let approved = load_approved(state_dir)?;
    if approved.digest == test.digest {
        return Err(EngineError::Message(
            "the tested image is already approved".into(),
        ));
    }
    let approved_set: BTreeSet<String> = approved.allow.iter().cloned().collect();
    let new_destinations: Vec<String> = test
        .destinations
        .iter()
        .filter(|dest| !approved_set.contains(*dest))
        .cloned()
        .collect();
    if !new_destinations.is_empty() {
        return Err(EngineError::Message(format!(
            "confirm is only for updates with no new destinations; new: {}",
            new_destinations.join(", ")
        )));
    }
    Ok(test)
}

pub fn approve_confirm(state_dir: &Path) -> Result<Approved, EngineError> {
    let test = confirm_ready(state_dir)?;
    approve_keep_rules(state_dir, &test.digest)
}

pub async fn confirm(engine: &Engine, state_dir: &Path) -> Result<Running, EngineError> {
    approve_confirm(state_dir)?;
    deploy(engine, state_dir).await
}

pub fn approve_learned(state_dir: &Path, digest: &str) -> Result<Approved, EngineError> {
    let test = require_matching_test(state_dir, digest)?;
    save_approval(state_dir, test.digest, test.destinations)
}

pub fn approve_keep_rules(state_dir: &Path, digest: &str) -> Result<Approved, EngineError> {
    let test = require_matching_test(state_dir, digest)?;
    let current = load_approved(state_dir)?;
    save_approval(state_dir, test.digest, current.allow)
}

fn require_matching_test(state_dir: &Path, digest: &str) -> Result<TestRecord, EngineError> {
    let test = load_test(state_dir)?;
    if test.digest != digest {
        return Err(EngineError::Message(
            "approval digest does not match the tested image".into(),
        ));
    }
    if test.mode != "record" || !test.used_test_key || !test.fake_data {
        return Err(EngineError::Message(
            "approval requires a record-mode test with fake data and a test key".into(),
        ));
    }
    Ok(test)
}

fn save_approval(
    state_dir: &Path,
    digest: String,
    allow: Vec<String>,
) -> Result<Approved, EngineError> {
    if let Ok(current) = load_approved(state_dir) {
        write_json(&state_dir.join("previous-approved.json"), &current)?;
    }
    let approved = Approved {
        digest,
        allow,
        allow_raw: Vec::new(),
        mode: "enforce".into(),
        rule_hash: String::new(),
    };
    let approved = Approved {
        rule_hash: rule_hash(&approved),
        ..approved
    };
    write_json(&state_dir.join("approved.json"), &approved)?;
    crate::memory::record_box_approval(
        state_dir,
        &approved.digest,
        &approved.allow,
        &approved.rule_hash,
    )?;
    Ok(approved)
}

pub async fn deploy(engine: &Engine, state_dir: &Path) -> Result<Running, EngineError> {
    let approved = load_approved(state_dir)?;
    if let Ok(test) = load_test(state_dir)
        && test.digest != approved.digest
    {
        return Err(EngineError::Message(
            "the latest test is not approved; the running version stays as it is".into(),
        ));
    }
    deploy_approved(engine, state_dir, &approved).await
}

pub async fn deploy_approved(
    engine: &Engine,
    state_dir: &Path,
    approved: &Approved,
) -> Result<Running, EngineError> {
    deploy_approved_inner(engine, state_dir, approved, true).await
}

async fn deploy_approved_inner(
    engine: &Engine,
    state_dir: &Path,
    approved: &Approved,
    recover: bool,
) -> Result<Running, EngineError> {
    if approved.mode != "enforce" {
        return Err(EngineError::Message(
            "production deploy refuses record mode".into(),
        ));
    }
    let present = engine.image_id(&approved.digest).await;
    if present.is_err() {
        return Err(EngineError::Message(
            "approved image digest is missing; the running version stays as it is".into(),
        ));
    }
    crate::gate::require_gate(state_dir, &approved.digest)?;

    let old = load_running(state_dir).ok();
    let data_dir = state_dir.join("data");
    let started = engine
        .start_guarded_with_options(
            approved.digest.clone(),
            GuardConfig::enforce(approved.allow.clone()),
            vec!["VAULTE_MODE=production".into(), "VAULTE_DATA=fake".into()],
            BoxStartOptions {
                data_dir: Some(data_dir),
                secrets_dir: crate::secrets::inject_runtime_secrets(state_dir)?,
                front_port: None,
            },
        )
        .await;

    let mut boxed = match started {
        Ok(boxed) => boxed,
        Err(err) => {
            crate::secrets::wipe_runtime_secrets(state_dir);
            return Err(EngineError::Message(format!(
                "deploy failed and the old version was kept: {err}"
            )));
        }
    };

    let running_digest = engine.container_image_id(boxed.app.name()).await?;
    if running_digest != approved.digest {
        boxed.cleanup().await.ok();
        return Err(EngineError::Message(
            "started image digest did not match the approval; the old version was kept".into(),
        ));
    }

    if let Some(old) = &old {
        stop_running(engine, old).await;
        write_json(&state_dir.join("previous-running.json"), old)?;
    }

    if let Err(err) = attach_https(engine, state_dir, &mut boxed).await {
        boxed.cleanup().await.ok();
        crate::secrets::wipe_runtime_secrets(state_dir);
        if recover
            && let Ok(previous) = read_json::<Approved>(&state_dir.join("previous-approved.json"))
        {
            let _ = write_json(&state_dir.join("approved.json"), &previous);
            let _ = Box::pin(deploy_approved_inner(engine, state_dir, &previous, false)).await;
        }
        return Err(EngineError::Message(format!(
            "the localhost HTTPS door failed; the previous version was restored if it existed: {err}"
        )));
    }

    let running = Running {
        digest: approved.digest.clone(),
        rule_hash: approved.rule_hash.clone(),
        app: boxed.app.name().to_string(),
        guard: boxed.guard.clone(),
        internal: boxed.internal.clone(),
        egress: boxed.egress.clone(),
        log_dir: boxed.log_dir.to_string_lossy().into_owned(),
        front: boxed.front.clone().unwrap_or_default(),
        door: boxed.door.clone().unwrap_or_default(),
        front_port: boxed.front_port.unwrap_or(0),
    };
    write_json(&state_dir.join("running.json"), &running)?;
    std::mem::forget(boxed.app);
    Ok(running)
}

async fn attach_https(
    engine: &Engine,
    state_dir: &Path,
    boxed: &mut crate::guarded::GuardedBox,
) -> Result<(), EngineError> {
    let door = engine
        .create_network(crate::profile::NetworkKind::Bridge)
        .await?;
    let app_ip = engine
        .container_ip(boxed.app.name(), Some(&boxed.internal))
        .await?;
    let tls_dir = ensure_local_cert(state_dir)?;
    write_caddyfile(state_dir, &app_ip)?;
    let host_port = https_port_for(state_dir)?;
    let proxy = engine
        .start_caddy(
            &door,
            &boxed.internal,
            &tls_dir,
            host_port,
            caddy_listen_port(),
        )
        .await?;
    boxed.front = Some(proxy);
    boxed.door = Some(door);
    boxed.front_port = Some(host_port);
    wait_https(state_dir, host_port).await
}

async fn wait_https(state_dir: &Path, port: u16) -> Result<(), EngineError> {
    let ca = ca_cert_path(state_dir);
    for _ in 0..50 {
        if https_ready(&ca, port) {
            return Ok(());
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    Err(EngineError::Message(format!(
        "Caddy did not serve the app on https://127.0.0.1:{port}"
    )))
}

fn https_ready(ca: &Path, port: u16) -> bool {
    let url = format!("https://127.0.0.1:{port}/");
    let output = std::process::Command::new("curl")
        .args([
            "-fsS",
            "--max-time",
            "3",
            "--cacert",
            ca.to_str().unwrap_or(""),
            &url,
        ])
        .output();
    matches!(output, Ok(out) if out.status.success())
}

pub async fn rollback(engine: &Engine, state_dir: &Path) -> Result<Running, EngineError> {
    let current = load_approved(state_dir).ok();
    let previous: Approved = read_json(&state_dir.join("previous-approved.json"))?;
    // Keep the current approval until the previous image is present and the gate allows it.
    if engine.image_id(&previous.digest).await.is_err() {
        return Err(EngineError::Message(
            "approved image digest is missing; the running version stays as it is".into(),
        ));
    }
    crate::gate::require_gate(state_dir, &previous.digest)?;
    write_json(&state_dir.join("approved.json"), &previous)?;
    match deploy_approved_inner(engine, state_dir, &previous, false).await {
        Ok(running) => Ok(running),
        Err(err) => {
            if let Some(current) = current {
                let _ = write_json(&state_dir.join("approved.json"), &current);
            }
            Err(err)
        }
    }
}

pub fn load_test(state_dir: &Path) -> Result<TestRecord, EngineError> {
    read_json(&state_dir.join("last-test.json"))
}

pub fn load_approved(state_dir: &Path) -> Result<Approved, EngineError> {
    read_json(&state_dir.join("approved.json"))
}

pub fn load_running(state_dir: &Path) -> Result<Running, EngineError> {
    read_json(&state_dir.join("running.json"))
}

pub async fn stop_running(engine: &Engine, running: &Running) {
    let _ = engine.remove_container(&running.app).await;
    let _ = engine.remove_container(&running.guard).await;
    if !running.front.is_empty() {
        let _ = engine.remove_container(&running.front).await;
    }
    let _ = engine.remove_network(&running.internal).await;
    let _ = engine.remove_network(&running.egress).await;
    if !running.door.is_empty() {
        let _ = engine.remove_network(&running.door).await;
    }
}

fn destinations_from_events(events: &str) -> Vec<String> {
    let mut dests = BTreeSet::new();
    for line in events.lines() {
        let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let kind = value.get("kind").and_then(|v| v.as_str()).unwrap_or("");
        let dest = value.get("dest").and_then(|v| v.as_str()).unwrap_or("");
        if dest.is_empty() || dest == "guard" || kind == "lifecycle" {
            continue;
        }
        if kind == "http" {
            dests.insert(dest.to_string());
        } else if kind == "dns" {
            dests.insert(format!("{dest}:80"));
        }
    }
    dests.into_iter().collect()
}

fn rule_hash(approved: &Approved) -> String {
    let payload = format!(
        "{}|{}|{}|{}",
        approved.digest,
        approved.mode,
        approved.allow.join(","),
        approved.allow_raw.join(",")
    );
    format!("{:x}", Sha256::digest(payload.as_bytes()))
}

fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), EngineError> {
    let text =
        serde_json::to_string_pretty(value).map_err(|err| EngineError::Message(err.to_string()))?;
    fs::write(path, text).map_err(|err| EngineError::Message(err.to_string()))
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T, EngineError> {
    let text = fs::read_to_string(path)
        .map_err(|err| EngineError::Message(format!("missing {}: {err}", path.display())))?;
    serde_json::from_str(&text).map_err(|err| EngineError::Message(err.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_state() -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vaulte-review-{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn review_says_what_the_test_exercised() {
        let dir = temp_state();
        fs::write(
            dir.join("last-test.json"),
            r#"{"digest":"sha256:abc","destinations":[],"mode":"record","used_test_key":true,"fake_data":true,"app_dir":"/tmp/app","exercised":["GET /health","POST /save"]}"#,
        )
        .unwrap();
        let text = review_text(&dir).unwrap();
        assert!(text.contains("Exercised:"), "{text}");
        assert!(text.contains("GET /health"), "{text}");
        assert!(text.contains("POST /save"), "{text}");
    }

    #[test]
    fn app_can_define_test_requests() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let app = std::env::temp_dir().join(format!("vaulte-requests-{nanos}"));
        fs::create_dir_all(&app).unwrap();
        fs::write(
            app.join("vaulte-test.json"),
            r#"{"requests":[{"method":"GET","path":"/health"},{"method":"POST","path":"/save","body":"title=fake"}]}"#,
        )
        .unwrap();
        let requests = load_test_requests(&app, true);
        assert!(
            requests.iter().any(|item| item == "POST /save"),
            "{requests:?}"
        );
    }

    #[test]
    fn review_marks_each_request_passed_or_failed() {
        let dir = temp_state();
        fs::write(
            dir.join("last-test.json"),
            r#"{"digest":"sha256:abc","destinations":[],"mode":"record","used_test_key":true,"fake_data":true,"app_dir":"/tmp/app","exercised":["GET /health passed","POST /save failed"]}"#,
        )
        .unwrap();
        let text = review_text(&dir).unwrap();
        assert!(text.contains("GET /health passed"), "{text}");
        assert!(text.contains("POST /save failed"), "{text}");
        let marked = mark_exercised(
            &["GET /health".into(), "POST /save".into()],
            "RESULT vaulte-probe GET /health 200\nRESULT vaulte-probe POST /save 500\n",
        );
        assert_eq!(
            marked,
            vec![
                "GET /health passed".to_string(),
                "POST /save failed".to_string()
            ]
        );
    }

    #[test]
    fn app_output_cannot_fake_a_passed_request() {
        let marked = mark_exercised(
            &["GET /health".into()],
            "not ready\nRESULT GET /health 200\n",
        );
        assert_eq!(marked, vec!["GET /health failed".to_string()]);
        let trusted = mark_exercised_from_probe(
            &["GET /health".into()],
            "RESULT vaulte-probe GET /health 500\n",
            "app says RESULT GET /health 200\n",
        );
        assert_eq!(trusted, vec!["GET /health failed".to_string()]);
    }
}
