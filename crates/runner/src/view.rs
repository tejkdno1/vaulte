use std::fs;
use std::path::Path;
use std::process::Command;

use crate::approve::{Running, load_approved, load_running, load_test};
use crate::gate::check_summary;
use crate::https::{HTTPS_HOST_PORT, ca_cert_path, https_port_for};

/// True only when Docker reports that named container as running.
pub fn container_is_running(name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    let output = Command::new("docker")
        .args(["inspect", "-f", "{{.State.Running}}", name])
        .output();
    matches!(output, Ok(out) if String::from_utf8_lossy(&out.stdout).trim() == "true")
}

/// The recorded deploy, but only after a live Docker check.
pub fn live_running(state_dir: &Path) -> Option<Running> {
    let running = load_running(state_dir).ok()?;
    if container_is_running(&running.app) {
        Some(running)
    } else {
        None
    }
}

/// Drop a running record when the app container is not actually running.
pub fn clear_stale_running(state_dir: &Path) {
    if load_running(state_dir).is_ok() && live_running(state_dir).is_none() {
        drop_running_record(state_dir);
        crate::secrets::wipe_runtime_secrets(state_dir);
    }
}

/// Remove the running record after a stop, or when the recorded app is gone.
pub fn drop_running_record(state_dir: &Path) {
    let _ = fs::remove_file(state_dir.join("running.json"));
}

pub fn status_text(state_dir: &Path) -> String {
    clear_stale_running(state_dir);
    let mut out = String::new();
    if let Ok(approved) = load_approved(state_dir) {
        out.push_str(&format!("Approved: {}\n", approved.digest));
        out.push_str(&format!("Rules: {}\n", approved.allow.join(", ")));
    } else {
        out.push_str("Approved: none\n");
    }
    if let Some(running) = live_running(state_dir) {
        out.push_str(&format!("Running: {}\n", running.digest));
        let port = if running.front_port == 0 {
            https_port_for(state_dir).unwrap_or(HTTPS_HOST_PORT)
        } else {
            running.front_port
        };
        out.push_str(&format!("Open https://127.0.0.1:{port}\n"));
        out.push_str(&format!(
            "Local test certificate: {}\n",
            ca_cert_path(state_dir).display()
        ));
        out.push_str("Browsers will warn until you trust that local CA. curl can use --cacert.\n");
        out.push_str("This is not a public certificate. A real domain is still needed for that.\n");
    } else {
        out.push_str("Running: none\n");
    }
    out.push_str(&check_summary(state_dir));
    out.push_str("Linux is untested. Nothing is approved for production.\n");
    out
}

pub fn traffic_text(state_dir: &Path) -> String {
    let mut out = String::new();
    out.push_str("vaulte traffic\n\n");
    out.push_str("Test run:\n");
    append_events(
        &mut out,
        &state_dir.join("last-test-events.jsonl"),
        "no test traffic recorded",
    );
    out.push_str("\nRunning app:\n");
    match live_running(state_dir) {
        Some(running) if !running.log_dir.is_empty() => {
            append_events(
                &mut out,
                &Path::new(&running.log_dir).join("events.jsonl"),
                "no running traffic recorded",
            );
        }
        _ => out.push_str("- no running traffic recorded\n"),
    }
    if let Ok(test) = load_test(state_dir) {
        out.push_str(&format!("\nLast tested image: {}\n", test.digest));
    }
    out.push_str(
        "Blocked attempts stay blocked. Nothing learned is allowed until you approve it.\n",
    );
    out.push_str("Linux is untested. Nothing is approved for production.\n");
    out
}

fn append_events(out: &mut String, path: &Path, empty: &str) {
    let text = fs::read_to_string(path).unwrap_or_default();
    let mut any = false;
    for line in text.lines() {
        let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        any = true;
        let decision = value
            .get("decision")
            .and_then(|item| item.as_str())
            .unwrap_or("unknown");
        let kind = value
            .get("kind")
            .and_then(|item| item.as_str())
            .unwrap_or("event");
        let dest = value
            .get("dest")
            .and_then(|item| item.as_str())
            .unwrap_or("");
        let reason = value
            .get("reason")
            .and_then(|item| item.as_str())
            .unwrap_or("");
        let label = if decision == "block" {
            "BLOCK"
        } else {
            decision
        };
        out.push_str(&format!("- {label} {kind} {dest}: {reason}\n"));
    }
    if !any {
        out.push_str(&format!("- {empty}\n"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_state() -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vaulte-running-{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_running(dir: &Path, app: &str, digest: &str) {
        fs::write(
            dir.join("running.json"),
            format!(
                r#"{{
                "digest":"{digest}",
                "rule_hash":"x",
                "app":"{app}",
                "guard":"vaulte-guard-does-not-exist",
                "internal":"vaulte-iso-missing",
                "egress":"vaulte-bridge-missing",
                "log_dir":"/tmp/missing-logs",
                "front":"",
                "door":"",
                "front_port":0
            }}"#
            ),
        )
        .unwrap();
        fs::write(
            dir.join("approved.json"),
            format!(
                r#"{{"digest":"{digest}","allow":["example.com:443"],"allow_raw":[],"mode":"enforce","rule_hash":"x"}}"#
            ),
        )
        .unwrap();
    }

    fn write_stale_running(dir: &Path) {
        write_running(dir, "vaulte-box-does-not-exist", "sha256:deadbeef");
    }

    struct LiveBox {
        name: String,
    }

    impl Drop for LiveBox {
        fn drop(&mut self) {
            let _ = Command::new("docker")
                .args(["rm", "-f", &self.name])
                .output();
        }
    }

    fn start_live_box() -> LiveBox {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let name = format!("vaulte-box-live-check-{nanos}");
        let output = Command::new("docker")
            .args([
                "run",
                "-d",
                "--name",
                &name,
                "--entrypoint",
                "sleep",
                "python:3.13-slim-trixie",
                "120",
            ])
            .output()
            .expect("docker run for live check");
        assert!(
            output.status.success(),
            "could not start a live container for the running check: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        LiveBox { name }
    }

    #[test]
    fn status_says_running_only_after_a_live_check() {
        let dir = temp_state();
        write_stale_running(&dir);
        assert!(
            load_running(&dir).is_ok(),
            "fixture must start with a running record"
        );
        assert!(
            live_running(&dir).is_none(),
            "a missing container is not live"
        );
        let text = status_text(&dir);
        let record_gone = !dir.join("running.json").exists();
        let _ = fs::remove_dir_all(&dir);
        assert!(
            text.contains("Running: none"),
            "stale record must not be reported as running:\n{text}"
        );
        assert!(
            !text.contains("Running: sha256:deadbeef"),
            "stale digest must not be shown as running:\n{text}"
        );
        assert!(record_gone, "stale running.json must be removed");
    }

    #[test]
    fn traffic_does_not_treat_a_stale_record_as_running() {
        let dir = temp_state();
        write_stale_running(&dir);
        let text = traffic_text(&dir);
        let _ = fs::remove_dir_all(&dir);
        assert!(text.contains("no running traffic recorded"), "{text}");
        assert!(!text.contains("Running: sha256:deadbeef"), "{text}");
    }

    #[test]
    fn status_says_running_when_docker_reports_the_app_live() {
        let live = start_live_box();
        let dir = temp_state();
        write_running(&dir, &live.name, "sha256:livecheck");
        assert!(
            live_running(&dir).is_some(),
            "live container must count as running"
        );
        let text = status_text(&dir);
        let record_kept = dir.join("running.json").exists();
        drop(live);
        let _ = fs::remove_dir_all(&dir);
        assert!(
            text.contains("Running: sha256:livecheck"),
            "live container must be reported as running:\n{text}"
        );
        assert!(record_kept, "a live running record must stay");
    }
}
