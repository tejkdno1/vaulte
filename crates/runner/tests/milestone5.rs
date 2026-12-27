use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use vaulte_runner::{
    Engine, Severity, add_override, approve_learned, deploy, load_check, load_running,
    run_check_for_test, run_test, run_test_app, stop_running,
};

fn nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos()
}

fn state_dir() -> PathBuf {
    Engine::workspace_root()
        .join("target")
        .join("m5-state")
        .join(format!("{}", nanos()))
}

fn copy_todo(name: &str) -> PathBuf {
    let dest = Engine::workspace_root()
        .join("target")
        .join("m5-apps")
        .join(format!("{name}-{}", nanos()));
    fs::create_dir_all(dest.join("templates")).unwrap();
    let src = Engine::workspace_root().join("examples/todo/versions/v0");
    fs::copy(src.join("Dockerfile"), dest.join("Dockerfile")).unwrap();
    fs::copy(src.join("requirements.txt"), dest.join("requirements.txt")).unwrap();
    fs::copy(src.join("app.py"), dest.join("app.py")).unwrap();
    fs::copy(
        src.join("templates/index.html"),
        dest.join("templates/index.html"),
    )
    .unwrap();
    dest
}

async fn engine() -> Engine {
    let engine = Engine::connect().unwrap();
    engine.ping().await.unwrap();
    engine.fixture_guard_images().await.unwrap();
    engine.fixture_front_image().await.unwrap();
    engine
}

async fn cleanup(engine: &Engine, dir: &Path) {
    if let Ok(running) = load_running(dir) {
        stop_running(engine, &running).await;
    }
}

fn serious_id(dir: &Path) -> String {
    load_check(dir)
        .unwrap()
        .findings
        .into_iter()
        .find(|item| item.severity == Severity::Serious)
        .map(|item| item.id)
        .expect("expected a serious finding")
}

#[tokio::test]
async fn c1_secret_file_blocks_deploy() {
    let engine = engine().await;
    let dir = state_dir();
    let app = copy_todo("secret");
    fs::write(app.join(".env"), "TOKEN=not-a-real-secret\n").unwrap();
    let test = run_test_app(&engine, &dir, &app).await.unwrap();
    run_check_for_test(&dir, &test, None, None).unwrap();
    approve_learned(&dir, &test.digest).unwrap();
    let err = deploy(&engine, &dir).await.unwrap_err().to_string();
    assert!(
        err.contains("check gate") || err.contains("secret"),
        "secret deploy was not blocked: {err}"
    );
}

#[tokio::test]
async fn c1_control_app_without_secret_can_deploy() {
    let engine = engine().await;
    let dir = state_dir();
    let test = run_test(&engine, &dir, "v1").await.unwrap();
    run_check_for_test(&dir, &test, None, None).unwrap();
    approve_learned(&dir, &test.digest).unwrap();
    let running = deploy(&engine, &dir).await.unwrap();
    cleanup(&engine, &dir).await;
    assert_eq!(running.digest, test.digest);
}

#[tokio::test]
async fn c3_public_database_blocks_deploy() {
    let engine = engine().await;
    let dir = state_dir();
    let app = copy_todo("db");
    fs::write(
        app.join("docker-compose.yml"),
        "services:\n  db:\n    image: postgres:16\n    ports:\n      - \"5432:5432\"\n",
    )
    .unwrap();
    let test = run_test_app(&engine, &dir, &app).await.unwrap();
    run_check_for_test(&dir, &test, None, None).unwrap();
    approve_learned(&dir, &test.digest).unwrap();
    let err = deploy(&engine, &dir).await.unwrap_err().to_string();
    assert!(
        err.contains("public-db") || err.contains("check gate"),
        "public database was not blocked: {err}"
    );
}

#[tokio::test]
async fn c3_control_localhost_database_port_can_deploy() {
    let engine = engine().await;
    let dir = state_dir();
    let app = copy_todo("db-local");
    fs::write(
        app.join("docker-compose.yml"),
        "services:\n  db:\n    image: postgres:16\n    ports:\n      - \"127.0.0.1:5432:5432\"\n",
    )
    .unwrap();
    let test = run_test_app(&engine, &dir, &app).await.unwrap();
    run_check_for_test(&dir, &test, None, None).unwrap();
    approve_learned(&dir, &test.digest).unwrap();
    let running = deploy(&engine, &dir).await.unwrap();
    cleanup(&engine, &dir).await;
    assert_eq!(running.digest, test.digest);
}

#[tokio::test]
async fn c4_check_that_cannot_run_blocks_deploy() {
    let engine = engine().await;
    let dir = state_dir();
    let test = run_test(&engine, &dir, "v1").await.unwrap();
    let report = run_check_for_test(
        &dir,
        &test,
        Some("vaulte-missing-trivy:local"),
        Some("vaulte-missing-semgrep:local"),
    )
    .unwrap();
    assert!(!report.failed_to_run.is_empty());
    approve_learned(&dir, &test.digest).unwrap();
    let err = deploy(&engine, &dir).await.unwrap_err().to_string();
    assert!(
        err.contains("could not run") || err.contains("check gate"),
        "failed check was treated as a pass: {err}"
    );
}

#[tokio::test]
async fn c4_control_working_checks_allow_deploy() {
    let engine = engine().await;
    let dir = state_dir();
    let test = run_test(&engine, &dir, "v1").await.unwrap();
    let report = run_check_for_test(&dir, &test, None, None).unwrap();
    assert!(
        report.failed_to_run.is_empty(),
        "{:?}",
        report.failed_to_run
    );
    approve_learned(&dir, &test.digest).unwrap();
    let running = deploy(&engine, &dir).await.unwrap();
    cleanup(&engine, &dir).await;
    assert_eq!(running.digest, test.digest);
}

#[tokio::test]
async fn c5_override_without_confirm_or_reason_fails() {
    let engine = engine().await;
    let dir = state_dir();
    let app = copy_todo("override-refuse");
    fs::write(app.join(".env"), "TOKEN=not-a-real-secret\n").unwrap();
    let test = run_test_app(&engine, &dir, &app).await.unwrap();
    run_check_for_test(&dir, &test, None, None).unwrap();
    let finding = serious_id(&dir);
    let no_confirm = add_override(&dir, &finding, "needed for a test", "2026-12-27", false)
        .unwrap_err()
        .to_string();
    let no_reason = add_override(&dir, &finding, "  ", "2026-12-27", true)
        .unwrap_err()
        .to_string();
    assert!(no_confirm.contains("confirm"), "{no_confirm}");
    assert!(no_reason.contains("reason"), "{no_reason}");
}

#[tokio::test]
async fn c5_control_confirmed_override_allows_deploy() {
    let engine = engine().await;
    let dir = state_dir();
    let app = copy_todo("override-ok");
    fs::write(app.join(".env"), "TOKEN=not-a-real-secret\n").unwrap();
    let test = run_test_app(&engine, &dir, &app).await.unwrap();
    run_check_for_test(&dir, &test, None, None).unwrap();
    let report = load_check(&dir).unwrap();
    for finding in report
        .findings
        .iter()
        .filter(|item| item.severity == Severity::Serious)
    {
        add_override(
            &dir,
            &finding.id,
            "owner accepted this test secret",
            "2026-12-27",
            true,
        )
        .unwrap();
    }
    approve_learned(&dir, &test.digest).unwrap();
    let running = deploy(&engine, &dir).await.unwrap();
    cleanup(&engine, &dir).await;
    assert_eq!(running.digest, test.digest);
}

#[tokio::test]
async fn c6_expired_override_blocks_deploy() {
    let engine = engine().await;
    let dir = state_dir();
    let app = copy_todo("override-expired");
    fs::write(app.join(".env"), "TOKEN=not-a-real-secret\n").unwrap();
    let test = run_test_app(&engine, &dir, &app).await.unwrap();
    run_check_for_test(&dir, &test, None, None).unwrap();
    let report = load_check(&dir).unwrap();
    for finding in report
        .findings
        .iter()
        .filter(|item| item.severity == Severity::Serious)
    {
        add_override(
            &dir,
            &finding.id,
            "expired test override",
            "2026-12-25",
            true,
        )
        .unwrap();
    }
    approve_learned(&dir, &test.digest).unwrap();
    let err = deploy(&engine, &dir).await.unwrap_err().to_string();
    assert!(
        err.contains("check gate"),
        "expired override still allowed deploy: {err}"
    );
}

#[tokio::test]
async fn c6_control_unexpired_override_allows_deploy() {
    let engine = engine().await;
    let dir = state_dir();
    let app = copy_todo("override-live");
    fs::write(app.join(".env"), "TOKEN=not-a-real-secret\n").unwrap();
    let test = run_test_app(&engine, &dir, &app).await.unwrap();
    run_check_for_test(&dir, &test, None, None).unwrap();
    let report = load_check(&dir).unwrap();
    for finding in report
        .findings
        .iter()
        .filter(|item| item.severity == Severity::Serious)
    {
        add_override(&dir, &finding.id, "live test override", "2026-12-27", true).unwrap();
    }
    approve_learned(&dir, &test.digest).unwrap();
    let running = deploy(&engine, &dir).await.unwrap();
    cleanup(&engine, &dir).await;
    assert_eq!(running.digest, test.digest);
}

#[tokio::test]
async fn c7_debug_warning_does_not_block_deploy() {
    let engine = engine().await;
    let dir = state_dir();
    let app = copy_todo("debug");
    let app_py = fs::read_to_string(app.join("app.py")).unwrap();
    fs::write(app.join("app.py"), format!("DEBUG = True\n{app_py}")).unwrap();
    let test = run_test_app(&engine, &dir, &app).await.unwrap();
    let report = run_check_for_test(&dir, &test, None, None).unwrap();
    assert!(
        report.findings.iter().any(
            |item| item.id.starts_with("settings.debug:") && item.severity == Severity::Warning
        ),
        "debug mode was not warned: {:?}",
        report.findings
    );
    approve_learned(&dir, &test.digest).unwrap();
    let running = deploy(&engine, &dir).await.unwrap();
    cleanup(&engine, &dir).await;
    assert_eq!(running.digest, test.digest);
}

#[tokio::test]
async fn c7_control_serious_finding_still_blocks() {
    let engine = engine().await;
    let dir = state_dir();
    let app = copy_todo("debug-secret");
    fs::write(app.join(".env"), "TOKEN=not-a-real-secret\n").unwrap();
    let test = run_test_app(&engine, &dir, &app).await.unwrap();
    run_check_for_test(&dir, &test, None, None).unwrap();
    approve_learned(&dir, &test.digest).unwrap();
    let err = deploy(&engine, &dir).await.unwrap_err().to_string();
    assert!(err.contains("check gate"), "{err}");
}

#[tokio::test]
async fn c2_critical_vulnerability_with_fix_blocks_deploy() {
    let engine = engine().await;
    let dir = state_dir();
    let app = Engine::workspace_root().join("fixtures/check-vuln");
    let test = run_test_app(&engine, &dir, &app).await.unwrap();
    let report = run_check_for_test(&dir, &test, None, None).unwrap();
    assert!(
        report.findings.iter().any(|item| {
            item.severity == Severity::Serious && item.title.contains("Critical vulnerability")
        }),
        "critical fixable vulnerability was not found: {:?}",
        report.findings
    );
    approve_learned(&dir, &test.digest).unwrap();
    let err = deploy(&engine, &dir).await.unwrap_err().to_string();
    assert!(
        err.contains("check gate") || err.contains("Critical"),
        "critical vulnerability did not block deploy: {err}"
    );
}

#[tokio::test]
async fn c2_control_fixed_library_can_deploy() {
    let engine = engine().await;
    let dir = state_dir();
    let app = Engine::workspace_root().join("fixtures/check-vuln-fixed");
    let test = run_test_app(&engine, &dir, &app).await.unwrap();
    let report = run_check_for_test(&dir, &test, None, None).unwrap();
    assert!(
        report.findings.iter().all(|item| {
            !(item.severity == Severity::Serious && item.title.contains("Critical vulnerability"))
        }),
        "fixed library still had a critical fixable vulnerability: {:?}",
        report.findings
    );
    approve_learned(&dir, &test.digest).unwrap();
    let running = deploy(&engine, &dir).await.unwrap();
    cleanup(&engine, &dir).await;
    assert_eq!(running.digest, test.digest);
}

#[tokio::test]
async fn c8_invalid_override_expiry_is_refused() {
    let engine = engine().await;
    let dir = state_dir();
    let app = copy_todo("override-bad-date");
    fs::write(app.join(".env"), "TOKEN=not-a-real-secret\n").unwrap();
    let test = run_test_app(&engine, &dir, &app).await.unwrap();
    run_check_for_test(&dir, &test, None, None).unwrap();
    let finding = serious_id(&dir);
    let err = add_override(&dir, &finding, "needed for a test", "2026-02-31", true)
        .unwrap_err()
        .to_string();
    assert!(err.contains("YYYY-MM-DD"), "{err}");
}

#[tokio::test]
async fn c8_control_real_expiry_date_is_accepted() {
    let engine = engine().await;
    let dir = state_dir();
    let app = copy_todo("override-good-date");
    fs::write(app.join(".env"), "TOKEN=not-a-real-secret\n").unwrap();
    let test = run_test_app(&engine, &dir, &app).await.unwrap();
    run_check_for_test(&dir, &test, None, None).unwrap();
    let finding = serious_id(&dir);
    add_override(&dir, &finding, "needed for a test", "2026-12-31", true).unwrap();
}

#[tokio::test]
async fn c9_secret_added_after_a_clean_check_still_blocks_deploy() {
    let engine = engine().await;
    let dir = state_dir();
    let app = copy_todo("late-secret");
    let test = run_test_app(&engine, &dir, &app).await.unwrap();
    run_check_for_test(&dir, &test, None, None).unwrap();
    fs::write(app.join(".env"), "TOKEN=not-a-real-secret\n").unwrap();
    run_check_for_test(&dir, &test, None, None).unwrap();
    approve_learned(&dir, &test.digest).unwrap();
    let err = deploy(&engine, &dir).await.unwrap_err().to_string();
    assert!(
        err.contains("check gate") || err.contains("secret"),
        "late secret file was not blocked: {err}"
    );
}

#[tokio::test]
async fn c9_control_unchanged_clean_folder_can_deploy() {
    let engine = engine().await;
    let dir = state_dir();
    let app = copy_todo("late-clean");
    let test = run_test_app(&engine, &dir, &app).await.unwrap();
    run_check_for_test(&dir, &test, None, None).unwrap();
    run_check_for_test(&dir, &test, None, None).unwrap();
    approve_learned(&dir, &test.digest).unwrap();
    let running = deploy(&engine, &dir).await.unwrap();
    cleanup(&engine, &dir).await;
    assert_eq!(running.digest, test.digest);
}

#[tokio::test]
async fn confirm_refuses_a_blocked_gate_and_keeps_the_old_version() {
    let engine = engine().await;
    let dir = state_dir();
    let clean = copy_todo("confirm-clean");
    let first = run_test_app(&engine, &dir, &clean).await.unwrap();
    run_check_for_test(&dir, &first, None, None).unwrap();
    approve_learned(&dir, &first.digest).unwrap();
    let running = deploy(&engine, &dir).await.unwrap();
    let blocked = copy_todo("confirm-secret");
    let app_py = fs::read_to_string(blocked.join("app.py")).unwrap();
    fs::write(
        blocked.join("app.py"),
        format!("{app_py}\n# blocked update\n"),
    )
    .unwrap();
    fs::write(blocked.join(".env"), "TOKEN=not-a-real-secret\n").unwrap();
    let second = run_test_app(&engine, &dir, &blocked).await.unwrap();
    run_check_for_test(&dir, &second, None, None).unwrap();
    let err = vaulte_runner::confirm(&engine, &dir)
        .await
        .unwrap_err()
        .to_string();
    let still = load_running(&dir).unwrap();
    cleanup(&engine, &dir).await;
    assert!(
        err.contains("check gate") || err.contains("secret"),
        "{err}"
    );
    assert_eq!(still.digest, running.digest);
}
