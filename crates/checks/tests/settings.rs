use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use vaulte_checks::{
    CheckInput, GateDecision, Severity, days_until, decide_gate, resolve_app_dir, run_checks,
};

fn temp_dir() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("vaulte-check-{nanos}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn settings_flag_a_secret_file_without_printing_it() {
    let dir = temp_dir();
    fs::write(dir.join(".env"), "TOKEN=super-secret-value\n").unwrap();
    fs::write(dir.join("app.py"), "print('ok')\n").unwrap();
    let input = CheckInput {
        workspace: dir.clone(),
        app_dir: dir.clone(),
        digest: "sha256:test".into(),
        trivy_image: "vaulte-missing-trivy:local".into(),
        semgrep_image: "vaulte-missing-semgrep:local".into(),
    };
    let report = run_checks(&input);
    let _ = fs::remove_dir_all(&dir);
    assert!(
        report
            .findings
            .iter()
            .any(|item| item.id.starts_with("settings.secret-file:")
                && item.severity == Severity::Serious)
    );
    assert!(
        !serde_json::to_string(&report)
            .unwrap()
            .contains("super-secret-value")
    );
}

#[test]
fn settings_flag_a_public_database_port() {
    let dir = temp_dir();
    fs::write(
        dir.join("docker-compose.yml"),
        "services:\n  db:\n    ports:\n      - \"5432:5432\"\n",
    )
    .unwrap();
    let input = CheckInput {
        workspace: dir.clone(),
        app_dir: dir.clone(),
        digest: "sha256:test".into(),
        trivy_image: "vaulte-missing-trivy:local".into(),
        semgrep_image: "vaulte-missing-semgrep:local".into(),
    };
    let report = run_checks(&input);
    let _ = fs::remove_dir_all(&dir);
    assert!(
        report.findings.iter().any(
            |item| item.id.contains("settings.public-db") && item.severity == Severity::Serious
        )
    );
}

#[test]
fn missing_scanners_count_as_failed_checks() {
    let dir = temp_dir();
    fs::write(dir.join("app.py"), "print('ok')\n").unwrap();
    let input = CheckInput {
        workspace: dir.clone(),
        app_dir: dir.clone(),
        digest: "sha256:test".into(),
        trivy_image: "vaulte-missing-trivy:local".into(),
        semgrep_image: "vaulte-missing-semgrep:local".into(),
    };
    let report = run_checks(&input);
    let gate = decide_gate(&report, &[], "2026-12-26");
    let _ = fs::remove_dir_all(&dir);
    assert!(!report.failed_to_run.is_empty());
    assert!(matches!(gate, GateDecision::Block { .. }));
}

#[test]
fn debug_mode_is_a_warning() {
    let dir = temp_dir();
    fs::write(dir.join("app.py"), "DEBUG = True\n").unwrap();
    let input = CheckInput {
        workspace: dir.clone(),
        app_dir: dir.clone(),
        digest: "sha256:test".into(),
        trivy_image: "vaulte-missing-trivy:local".into(),
        semgrep_image: "vaulte-missing-semgrep:local".into(),
    };
    let report = run_checks(&input);
    let _ = fs::remove_dir_all(&dir);
    assert!(
        report.findings.iter().any(
            |item| item.id.starts_with("settings.debug:") && item.severity == Severity::Warning
        )
    );
}

#[test]
fn age_files_in_the_app_folder_are_serious() {
    let dir = temp_dir();
    fs::write(dir.join("token.age"), "age-encryption.org/v1\n").unwrap();
    fs::write(dir.join("app.py"), "print('ok')\n").unwrap();
    let input = CheckInput {
        workspace: dir.clone(),
        app_dir: dir.clone(),
        digest: "sha256:test".into(),
        trivy_image: "vaulte-missing-trivy:local".into(),
        semgrep_image: "vaulte-missing-semgrep:local".into(),
    };
    let report = run_checks(&input);
    let _ = fs::remove_dir_all(&dir);
    assert!(report.findings.iter().any(|item| {
        item.id.starts_with("settings.secret-file:") && item.severity == Severity::Serious
    }));
}

#[test]
fn date_span_counts_days() {
    assert_eq!(days_until("2026-12-26", "2026-12-27"), Some(1));
}

#[test]
fn relative_app_dir_becomes_an_absolute_mount_path() {
    let resolved = resolve_app_dir(PathBuf::from("src").as_path());
    assert!(
        resolved.is_absolute(),
        "scanner mounts need an absolute host path, got {}",
        resolved.display()
    );
    let input = CheckInput::new(
        PathBuf::from("."),
        PathBuf::from("src"),
        "sha256:test".into(),
    );
    assert!(input.app_dir.is_absolute());
}
