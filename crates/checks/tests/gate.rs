use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use vaulte_checks::{
    CheckReport, Finding, GateDecision, OverrideRecord, SEMGREP_IMAGE, ScannerStamp, Severity,
    TRIVY_IMAGE, cache_path, decide_gate, is_iso_date, load_cached, reminder_lines, save_cached,
};

fn temp_dir() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("vaulte-gate-{nanos}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn serious_secret() -> Finding {
    Finding {
        id: "settings.secret-file:.env".into(),
        check: "settings".into(),
        severity: Severity::Serious,
        title: "Secret file in the app folder".into(),
        detail: ".env looks like a secret file. The value is not shown.".into(),
    }
}

fn warning_debug() -> Finding {
    Finding {
        id: "settings.debug:app.py".into(),
        check: "settings".into(),
        severity: Severity::Warning,
        title: "Debug mode is on".into(),
        detail: "app.py turns on a debug mode.".into(),
    }
}

fn report(dir: &Path, findings: Vec<Finding>) -> CheckReport {
    CheckReport {
        digest: "sha256:abc".into(),
        app_dir: dir.to_string_lossy().into_owned(),
        findings,
        failed_to_run: Vec::new(),
        scanners: ScannerStamp {
            trivy: TRIVY_IMAGE.into(),
            semgrep: SEMGREP_IMAGE.into(),
        },
        cached_at_unix: 0,
        trivy_db: String::new(),
    }
}

#[test]
fn real_dates_are_accepted_and_impossible_dates_are_not() {
    assert!(is_iso_date("2026-12-26"));
    assert!(!is_iso_date("2026-02-31"));
    assert!(!is_iso_date("2026-13-01"));
    assert!(!is_iso_date("26-12-2026"));
}

#[test]
fn a_warning_does_not_block_the_gate() {
    let dir = temp_dir();
    fs::write(dir.join("app.py"), "print('ok')\n").unwrap();
    let gate = decide_gate(&report(&dir, vec![warning_debug()]), &[], "2026-12-26");
    let _ = fs::remove_dir_all(&dir);
    assert!(matches!(gate, GateDecision::Allow { .. }));
}

#[test]
fn a_serious_finding_blocks_without_an_override() {
    let dir = temp_dir();
    fs::write(dir.join("app.py"), "print('ok')\n").unwrap();
    let gate = decide_gate(&report(&dir, vec![serious_secret()]), &[], "2026-12-26");
    let _ = fs::remove_dir_all(&dir);
    assert!(matches!(gate, GateDecision::Block { .. }));
}

#[test]
fn an_unconfirmed_or_expired_override_does_not_open_the_gate() {
    let dir = temp_dir();
    fs::write(dir.join("app.py"), "print('ok')\n").unwrap();
    let finding = serious_secret();
    let unconfirmed = OverrideRecord {
        finding_id: finding.id.clone(),
        digest: "sha256:abc".into(),
        reason: "needed".into(),
        expires: "2026-12-31".into(),
        confirmed: false,
    };
    let expired = OverrideRecord {
        finding_id: finding.id.clone(),
        digest: "sha256:abc".into(),
        reason: "needed".into(),
        expires: "2026-12-25".into(),
        confirmed: true,
    };
    let report = report(&dir, vec![finding]);
    let blocked_unconfirmed = decide_gate(&report, &[unconfirmed], "2026-12-26");
    let blocked_expired = decide_gate(&report, &[expired], "2026-12-26");
    let _ = fs::remove_dir_all(&dir);
    assert!(matches!(blocked_unconfirmed, GateDecision::Block { .. }));
    assert!(matches!(blocked_expired, GateDecision::Block { .. }));
}

#[test]
fn a_live_override_opens_the_gate_and_reminders_name_the_expiry() {
    let dir = temp_dir();
    fs::write(dir.join("app.py"), "print('ok')\n").unwrap();
    let finding = serious_secret();
    let live = OverrideRecord {
        finding_id: finding.id.clone(),
        digest: "sha256:abc".into(),
        reason: "owner accepted this".into(),
        expires: "2026-12-27".into(),
        confirmed: true,
    };
    let gate = decide_gate(
        &report(&dir, vec![finding]),
        std::slice::from_ref(&live),
        "2026-12-26",
    );
    let reminders = reminder_lines(&[live], "2026-12-26");
    let _ = fs::remove_dir_all(&dir);
    assert!(matches!(gate, GateDecision::Allow { .. }));
    assert!(
        reminders
            .iter()
            .any(|line| line.contains("expires on 2026-12-27"))
    );
}

#[test]
fn cached_scanner_results_still_see_a_new_secret_file() {
    let workspace = temp_dir();
    let app = workspace.join("app");
    fs::create_dir_all(&app).unwrap();
    fs::write(app.join("app.py"), "print('ok')\n").unwrap();
    let clean = CheckReport {
        digest: "sha256:cache-secret".into(),
        app_dir: app.to_string_lossy().into_owned(),
        findings: Vec::new(),
        failed_to_run: Vec::new(),
        scanners: ScannerStamp {
            trivy: TRIVY_IMAGE.into(),
            semgrep: SEMGREP_IMAGE.into(),
        },
        cached_at_unix: 0,
        trivy_db: String::new(),
    };
    save_cached(&workspace, &clean).unwrap();
    fs::write(app.join(".env"), "TOKEN=super-secret-value\n").unwrap();
    let loaded = load_cached(&workspace, "sha256:cache-secret", &app.to_string_lossy())
        .expect("cache should load");
    let text = serde_json::to_string(&loaded).unwrap();
    let _ = fs::remove_dir_all(&workspace);
    assert!(
        loaded
            .findings
            .iter()
            .any(|item| item.id.starts_with("settings.secret-file:")
                && item.severity == Severity::Serious)
    );
    assert!(!text.contains("super-secret-value"));
}

#[test]
fn cache_is_ignored_when_the_app_folder_does_not_match() {
    let workspace = temp_dir();
    let app = workspace.join("app");
    fs::create_dir_all(&app).unwrap();
    fs::write(app.join("app.py"), "print('ok')\n").unwrap();
    let clean = CheckReport {
        digest: "sha256:cache-dir".into(),
        app_dir: app.to_string_lossy().into_owned(),
        findings: Vec::new(),
        failed_to_run: Vec::new(),
        scanners: ScannerStamp {
            trivy: TRIVY_IMAGE.into(),
            semgrep: SEMGREP_IMAGE.into(),
        },
        cached_at_unix: 0,
        trivy_db: String::new(),
    };
    save_cached(&workspace, &clean).unwrap();
    let loaded = load_cached(&workspace, "sha256:cache-dir", "/other/app");
    let path = cache_path(&workspace, "sha256:cache-dir");
    let existed = path.exists();
    let _ = fs::remove_dir_all(&workspace);
    assert!(existed);
    assert!(loaded.is_none());
}

#[test]
fn expired_cache_is_ignored_even_for_the_same_image() {
    let workspace = temp_dir();
    let app = workspace.join("app");
    fs::create_dir_all(&app).unwrap();
    fs::write(app.join("app.py"), "print('ok')\n").unwrap();
    let clean = CheckReport {
        digest: "sha256:cache-expired".into(),
        app_dir: app.to_string_lossy().into_owned(),
        findings: Vec::new(),
        failed_to_run: Vec::new(),
        scanners: ScannerStamp {
            trivy: TRIVY_IMAGE.into(),
            semgrep: SEMGREP_IMAGE.into(),
        },
        cached_at_unix: 0,
        trivy_db: String::new(),
    };
    save_cached(&workspace, &clean).unwrap();
    let path = cache_path(&workspace, "sha256:cache-expired");
    let mut stored: CheckReport =
        serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    stored.cached_at_unix = 1;
    fs::write(&path, serde_json::to_string_pretty(&stored).unwrap()).unwrap();
    let loaded = load_cached(&workspace, "sha256:cache-expired", &app.to_string_lossy());
    let _ = fs::remove_dir_all(&workspace);
    assert!(loaded.is_none());
}

#[test]
fn cache_is_ignored_when_the_digest_does_not_match() {
    let workspace = temp_dir();
    let app = workspace.join("app");
    fs::create_dir_all(&app).unwrap();
    fs::write(app.join("app.py"), "print('ok')\n").unwrap();
    let clean = CheckReport {
        digest: "sha256:cache-image-a".into(),
        app_dir: app.to_string_lossy().into_owned(),
        findings: Vec::new(),
        failed_to_run: Vec::new(),
        scanners: ScannerStamp {
            trivy: TRIVY_IMAGE.into(),
            semgrep: SEMGREP_IMAGE.into(),
        },
        cached_at_unix: 0,
        trivy_db: String::new(),
    };
    save_cached(&workspace, &clean).unwrap();
    let loaded = load_cached(&workspace, "sha256:cache-image-b", &app.to_string_lossy());
    let _ = fs::remove_dir_all(&workspace);
    assert!(loaded.is_none());
}

#[test]
fn cache_is_ignored_when_the_trivy_database_stamp_changes() {
    let workspace = temp_dir();
    let app = workspace.join("app");
    fs::create_dir_all(&app).unwrap();
    fs::write(app.join("app.py"), "print('ok')\n").unwrap();
    let db = workspace.join(".vaulte/trivy-cache/db");
    fs::create_dir_all(&db).unwrap();
    fs::write(db.join("metadata.json"), "{\"UpdatedAt\":\"one\"}").unwrap();
    let clean = CheckReport {
        digest: "sha256:cache-db".into(),
        app_dir: app.to_string_lossy().into_owned(),
        findings: Vec::new(),
        failed_to_run: Vec::new(),
        scanners: ScannerStamp {
            trivy: TRIVY_IMAGE.into(),
            semgrep: SEMGREP_IMAGE.into(),
        },
        cached_at_unix: 0,
        trivy_db: String::new(),
    };
    save_cached(&workspace, &clean).unwrap();
    fs::write(db.join("metadata.json"), "{\"UpdatedAt\":\"two\"}").unwrap();
    let loaded = load_cached(&workspace, "sha256:cache-db", &app.to_string_lossy());
    let _ = fs::remove_dir_all(&workspace);
    assert!(loaded.is_none());
}
