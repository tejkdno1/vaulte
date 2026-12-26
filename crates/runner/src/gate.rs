use std::fs;
use std::path::{Path, PathBuf};

use vaulte_checks::{
    cache_is_fresh, decide_gate, is_iso_date, load_cached, refresh_settings, reminder_lines,
    run_checks, save_cached, today_utc, CheckInput, CheckReport, GateDecision, OverrideRecord,
    Severity,
};

use crate::approve::{load_test, TestRecord};
use crate::engine::{Engine, EngineError};

pub fn check_path(state_dir: &Path) -> PathBuf {
    state_dir.join("last-check.json")
}

pub fn overrides_path(state_dir: &Path) -> PathBuf {
    state_dir.join("overrides.json")
}

pub fn load_check(state_dir: &Path) -> Result<CheckReport, EngineError> {
    read_json(&check_path(state_dir))
}

pub fn load_overrides(state_dir: &Path) -> Vec<OverrideRecord> {
    read_json(&overrides_path(state_dir)).unwrap_or_default()
}

pub fn run_check_for_test(
    state_dir: &Path,
    test: &TestRecord,
    trivy_image: Option<&str>,
    semgrep_image: Option<&str>,
) -> Result<CheckReport, EngineError> {
    if test.app_dir.is_empty() {
        return Err(EngineError::Message(
            "check needs the tested app folder".into(),
        ));
    }
    let workspace = Engine::workspace_root();
    let app_dir = PathBuf::from(&test.app_dir);
    if trivy_image.is_none() && semgrep_image.is_none() {
        if let Some(cached) = load_cached(&workspace, &test.digest, &test.app_dir) {
            write_json(&check_path(state_dir), &cached)?;
            return Ok(cached);
        }
    }
    let mut input = CheckInput::new(workspace.clone(), app_dir, test.digest.clone());
    if let Some(image) = trivy_image {
        input.trivy_image = image.to_string();
    }
    if let Some(image) = semgrep_image {
        input.semgrep_image = image.to_string();
    }
    let report = run_checks(&input);
    write_json(&check_path(state_dir), &report)?;
    let _ = save_cached(&workspace, &report);
    Ok(report)
}

pub fn ensure_check(state_dir: &Path, digest: &str) -> Result<CheckReport, EngineError> {
    if let Ok(report) = load_check(state_dir) {
        if report.digest == digest && !report.failed_to_run.is_empty() {
            // A failed check stays failed until the owner runs check again.
            return Ok(report);
        }
        if cache_is_fresh(
            &Engine::workspace_root(),
            &report,
            digest,
            &report.app_dir,
        ) {
            let refreshed = refresh_settings(&report);
            write_json(&check_path(state_dir), &refreshed)?;
            return Ok(refreshed);
        }
    }
    if let Ok(test) = load_test(state_dir) {
        if test.digest == digest {
            if let Some(cached) = load_cached(&Engine::workspace_root(), digest, &test.app_dir) {
                write_json(&check_path(state_dir), &cached)?;
                return Ok(cached);
            }
            return run_check_for_test(state_dir, &test, None, None);
        }
    }
    // Rollback deploys a previously approved digest. Use that digest's own check.
    if let Some(cached) = load_cached_for_digest(&Engine::workspace_root(), digest) {
        write_json(&check_path(state_dir), &cached)?;
        return Ok(cached);
    }
    if let Some(stale) = load_cached_report(&Engine::workspace_root(), digest) {
        if Path::new(&stale.app_dir).is_dir() {
            let test = TestRecord {
                digest: digest.to_string(),
                destinations: Vec::new(),
                mode: "record".into(),
                used_test_key: true,
                fake_data: true,
                app_dir: stale.app_dir,
            };
            return run_check_for_test(state_dir, &test, None, None);
        }
    }
    Err(EngineError::Message(
        "the latest check does not match the approved image".into(),
    ))
}

fn load_cached_report(workspace: &Path, digest: &str) -> Option<vaulte_checks::CheckReport> {
    let path = vaulte_checks::cache_path(workspace, digest);
    let text = fs::read_to_string(path).ok()?;
    serde_json::from_str(&text).ok()
}

fn load_cached_for_digest(workspace: &Path, digest: &str) -> Option<vaulte_checks::CheckReport> {
    let report = load_cached_report(workspace, digest)?;
    load_cached(workspace, digest, &report.app_dir)
}

pub fn require_gate(state_dir: &Path, digest: &str) -> Result<CheckReport, EngineError> {
    let report = ensure_check(state_dir, digest)?;
    if report.digest != digest {
        return Err(EngineError::Message(
            "the latest check does not match the approved image".into(),
        ));
    }
    let overrides = load_overrides(state_dir);
    let report = refresh_settings(&report);
    write_json(&check_path(state_dir), &report)?;
    match decide_gate(&report, &overrides, &today_utc()) {
        GateDecision::Allow { .. } => Ok(report),
        GateDecision::Block { reasons } => Err(EngineError::Message(format!(
            "deploy refused by the check gate: {}",
            reasons.join("; ")
        ))),
    }
}

pub fn add_override(
    state_dir: &Path,
    finding_id: &str,
    reason: &str,
    expires: &str,
    confirmed: bool,
) -> Result<OverrideRecord, EngineError> {
    if !confirmed {
        return Err(EngineError::Message(
            "override needs --confirm after you read the finding".into(),
        ));
    }
    if reason.trim().is_empty() {
        return Err(EngineError::Message(
            "override needs a written reason".into(),
        ));
    }
    if !is_iso_date(expires) {
        return Err(EngineError::Message(
            "override expiry must be a real YYYY-MM-DD date".into(),
        ));
    }
    let report = load_check(state_dir)?;
    let Some(finding) = report.findings.iter().find(|item| item.id == finding_id) else {
        return Err(EngineError::Message(format!(
            "no current finding named {finding_id}"
        )));
    };
    if finding.severity != Severity::Serious {
        return Err(EngineError::Message(
            "override is only for a serious finding".into(),
        ));
    }
    let record = OverrideRecord {
        finding_id: finding_id.to_string(),
        digest: report.digest,
        reason: reason.trim().to_string(),
        expires: expires.to_string(),
        confirmed: true,
    };
    let mut overrides = load_overrides(state_dir);
    overrides.retain(|item| !(item.finding_id == record.finding_id && item.digest == record.digest));
    overrides.push(record.clone());
    write_json(&overrides_path(state_dir), &overrides)?;
    Ok(record)
}

pub fn gate_allows(state_dir: &Path) -> Result<bool, EngineError> {
    let report = refresh_settings(&load_check(state_dir)?);
    Ok(matches!(
        decide_gate(&report, &load_overrides(state_dir), &today_utc()),
        GateDecision::Allow { .. }
    ))
}

pub fn check_summary(state_dir: &Path) -> String {
    let mut out = String::new();
    match load_check(state_dir) {
        Ok(report) => {
            let report = refresh_settings(&report);
            out.push_str("\nChecks:\n");
            if !report.failed_to_run.is_empty() {
                out.push_str("A check could not run. That counts as failed.\n");
                for item in &report.failed_to_run {
                    out.push_str(&format!("- {item}\n"));
                }
            }
            let serious: Vec<_> = report
                .findings
                .iter()
                .filter(|item| item.severity == Severity::Serious)
                .collect();
            let warnings: Vec<_> = report
                .findings
                .iter()
                .filter(|item| item.severity == Severity::Warning)
                .collect();
            out.push_str("Serious findings:\n");
            if serious.is_empty() {
                out.push_str("- none\n");
            } else {
                for item in serious {
                    out.push_str(&format!("- {}: {}\n", item.id, item.title));
                }
            }
            out.push_str("Warnings:\n");
            if warnings.is_empty() {
                out.push_str("- none\n");
            } else {
                for item in warnings {
                    out.push_str(&format!("- {}: {}\n", item.id, item.title));
                }
            }
            match decide_gate(&report, &load_overrides(state_dir), &today_utc()) {
                GateDecision::Allow { .. } => out.push_str("Gate: allow\n"),
                GateDecision::Block { reasons } => {
                    out.push_str("Gate: block.\n");
                    for reason in reasons {
                        out.push_str(&format!("- {reason}\n"));
                    }
                    if report.serious().iter().any(|item| {
                        !vaulte_checks::override_covers(
                            item,
                            &report.digest,
                            &load_overrides(state_dir),
                            &today_utc(),
                        )
                    }) {
                        out.push_str(
                            "Serious findings stay blocked unless you override them.\n",
                        );
                    }
                }
            }
        }
        Err(_) => {
            out.push_str("\nChecks: not run yet. Deploy runs them and refuses a failed or serious result.\n");
        }
    }
    for line in reminder_lines(&load_overrides(state_dir), &today_utc()) {
        out.push_str(&line);
        out.push('\n');
    }
    out
}

fn write_json<T: serde::Serialize>(path: &Path, value: &T) -> Result<(), EngineError> {
    let text = serde_json::to_string_pretty(value)
        .map_err(|err| EngineError::Message(err.to_string()))?;
    fs::write(path, text).map_err(|err| EngineError::Message(err.to_string()))
}

fn read_json<T: for<'de> serde::Deserialize<'de>>(path: &Path) -> Result<T, EngineError> {
    let text = fs::read_to_string(path).map_err(|err| {
        EngineError::Message(format!("missing {}: {err}", path.display()))
    })?;
    serde_json::from_str(&text).map_err(|err| EngineError::Message(err.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use vaulte_checks::{Finding, ScannerStamp, SEMGREP_IMAGE, TRIVY_IMAGE};

    fn temp_state() -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vaulte-gate-state-{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_report(dir: &Path, findings: Vec<Finding>) {
        let report = CheckReport {
            digest: "sha256:unit".into(),
            app_dir: dir.to_string_lossy().into_owned(),
            findings,
            failed_to_run: Vec::new(),
            scanners: ScannerStamp {
                trivy: TRIVY_IMAGE.into(),
                semgrep: SEMGREP_IMAGE.into(),
            },
            cached_at_unix: 0,
            trivy_db: String::new(),
        };
        write_json(&check_path(dir), &report).unwrap();
    }

    fn secret_finding() -> Finding {
        Finding {
            id: "settings.secret-file:.env".into(),
            check: "settings".into(),
            severity: Severity::Serious,
            title: "Secret file in the app folder".into(),
            detail: ".env looks like a secret file. The value is not shown.".into(),
        }
    }

    fn debug_finding() -> Finding {
        Finding {
            id: "settings.debug:app.py".into(),
            check: "settings".into(),
            severity: Severity::Warning,
            title: "Debug mode is on".into(),
            detail: "app.py turns on a debug mode.".into(),
        }
    }

    #[test]
    fn override_needs_confirm_reason_and_a_real_date() {
        let dir = temp_state();
        write_report(&dir, vec![secret_finding()]);
        let no_confirm = add_override(&dir, "settings.secret-file:.env", "needed", "2026-12-31", false)
            .unwrap_err()
            .to_string();
        let no_reason = add_override(&dir, "settings.secret-file:.env", "  ", "2026-12-31", true)
            .unwrap_err()
            .to_string();
        let bad_date = add_override(
            &dir,
            "settings.secret-file:.env",
            "needed",
            "2026-02-31",
            true,
        )
        .unwrap_err()
        .to_string();
        let _ = fs::remove_dir_all(&dir);
        assert!(no_confirm.contains("confirm"), "{no_confirm}");
        assert!(no_reason.contains("reason"), "{no_reason}");
        assert!(bad_date.contains("YYYY-MM-DD"), "{bad_date}");
    }

    #[test]
    fn override_refuses_a_warning() {
        let dir = temp_state();
        write_report(&dir, vec![debug_finding()]);
        let err = add_override(&dir, "settings.debug:app.py", "needed", "2026-12-31", true)
            .unwrap_err()
            .to_string();
        let _ = fs::remove_dir_all(&dir);
        assert!(err.contains("serious"), "{err}");
    }

    #[test]
    fn confirmed_override_is_recorded_for_a_serious_finding() {
        let dir = temp_state();
        write_report(&dir, vec![secret_finding()]);
        let record = add_override(
            &dir,
            "settings.secret-file:.env",
            "owner accepted this",
            "2026-12-31",
            true,
        )
        .unwrap();
        let stored = load_overrides(&dir);
        let allowed = gate_allows(&dir).unwrap();
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(record.finding_id, "settings.secret-file:.env");
        assert_eq!(stored.len(), 1);
        assert!(allowed);
    }
}
