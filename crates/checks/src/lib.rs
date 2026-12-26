#![forbid(unsafe_code)]

mod date;
mod semgrep;
mod settings;
mod trivy;

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use date::{days_until, is_iso_date, today_utc, unix_now};

/// Docker treats a relative `-v` source as a named volume. Host mounts need an absolute path.
pub fn resolve_app_dir(app_dir: &Path) -> PathBuf {
    if let Ok(absolute) = app_dir.canonicalize() {
        return absolute;
    }
    if app_dir.is_absolute() {
        return app_dir.to_path_buf();
    }
    std::env::current_dir()
        .map(|cwd| cwd.join(app_dir))
        .unwrap_or_else(|_| app_dir.to_path_buf())
}

pub const TRIVY_IMAGE: &str =
    "aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36";
pub const SEMGREP_IMAGE: &str =
    "semgrep/semgrep:1.190.0@sha256:7addb2e70ff1a67e571b3b5ace219c6148b3cb0ba533008a6e1cf5d6ef164402";
pub const CACHE_MAX_AGE_SECS: u64 = 24 * 60 * 60;

#[derive(Debug, Error)]
pub enum CheckError {
    #[error("{0}")]
    Message(String),
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Serious,
    Warning,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Finding {
    pub id: String,
    pub check: String,
    pub severity: Severity,
    pub title: String,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CheckReport {
    pub digest: String,
    pub app_dir: String,
    pub findings: Vec<Finding>,
    pub failed_to_run: Vec<String>,
    pub scanners: ScannerStamp,
    #[serde(default)]
    pub cached_at_unix: u64,
    #[serde(default)]
    pub trivy_db: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScannerStamp {
    pub trivy: String,
    pub semgrep: String,
}

#[derive(Clone, Debug)]
pub struct CheckInput {
    pub workspace: PathBuf,
    pub app_dir: PathBuf,
    pub digest: String,
    pub trivy_image: String,
    pub semgrep_image: String,
}

impl CheckInput {
    pub fn new(workspace: PathBuf, app_dir: PathBuf, digest: String) -> Self {
        Self {
            workspace,
            app_dir: resolve_app_dir(&app_dir),
            digest,
            trivy_image: TRIVY_IMAGE.into(),
            semgrep_image: SEMGREP_IMAGE.into(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct OverrideRecord {
    pub finding_id: String,
    pub digest: String,
    pub reason: String,
    pub expires: String,
    pub confirmed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GateDecision {
    Allow { warnings: Vec<Finding> },
    Block { reasons: Vec<String> },
}

impl CheckReport {
    pub fn serious(&self) -> Vec<&Finding> {
        self.findings
            .iter()
            .filter(|item| item.severity == Severity::Serious)
            .collect()
    }

    pub fn warnings(&self) -> Vec<&Finding> {
        self.findings
            .iter()
            .filter(|item| item.severity == Severity::Warning)
            .collect()
    }
}

pub fn run_checks(input: &CheckInput) -> CheckReport {
    let mut resolved = input.clone();
    resolved.app_dir = resolve_app_dir(&input.app_dir);
    let input = &resolved;

    let mut findings = Vec::new();
    let mut failed_to_run = Vec::new();

    match settings::run(&input.app_dir) {
        Ok(items) => findings.extend(items),
        Err(err) => failed_to_run.push(format!("settings: {err}")),
    }

    match trivy::scan_image(input) {
        Ok(items) => findings.extend(items),
        Err(err) => failed_to_run.push(format!("trivy image: {err}")),
    }

    match trivy::scan_fs(input) {
        Ok(items) => findings.extend(items),
        Err(err) => failed_to_run.push(format!("trivy libraries: {err}")),
    }

    match semgrep::scan(input) {
        Ok(items) => findings.extend(items),
        Err(err) => failed_to_run.push(format!("semgrep: {err}")),
    }

    findings.sort_by(|a, b| a.id.cmp(&b.id));
    findings.dedup_by(|a, b| a.id == b.id);

    CheckReport {
        digest: input.digest.clone(),
        app_dir: input.app_dir.to_string_lossy().into_owned(),
        findings,
        failed_to_run,
        scanners: ScannerStamp {
            trivy: input.trivy_image.clone(),
            semgrep: input.semgrep_image.clone(),
        },
        cached_at_unix: unix_now(),
        trivy_db: trivy_db_stamp(&input.workspace),
    }
}

pub fn decide_gate(
    report: &CheckReport,
    overrides: &[OverrideRecord],
    today: &str,
) -> GateDecision {
    let mut reasons = Vec::new();
    if !report.failed_to_run.is_empty() {
        for item in &report.failed_to_run {
            reasons.push(format!("a check could not run: {item}"));
        }
    }
    for finding in report.serious() {
        if !override_covers(finding, &report.digest, overrides, today) {
            reasons.push(format!("{}: {}", finding.id, finding.title));
        }
    }
    if reasons.is_empty() {
        GateDecision::Allow {
            warnings: report.warnings().into_iter().cloned().collect(),
        }
    } else {
        GateDecision::Block { reasons }
    }
}

pub fn override_covers(
    finding: &Finding,
    digest: &str,
    overrides: &[OverrideRecord],
    today: &str,
) -> bool {
    if finding.severity != Severity::Serious || !is_iso_date(today) {
        return false;
    }
    overrides.iter().any(|item| {
        item.confirmed
            && !item.reason.trim().is_empty()
            && item.finding_id == finding.id
            && item.digest == digest
            && is_iso_date(&item.expires)
            && item.expires.as_str() >= today
    })
}

pub fn refresh_settings(report: &CheckReport) -> CheckReport {
    let mut findings: Vec<Finding> = report
        .findings
        .iter()
        .filter(|item| item.check != "settings")
        .cloned()
        .collect();
    let mut failed_to_run: Vec<String> = report
        .failed_to_run
        .iter()
        .filter(|item| !item.starts_with("settings:"))
        .cloned()
        .collect();
    let app_dir = resolve_app_dir(Path::new(&report.app_dir));
    match settings::run(&app_dir) {
        Ok(items) => findings.extend(items),
        Err(err) => failed_to_run.push(format!("settings: {err}")),
    }
    findings.sort_by(|a, b| a.id.cmp(&b.id));
    findings.dedup_by(|a, b| a.id == b.id);
    CheckReport {
        digest: report.digest.clone(),
        app_dir: app_dir.to_string_lossy().into_owned(),
        findings,
        failed_to_run,
        scanners: report.scanners.clone(),
        cached_at_unix: report.cached_at_unix,
        trivy_db: report.trivy_db.clone(),
    }
}

pub fn reminder_lines(overrides: &[OverrideRecord], today: &str) -> Vec<String> {
    let mut lines = Vec::new();
    for item in overrides {
        if !item.confirmed {
            continue;
        }
        if !is_iso_date(&item.expires) || item.expires.as_str() < today {
            lines.push(format!(
                "Override {} expired on {}.",
                item.finding_id, item.expires
            ));
            continue;
        }
        if let Some(days) = days_until(today, &item.expires) {
            if days <= 7 {
                lines.push(format!(
                    "Reminder: override {} expires on {} ({} day(s) left).",
                    item.finding_id, item.expires, days
                ));
            }
        }
    }
    lines
}

pub fn cache_path(workspace: &Path, digest: &str) -> PathBuf {
    let safe = digest.replace(':', "_");
    workspace
        .join(".vaulte")
        .join("check-cache")
        .join(format!("{safe}.json"))
}

pub fn trivy_db_stamp(workspace: &Path) -> String {
    let path = workspace
        .join(".vaulte")
        .join("trivy-cache")
        .join("db")
        .join("metadata.json");
    fs::read_to_string(path).unwrap_or_else(|_| "missing".into())
}

pub fn cache_is_fresh(workspace: &Path, report: &CheckReport, digest: &str, app_dir: &str) -> bool {
    let now = unix_now();
    let wanted = resolve_app_dir(Path::new(app_dir));
    let stored = resolve_app_dir(Path::new(&report.app_dir));
    report.digest == digest
        && stored == wanted
        && report.scanners.trivy == TRIVY_IMAGE
        && report.scanners.semgrep == SEMGREP_IMAGE
        && report.failed_to_run.is_empty()
        && report.cached_at_unix > 0
        && now.saturating_sub(report.cached_at_unix) <= CACHE_MAX_AGE_SECS
        && report.trivy_db == trivy_db_stamp(workspace)
}

pub fn load_cached(workspace: &Path, digest: &str, app_dir: &str) -> Option<CheckReport> {
    let path = cache_path(workspace, digest);
    let text = fs::read_to_string(path).ok()?;
    let report: CheckReport = serde_json::from_str(&text).ok()?;
    if cache_is_fresh(workspace, &report, digest, app_dir) {
        Some(refresh_settings(&report))
    } else {
        None
    }
}

pub fn save_cached(workspace: &Path, report: &CheckReport) -> Result<(), CheckError> {
    if !report.failed_to_run.is_empty() {
        return Ok(());
    }
    let mut stamped = report.clone();
    stamped.cached_at_unix = unix_now();
    stamped.trivy_db = trivy_db_stamp(workspace);
    let path = cache_path(workspace, &stamped.digest);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|err| CheckError::Message(err.to_string()))?;
    }
    let text = serde_json::to_string_pretty(&stamped)
        .map_err(|err| CheckError::Message(err.to_string()))?;
    fs::write(path, text).map_err(|err| CheckError::Message(err.to_string()))
}

pub(crate) fn docker_output(args: &[&str]) -> Result<std::process::Output, CheckError> {
    std::process::Command::new("docker")
        .args(args)
        .output()
        .map_err(|err| CheckError::Message(format!("docker failed to start: {err}")))
}

pub(crate) fn image_present(image: &str) -> bool {
    docker_output(&["image", "inspect", image])
        .map(|output| output.status.success())
        .unwrap_or(false)
}
