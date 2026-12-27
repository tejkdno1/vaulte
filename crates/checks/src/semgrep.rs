use serde_json::Value;

use crate::{CheckError, CheckInput, Finding, Severity, docker_output, image_present};

pub fn scan(input: &CheckInput) -> Result<Vec<Finding>, CheckError> {
    if !image_present(&input.semgrep_image) {
        return Err(CheckError::Message(
            "Semgrep image is missing. Run scripts/install-scanners.sh first.".into(),
        ));
    }
    let rules = input.workspace.join("crates/checks/rules");
    if !rules.is_dir() {
        return Err(CheckError::Message(
            "Semgrep rules folder is missing".into(),
        ));
    }
    let output = docker_output(&[
        "run",
        "--rm",
        "--network",
        "none",
        "--memory",
        "2g",
        "--cpus",
        "1",
        "-v",
        &format!("{}:/src:ro", input.app_dir.display()),
        "-v",
        &format!("{}:/rules:ro", rules.display()),
        &input.semgrep_image,
        "semgrep",
        "scan",
        "--config",
        "/rules",
        "--json",
        "--metrics",
        "off",
        "--disable-version-check",
        "--no-git-ignore",
        "-j",
        "1",
        "--max-memory",
        "1500",
        "/src",
    ])?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let value: Value = serde_json::from_str(stdout.trim()).map_err(|err| {
        CheckError::Message(format!("Semgrep did not return JSON ({err}): {stderr}"))
    })?;
    if let Some(errors) = value.get("errors").and_then(|item| item.as_array()) {
        if !errors.is_empty() {
            return Err(CheckError::Message(format!(
                "Semgrep reported errors: {errors:?}"
            )));
        }
    }
    if !output.status.success() && output.status.code() != Some(1) {
        return Err(CheckError::Message(format!(
            "Semgrep exited {}: {stderr}",
            output.status
        )));
    }
    let mut findings = Vec::new();
    if let Some(results) = value.get("results").and_then(|item| item.as_array()) {
        for item in results {
            let check_id = item
                .get("check_id")
                .and_then(|value| value.as_str())
                .unwrap_or("semgrep");
            let path = item
                .get("path")
                .and_then(|value| value.as_str())
                .unwrap_or("source");
            let extra = item.get("extra");
            let severity = extra
                .and_then(|value| value.get("severity"))
                .and_then(|value| value.as_str())
                .unwrap_or("WARNING");
            let message = extra
                .and_then(|value| value.get("message"))
                .and_then(|value| value.as_str())
                .unwrap_or("Semgrep finding");
            let serious = check_id.contains("secret") || severity == "ERROR";
            findings.push(Finding {
                id: format!("semgrep:{check_id}:{path}"),
                check: "semgrep".into(),
                severity: if serious {
                    Severity::Serious
                } else {
                    Severity::Warning
                },
                title: if serious {
                    "Serious source finding".into()
                } else {
                    "Source warning".into()
                },
                detail: format!("{message} ({path})"),
            });
        }
    }
    Ok(findings)
}
