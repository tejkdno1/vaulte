use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;

use crate::{CheckError, CheckInput, Finding, Severity, docker_output, image_present};

pub fn scan_image(input: &CheckInput) -> Result<Vec<Finding>, CheckError> {
    if !image_present(&input.trivy_image) {
        return Err(CheckError::Message(
            "Trivy image is missing. Run scripts/install-scanners.sh first.".into(),
        ));
    }
    let tar = temp_tar(&input.workspace)?;
    let save = docker_output(&[
        "save",
        "-o",
        tar.to_str().unwrap_or("image.tar"),
        &input.digest,
    ])?;
    if !save.status.success() {
        let _ = fs::remove_file(&tar);
        return Err(CheckError::Message(format!(
            "could not export the tested image: {}",
            String::from_utf8_lossy(&save.stderr)
        )));
    }
    let cache = cache_dir(input)?;
    let result = run_trivy(
        input,
        &[
            "-v",
            &format!("{}:/scan/image.tar:ro", tar.display()),
            "-v",
            &format!("{}:/cache", cache.display()),
            &input.trivy_image,
            "image",
            "--input",
            "/scan/image.tar",
            "--cache-dir",
            "/cache",
            "--scanners",
            "vuln,secret",
            "--parallel",
            "1",
            "--format",
            "json",
            "--quiet",
            "--skip-version-check",
        ],
    );
    let _ = fs::remove_file(&tar);
    parse_report(result?, "trivy-image")
}

pub fn scan_fs(input: &CheckInput) -> Result<Vec<Finding>, CheckError> {
    if !image_present(&input.trivy_image) {
        return Err(CheckError::Message(
            "Trivy image is missing. Run scripts/install-scanners.sh first.".into(),
        ));
    }
    let cache = cache_dir(input)?;
    let output = run_trivy(
        input,
        &[
            "-v",
            &format!("{}:/src:ro", input.app_dir.display()),
            "-v",
            &format!("{}:/cache", cache.display()),
            &input.trivy_image,
            "fs",
            "--cache-dir",
            "/cache",
            "--scanners",
            "vuln,secret",
            "--parallel",
            "1",
            "--format",
            "json",
            "--quiet",
            "--skip-version-check",
            "/src",
        ],
    )?;
    parse_report(output, "trivy-fs")
}

fn run_trivy(input: &CheckInput, extra: &[&str]) -> Result<String, CheckError> {
    let _ = input;
    let mut args = vec![
        "run",
        "--rm",
        "--memory",
        "1g",
        "--cpus",
        "1",
        "--network",
        "bridge",
    ];
    args.extend_from_slice(extra);
    let output = docker_output(&args)?;
    if !output.status.success() {
        return Err(CheckError::Message(format!(
            "Trivy exited {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    String::from_utf8(output.stdout).map_err(|err| CheckError::Message(err.to_string()))
}

fn parse_report(text: String, check: &str) -> Result<Vec<Finding>, CheckError> {
    let value: Value = serde_json::from_str(&text)
        .map_err(|err| CheckError::Message(format!("Trivy did not return JSON: {err}")))?;
    let mut findings = Vec::new();
    let results = value
        .get("Results")
        .and_then(|item| item.as_array())
        .cloned()
        .unwrap_or_default();
    for result in results {
        let target = result
            .get("Target")
            .and_then(|item| item.as_str())
            .unwrap_or("image");
        if let Some(vulns) = result
            .get("Vulnerabilities")
            .and_then(|item| item.as_array())
        {
            for vuln in vulns {
                let id = vuln
                    .get("VulnerabilityID")
                    .and_then(|item| item.as_str())
                    .unwrap_or("unknown");
                let pkg = vuln
                    .get("PkgName")
                    .and_then(|item| item.as_str())
                    .unwrap_or("package");
                let severity = vuln
                    .get("Severity")
                    .and_then(|item| item.as_str())
                    .unwrap_or("UNKNOWN");
                let fixed = vuln
                    .get("FixedVersion")
                    .and_then(|item| item.as_str())
                    .unwrap_or("");
                let serious = severity == "CRITICAL" && !fixed.is_empty();
                findings.push(Finding {
                    id: format!("{check}:{id}:{pkg}"),
                    check: check.into(),
                    severity: if serious {
                        Severity::Serious
                    } else {
                        Severity::Warning
                    },
                    title: if serious {
                        "Critical vulnerability with a fix available".into()
                    } else {
                        format!("{severity} vulnerability")
                    },
                    detail: if fixed.is_empty() {
                        format!("{id} in {pkg} on {target}. No fix is listed.")
                    } else {
                        format!("{id} in {pkg} on {target}. Fix: {fixed}.")
                    },
                });
            }
        }
        if let Some(secrets) = result.get("Secrets").and_then(|item| item.as_array()) {
            for secret in secrets {
                let rule = secret
                    .get("RuleID")
                    .and_then(|item| item.as_str())
                    .unwrap_or("secret");
                let title = secret
                    .get("Title")
                    .and_then(|item| item.as_str())
                    .unwrap_or("Exposed secret");
                let severity = secret
                    .get("Severity")
                    .and_then(|item| item.as_str())
                    .unwrap_or("HIGH");
                let serious = matches!(severity, "HIGH" | "CRITICAL");
                findings.push(Finding {
                    id: format!("{check}:secret:{rule}:{target}"),
                    check: check.into(),
                    severity: if serious {
                        Severity::Serious
                    } else {
                        Severity::Warning
                    },
                    title: "Exposed secret".into(),
                    detail: format!("{title} in {target}. The value is not shown."),
                });
            }
        }
    }
    Ok(findings)
}

fn cache_dir(input: &CheckInput) -> Result<PathBuf, CheckError> {
    let dir = input.workspace.join(".vaulte").join("trivy-cache");
    fs::create_dir_all(&dir).map_err(|err| CheckError::Message(err.to_string()))?;
    Ok(dir)
}

fn temp_tar(workspace: &std::path::Path) -> Result<PathBuf, CheckError> {
    let dir = workspace.join("target").join("check-tars");
    fs::create_dir_all(&dir).map_err(|err| CheckError::Message(err.to_string()))?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|item| item.as_nanos())
        .unwrap_or(0);
    Ok(dir.join(format!("image-{nanos}.tar")))
}
