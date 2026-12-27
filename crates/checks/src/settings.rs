use std::fs;
use std::path::Path;

use crate::{CheckError, Finding, Severity};

const SECRET_NAMES: &[&str] = &[
    ".env",
    "id_rsa",
    "id_ed25519",
    "credentials.json",
    "secrets.json",
    "secret.key",
];

const DB_PORTS: &[&str] = &["5432", "3306", "6379", "27017", "9200", "5984"];

pub fn run(app_dir: &Path) -> Result<Vec<Finding>, CheckError> {
    if !app_dir.is_dir() {
        return Err(CheckError::Message(format!(
            "app folder {} is missing",
            app_dir.display()
        )));
    }
    let mut findings = Vec::new();
    walk(app_dir, app_dir, &mut findings)?;
    Ok(findings)
}

fn walk(root: &Path, dir: &Path, findings: &mut Vec<Finding>) -> Result<(), CheckError> {
    let entries = fs::read_dir(dir).map_err(|err| CheckError::Message(err.to_string()))?;
    for entry in entries {
        let entry = entry.map_err(|err| CheckError::Message(err.to_string()))?;
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == ".git" || name == "target" || name == "__pycache__" || name == ".vaulte" {
            continue;
        }
        if path.is_dir() {
            walk(root, &path, findings)?;
            continue;
        }
        inspect_file(root, &path, &name, findings)?;
    }
    Ok(())
}

fn inspect_file(
    root: &Path,
    path: &Path,
    name: &str,
    findings: &mut Vec<Finding>,
) -> Result<(), CheckError> {
    let rel = relative(root, path);
    let lower = name.to_ascii_lowercase();
    if SECRET_NAMES.contains(&lower.as_str())
        || lower.starts_with(".env.")
        || lower.ends_with(".pem")
        || lower.ends_with(".key")
        || lower.ends_with(".age")
        || lower == "age-identity"
    {
        findings.push(Finding {
            id: format!("settings.secret-file:{rel}"),
            check: "settings".into(),
            severity: Severity::Serious,
            title: "Secret file in the app folder".into(),
            detail: format!("{rel} looks like a secret file. The value is not shown."),
        });
    }

    let Ok(text) = fs::read_to_string(path) else {
        return Ok(());
    };
    if looks_like_secret(&text) {
        findings.push(Finding {
            id: format!("settings.secret-text:{rel}"),
            check: "settings".into(),
            severity: Severity::Serious,
            title: "Secret-like text in the app folder".into(),
            detail: format!(
                "{rel} contains a private key or access key pattern. The value is not shown."
            ),
        });
    }
    if text.contains("DEBUG = True")
        || text.contains("DEBUG=True")
        || text.contains("debug=True")
        || text.contains("FLASK_DEBUG=1")
        || text.contains("FLASK_ENV=development")
    {
        findings.push(Finding {
            id: format!("settings.debug:{rel}"),
            check: "settings".into(),
            severity: Severity::Warning,
            title: "Debug mode is on".into(),
            detail: format!("{rel} turns on a debug mode."),
        });
    }
    if text.contains("0.0.0.0") {
        findings.push(Finding {
            id: format!("settings.bind-all:{rel}"),
            check: "settings".into(),
            severity: Severity::Warning,
            title: "App listens on all interfaces".into(),
            detail: format!(
                "{rel} binds to 0.0.0.0. The box still publishes only the localhost door."
            ),
        });
    }
    if is_compose_name(&lower) {
        findings.extend(compose_findings(&rel, &text));
    }
    if lower == "dockerfile"
        && text
            .lines()
            .any(|line| line.trim() == "USER root" || line.trim() == "USER 0")
    {
        findings.push(Finding {
            id: format!("settings.root-user:{rel}"),
            check: "settings".into(),
            severity: Severity::Warning,
            title: "Dockerfile asks for root".into(),
            detail: format!(
                "{rel} sets USER root. The runner still starts the app as a non-root user."
            ),
        });
    }
    if lower == "dockerfile" {
        for port in DB_PORTS {
            if text.contains(&format!("EXPOSE {port}")) {
                findings.push(Finding {
                    id: format!("settings.db-expose:{rel}:{port}"),
                    check: "settings".into(),
                    severity: Severity::Warning,
                    title: "Database port is exposed in the image".into(),
                    detail: format!("{rel} exposes database port {port}."),
                });
            }
        }
    }
    Ok(())
}

fn compose_findings(rel: &str, text: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    if text.contains("privileged: true") || text.contains("privileged:true") {
        findings.push(Finding {
            id: format!("settings.privileged:{rel}"),
            check: "settings".into(),
            severity: Severity::Serious,
            title: "Compose file asks for privileged mode".into(),
            detail: format!("{rel} sets privileged: true."),
        });
    }
    for port in DB_PORTS {
        let published = text.contains(&format!("{port}:{port}"))
            || text.contains(&format!("\"{port}:{port}\""))
            || text.contains(&format!("'{port}:{port}'"));
        let localhost_only = text.contains(&format!("127.0.0.1:{port}:{port}"));
        if published && !localhost_only {
            findings.push(Finding {
                id: format!("settings.public-db:{rel}:{port}"),
                check: "settings".into(),
                severity: Severity::Serious,
                title: "Public database port".into(),
                detail: format!("{rel} publishes database port {port} beyond localhost."),
            });
        }
    }
    findings
}

fn looks_like_secret(text: &str) -> bool {
    text.contains("BEGIN PRIVATE KEY")
        || text.contains("BEGIN RSA PRIVATE KEY")
        || text.contains("BEGIN OPENSSH PRIVATE KEY")
        || text.contains("BEGIN EC PRIVATE KEY")
        || text.contains("AWS_SECRET_ACCESS_KEY")
        || text.contains("AGE-SECRET-KEY-")
        || has_aws_access_key(text)
}

fn has_aws_access_key(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.windows(20).any(|window| {
        window.starts_with(b"AKIA") && window.iter().all(|byte| byte.is_ascii_alphanumeric())
    })
}

fn is_compose_name(name: &str) -> bool {
    matches!(
        name,
        "docker-compose.yml" | "docker-compose.yaml" | "compose.yml" | "compose.yaml"
    )
}

fn relative(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}
