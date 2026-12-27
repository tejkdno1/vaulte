use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::engine::EngineError;

const PENDING: &str = "pending-build.json";

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
struct PendingBuild {
    files: BTreeMap<String, PendingFile>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct PendingFile {
    sha256: String,
    preview: String,
}

pub fn is_build_file(rel: &str) -> bool {
    let name = Path::new(rel)
        .file_name()
        .and_then(|item| item.to_str())
        .unwrap_or(rel)
        .to_ascii_lowercase();
    matches!(
        name.as_str(),
        "dockerfile"
            | "containerfile"
            | "requirements.txt"
            | "requirements-dev.txt"
            | "pyproject.toml"
            | "poetry.lock"
            | "pipfile"
            | "pipfile.lock"
            | "setup.py"
            | "setup.cfg"
            | "package.json"
            | "package-lock.json"
            | "yarn.lock"
            | "pnpm-lock.yaml"
            | "bun.lock"
            | "bun.lockb"
            | "cargo.toml"
            | "cargo.lock"
            | "go.mod"
            | "go.sum"
            | "gemfile"
            | "gemfile.lock"
            | "pom.xml"
            | "build.gradle"
            | "build.gradle.kts"
            | "composer.json"
            | "composer.lock"
    ) || name.starts_with("dockerfile.")
        || (name.starts_with("requirements") && name.ends_with(".txt"))
}

pub fn note_agent_build_file(
    state_dir: &Path,
    rel: &str,
    content: &str,
) -> Result<(), EngineError> {
    if !is_build_file(rel) {
        return Ok(());
    }
    fs::create_dir_all(state_dir).map_err(|err| EngineError::Message(err.to_string()))?;
    let mut pending = load_pending(state_dir).unwrap_or_default();
    pending.files.insert(
        rel.replace('\\', "/"),
        PendingFile {
            sha256: format!("{:x}", Sha256::digest(content.as_bytes())),
            preview: preview(content),
        },
    );
    write_pending(state_dir, &pending)
}

pub fn pending_build_text(state_dir: &Path) -> Result<String, EngineError> {
    let pending = load_pending(state_dir).unwrap_or_default();
    if pending.files.is_empty() {
        return Ok("Build files: none pending\n".into());
    }
    let mut out = String::from(
        "Agent edits to Dockerfile or dependency files. These are not built until you confirm.\n\n",
    );
    for (path, file) in &pending.files {
        out.push_str(&format!("{path} sha256:{}\n", file.sha256));
        out.push_str(&file.preview);
        if !file.preview.ends_with('\n') {
            out.push('\n');
        }
        out.push('\n');
    }
    out.push_str("Nothing is built until you run: vaulte confirm-build --confirm\n");
    Ok(out)
}

pub fn confirm_build_files(state_dir: &Path) -> Result<(), EngineError> {
    let path = state_dir.join(PENDING);
    if path.is_file() {
        fs::remove_file(&path).map_err(|err| EngineError::Message(err.to_string()))?;
    }
    Ok(())
}

pub fn require_build_files_confirmed(state_dir: &Path) -> Result<(), EngineError> {
    let pending = load_pending(state_dir).unwrap_or_default();
    if pending.files.is_empty() {
        return Ok(());
    }
    let names = pending.files.keys().cloned().collect::<Vec<_>>().join(", ");
    Err(EngineError::Message(format!(
        "agent changed build files ({names}). Read them with vaulte confirm-build, then confirm before any build."
    )))
}

fn preview(content: &str) -> String {
    let mut out = String::new();
    for (index, line) in content.lines().take(40).enumerate() {
        if index > 0 {
            out.push('\n');
        }
        out.push_str(line);
    }
    if content.lines().count() > 40 {
        out.push_str("\n...");
    }
    out
}

fn load_pending(state_dir: &Path) -> Result<PendingBuild, EngineError> {
    let path = state_dir.join(PENDING);
    if !path.is_file() {
        return Ok(PendingBuild::default());
    }
    let text = fs::read_to_string(&path).map_err(|err| EngineError::Message(err.to_string()))?;
    serde_json::from_str(&text).map_err(|err| EngineError::Message(err.to_string()))
}

fn write_pending(state_dir: &Path, pending: &PendingBuild) -> Result<(), EngineError> {
    let text = serde_json::to_string_pretty(pending)
        .map_err(|err| EngineError::Message(err.to_string()))?;
    fs::write(state_dir.join(PENDING), text).map_err(|err| EngineError::Message(err.to_string()))
}
