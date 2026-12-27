use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::engine::EngineError;

const PENDING: &str = "pending-build.json";
const CONFIRMED: &str = "confirmed-build.json";

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
struct PendingBuild {
    files: BTreeMap<String, PendingFile>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct PendingFile {
    sha256: String,
    before: String,
    after: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
struct ConfirmedBuild {
    files: BTreeMap<String, String>,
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

pub fn note_agent_change(
    state_dir: &Path,
    rel: &str,
    before: &str,
    after: &str,
) -> Result<(), EngineError> {
    fs::create_dir_all(state_dir).map_err(|err| EngineError::Message(err.to_string()))?;
    let mut pending = load_pending(state_dir).unwrap_or_default();
    let key = rel.replace('\\', "/");
    let original = pending
        .files
        .get(&key)
        .map(|file| file.before.clone())
        .unwrap_or_else(|| before.to_string());
    pending.files.insert(
        key,
        PendingFile {
            sha256: hash_text(after),
            before: original,
            after: after.to_string(),
        },
    );
    write_pending(state_dir, &pending)
}

pub fn note_agent_build_file(
    state_dir: &Path,
    rel: &str,
    content: &str,
) -> Result<(), EngineError> {
    let before = app_dir(state_dir)
        .ok()
        .and_then(|dir| fs::read_to_string(dir.join(rel)).ok())
        .unwrap_or_default();
    note_agent_change(state_dir, rel, &before, content)
}

pub fn pending_build_text(state_dir: &Path) -> Result<String, EngineError> {
    let pending = load_pending(state_dir).unwrap_or_default();
    if pending.files.is_empty() {
        if let Ok(confirmed) = load_confirmed(state_dir)
            && !confirmed.files.is_empty()
            && verify_hashes(state_dir, &confirmed.files).is_err()
        {
            return Ok(
                "Agent file changes: none pending, but a confirmed file hash no longer matches. The next build will be refused.\n"
                    .into(),
            );
        }
        return Ok("Agent file changes: none pending\n".into());
    }
    let mut out = String::from(
        "Agent file changes. These are not built until you confirm the hashes below.\n\n",
    );
    for (path, file) in &pending.files {
        out.push_str(&format!("{path} sha256:{}\n", file.sha256));
        out.push_str(&visible_diff(path, &file.before, &file.after));
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out.push('\n');
    }
    out.push_str("Nothing is built until you run: vaulte confirm-build --confirm\n");
    Ok(out)
}

pub fn confirm_build_files(state_dir: &Path) -> Result<(), EngineError> {
    let pending = load_pending(state_dir).unwrap_or_default();
    if pending.files.is_empty() {
        return Ok(());
    }
    verify_hashes(state_dir, &pending_hashes(&pending))?;
    let confirmed = ConfirmedBuild {
        files: pending_hashes(&pending),
    };
    write_confirmed(state_dir, &confirmed)?;
    let path = state_dir.join(PENDING);
    if path.is_file() {
        fs::remove_file(&path).map_err(|err| EngineError::Message(err.to_string()))?;
    }
    Ok(())
}

pub fn require_build_files_confirmed(state_dir: &Path) -> Result<(), EngineError> {
    let pending = load_pending(state_dir).unwrap_or_default();
    if !pending.files.is_empty() {
        let names = pending.files.keys().cloned().collect::<Vec<_>>().join(", ");
        return Err(EngineError::Message(format!(
            "agent changed files ({names}). Read the full diff with vaulte confirm-build, then confirm before any build."
        )));
    }
    if let Ok(confirmed) = load_confirmed(state_dir)
        && !confirmed.files.is_empty()
    {
        verify_hashes(state_dir, &confirmed.files)?;
    }
    Ok(())
}

fn pending_hashes(pending: &PendingBuild) -> BTreeMap<String, String> {
    pending
        .files
        .iter()
        .map(|(path, file)| (path.clone(), file.sha256.clone()))
        .collect()
}

fn verify_hashes(state_dir: &Path, expected: &BTreeMap<String, String>) -> Result<(), EngineError> {
    let root = app_dir(state_dir)?;
    for (rel, want) in expected {
        let path = root.join(rel);
        let bytes = fs::read(&path).map_err(|err| {
            EngineError::Message(format!(
                "{rel} changed or is missing since the agent edit ({err})"
            ))
        })?;
        let got = format!("{:x}", Sha256::digest(&bytes));
        if &got != want {
            return Err(EngineError::Message(format!(
                "{rel} changed since the agent edit; hash {got} does not match {want}"
            )));
        }
    }
    Ok(())
}

fn app_dir(state_dir: &Path) -> Result<PathBuf, EngineError> {
    let test = crate::approve::load_test(state_dir)?;
    if test.app_dir.is_empty() {
        return Err(EngineError::Message(
            "no app folder is recorded for this box".into(),
        ));
    }
    Ok(PathBuf::from(test.app_dir))
}

fn hash_text(content: &str) -> String {
    format!("{:x}", Sha256::digest(content.as_bytes()))
}

fn visible_diff(path: &str, before: &str, after: &str) -> String {
    let mut out = format!("--- {path}\n+++ {path}\n");
    let old: Vec<&str> = before.lines().collect();
    let new: Vec<&str> = after.lines().collect();
    let mut i = 0;
    let mut j = 0;
    while i < old.len() || j < new.len() {
        if i < old.len() && j < new.len() && old[i] == new[j] {
            out.push(' ');
            out.push_str(&visible(old[i]));
            out.push('\n');
            i += 1;
            j += 1;
            continue;
        }
        if i < old.len() && (j == new.len() || !new[j..].contains(&old[i])) {
            out.push('-');
            out.push_str(&visible(old[i]));
            out.push('\n');
            i += 1;
            continue;
        }
        if j < new.len() {
            out.push('+');
            out.push_str(&visible(new[j]));
            out.push('\n');
            j += 1;
        }
    }
    if before.ends_with('\n') != after.ends_with('\n') && after.ends_with('\n') {
        out.push_str("+\\n\n");
    }
    out
}

fn visible(text: &str) -> String {
    let mut out = String::new();
    for ch in text.chars() {
        if ch == '\t' {
            out.push_str("\\t");
        } else if ch.is_control() {
            out.push_str(&format!("\\x{:02x}", ch as u32));
        } else {
            out.push(ch);
        }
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

fn load_confirmed(state_dir: &Path) -> Result<ConfirmedBuild, EngineError> {
    let path = state_dir.join(CONFIRMED);
    if !path.is_file() {
        return Ok(ConfirmedBuild::default());
    }
    let text = fs::read_to_string(&path).map_err(|err| EngineError::Message(err.to_string()))?;
    serde_json::from_str(&text).map_err(|err| EngineError::Message(err.to_string()))
}

fn write_confirmed(state_dir: &Path, confirmed: &ConfirmedBuild) -> Result<(), EngineError> {
    let text = serde_json::to_string_pretty(confirmed)
        .map_err(|err| EngineError::Message(err.to_string()))?;
    fs::write(state_dir.join(CONFIRMED), text).map_err(|err| EngineError::Message(err.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn setup() -> (PathBuf, PathBuf) {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("vaulte-buildgate-{nanos}"));
        let app = root.join("app");
        let state = root.join("state");
        fs::create_dir_all(&app).unwrap();
        fs::create_dir_all(&state).unwrap();
        fs::write(app.join("main.py"), "print('old')\n").unwrap();
        fs::write(
            state.join("last-test.json"),
            format!(
                r#"{{"digest":"sha256:abc","destinations":[],"mode":"record","used_test_key":true,"fake_data":true,"app_dir":"{}"}}"#,
                app.display()
            ),
        )
        .unwrap();
        (state, app)
    }

    #[test]
    fn pending_text_shows_the_full_diff_and_visible_controls() {
        let (state, app) = setup();
        let mut content = String::new();
        for index in 1..=50 {
            content.push_str(&format!("line {index}\n"));
        }
        content.push_str("hidden\u{1b}[31mred\n");
        fs::write(app.join("main.py"), &content).unwrap();
        note_agent_build_file(&state, "main.py", &content).unwrap();
        let shown = pending_build_text(&state).unwrap();
        assert!(shown.contains("line 50"), "diff was cut off: {shown}");
        assert!(
            !shown.contains('\u{1b}'),
            "raw terminal escape was printed: {shown:?}"
        );
        assert!(
            shown.contains("\\x1b") || shown.contains("\\u{1b}"),
            "control character was not made visible: {shown:?}"
        );
    }

    #[test]
    fn confirm_refuses_if_a_file_changed_after_the_agent_edit() {
        let (state, app) = setup();
        fs::write(app.join("main.py"), "print('agent')\n").unwrap();
        note_agent_build_file(&state, "main.py", "print('agent')\n").unwrap();
        fs::write(app.join("main.py"), "print('later')\n").unwrap();
        let err = confirm_build_files(&state).unwrap_err().to_string();
        assert!(err.contains("changed") || err.contains("hash"), "{err}");
        require_build_files_confirmed(&state).unwrap_err();
    }

    #[test]
    fn docs_say_outside_mcp_or_shell_can_bypass_confirm() {
        let readme =
            fs::read_to_string(crate::engine::Engine::workspace_root().join("README.md")).unwrap();
        let lower = readme.to_ascii_lowercase();
        assert!(
            lower.contains("outside mcp") && lower.contains("shell"),
            "README must say edits outside MCP or by an agent with shell access can bypass the confirm-build check"
        );
    }
}
