use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::engine::EngineError;

const PENDING: &str = "pending-build.json";
const CONFIRMED: &str = "confirmed-build.json";
const DELETED: &str = "deleted";

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
struct PendingBuild {
    files: BTreeMap<String, PendingFile>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct PendingFile {
    sha256: String,
    before: String,
    after: String,
    #[serde(default)]
    removed: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
struct ConfirmedBuild {
    files: BTreeMap<String, String>,
    #[serde(default)]
    snapshots: BTreeMap<String, PendingFile>,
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
    let key = normalize_rel(rel)?;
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
            removed: false,
        },
    );
    write_pending(state_dir, &pending)
}

pub fn note_agent_build_file(
    state_dir: &Path,
    rel: &str,
    content: &str,
) -> Result<(), EngineError> {
    let key = normalize_rel(rel)?;
    let before = app_dir(state_dir)
        .ok()
        .and_then(|dir| fs::read_to_string(dir.join(&key)).ok())
        .unwrap_or_default();
    note_agent_change(state_dir, &key, &before, content)
}

pub fn pending_build_text(state_dir: &Path) -> Result<String, EngineError> {
    reopen_stale_confirmation(state_dir)?;
    let mut pending = load_pending(state_dir).unwrap_or_default();
    if !pending.files.is_empty() && refresh_pending_from_disk(state_dir, &mut pending)? {
        write_pending(state_dir, &pending)?;
    }
    if pending.files.is_empty() {
        return Ok("Agent file changes: none pending\n".into());
    }
    let mut out = String::from(
        "Agent file changes. These are not built until you confirm the hashes below.\n\n",
    );
    for (path, file) in &pending.files {
        out.push_str(&format!("{path} sha256:{}\n", file.sha256));
        if file.removed {
            out.push_str(&visible_removed(path, &file.before));
        } else {
            out.push_str(&visible_diff(path, &file.before, &file.after));
        }
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out.push('\n');
    }
    out.push_str(&format!("Confirm code: {}\n", confirm_code(&pending)));
    out.push_str("Nothing is built until you run: vaulte confirm-build --confirm --code CODE\n");
    Ok(out)
}

pub fn consume_build_confirmation(state_dir: &Path) -> Result<(), EngineError> {
    let path = state_dir.join(CONFIRMED);
    if path.is_file() {
        fs::remove_file(&path).map_err(|err| EngineError::Message(err.to_string()))?;
    }
    Ok(())
}

pub fn confirm_build_files(state_dir: &Path, code: &str) -> Result<(), EngineError> {
    reopen_stale_confirmation(state_dir)?;
    let mut pending = load_pending(state_dir).unwrap_or_default();
    if pending.files.is_empty() {
        return Err(EngineError::Message("nothing pending to confirm".into()));
    }
    if refresh_pending_from_disk(state_dir, &mut pending)? {
        write_pending(state_dir, &pending)?;
        return Err(EngineError::Message(
            "files changed since the diff was shown; read the new diff and confirm the new code"
                .into(),
        ));
    }
    let want = confirm_code(&pending);
    if code.trim() != want {
        return Err(EngineError::Message(format!(
            "confirm code does not match what was shown; expected {want}"
        )));
    }
    verify_pending(state_dir, &pending)?;
    let confirmed = ConfirmedBuild {
        files: pending_hashes(&pending),
        snapshots: pending.files.clone(),
    };
    write_confirmed(state_dir, &confirmed)?;
    let path = state_dir.join(PENDING);
    if path.is_file() {
        fs::remove_file(&path).map_err(|err| EngineError::Message(err.to_string()))?;
    }
    Ok(())
}

pub fn require_build_files_confirmed(state_dir: &Path) -> Result<(), EngineError> {
    reopen_stale_confirmation(state_dir)?;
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
        verify_confirmed(state_dir, &confirmed)?;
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

fn verify_pending(state_dir: &Path, pending: &PendingBuild) -> Result<(), EngineError> {
    verify_confirmed(
        state_dir,
        &ConfirmedBuild {
            files: pending_hashes(pending),
            snapshots: pending.files.clone(),
        },
    )
}

fn verify_confirmed(state_dir: &Path, confirmed: &ConfirmedBuild) -> Result<(), EngineError> {
    let root = app_dir(state_dir)?;
    for (rel, want) in &confirmed.files {
        let removed = confirmed
            .snapshots
            .get(rel)
            .map(|file| file.removed)
            .unwrap_or(want == DELETED);
        let path = root.join(rel);
        if removed {
            if path.exists() {
                return Err(EngineError::Message(format!(
                    "{rel} changed since the agent edit; the removed file is back"
                )));
            }
            continue;
        }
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

fn reopen_stale_confirmation(state_dir: &Path) -> Result<(), EngineError> {
    let confirmed = load_confirmed(state_dir).unwrap_or_default();
    if confirmed.files.is_empty() {
        return Ok(());
    }
    if verify_confirmed(state_dir, &confirmed).is_ok() {
        return Ok(());
    }
    let mut pending = load_pending(state_dir).unwrap_or_default();
    let root = app_dir(state_dir)?;
    for (rel, hash) in &confirmed.files {
        let snapshot = confirmed
            .snapshots
            .get(rel)
            .cloned()
            .unwrap_or(PendingFile {
                sha256: hash.clone(),
                before: String::new(),
                after: String::new(),
                removed: hash == DELETED,
            });
        let mut file = snapshot;
        file.before = if file.removed {
            String::new()
        } else {
            file.after.clone()
        };
        apply_disk_state(&root, rel, &mut file);
        pending.files.insert(rel.clone(), file);
    }
    write_pending(state_dir, &pending)?;
    consume_build_confirmation(state_dir)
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

fn normalize_rel(rel: &str) -> Result<String, EngineError> {
    let rel = rel.replace('\\', "/");
    let mut parts = Vec::new();
    for part in rel.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return Err(EngineError::Message(format!(
                "refusing path outside the app folder: {rel}"
            )));
        }
        parts.push(part);
    }
    if parts.is_empty() {
        return Err(EngineError::Message("refusing an empty app path".into()));
    }
    Ok(parts.join("/"))
}

fn confirm_code(pending: &PendingBuild) -> String {
    let mut payload = String::new();
    for (path, file) in &pending.files {
        payload.push_str(path);
        payload.push('\0');
        payload.push_str(&file.sha256);
        payload.push('\n');
    }
    let digest = format!("{:x}", Sha256::digest(payload.as_bytes()));
    digest.chars().take(8).collect()
}

fn refresh_pending_from_disk(
    state_dir: &Path,
    pending: &mut PendingBuild,
) -> Result<bool, EngineError> {
    let root = app_dir(state_dir)?;
    let mut changed = false;
    for (rel, file) in pending.files.iter_mut() {
        let before_hash = file.sha256.clone();
        let before_removed = file.removed;
        apply_disk_state(&root, rel, file);
        if file.sha256 != before_hash || file.removed != before_removed {
            changed = true;
        }
    }
    Ok(changed)
}

fn apply_disk_state(root: &Path, rel: &str, file: &mut PendingFile) {
    let path = root.join(rel);
    if !path.exists() {
        file.removed = true;
        file.after.clear();
        file.sha256 = DELETED.into();
        return;
    }
    let bytes = fs::read(&path).unwrap_or_default();
    file.removed = false;
    file.sha256 = format!("{:x}", Sha256::digest(&bytes));
    file.after = String::from_utf8_lossy(&bytes).into_owned();
}

fn visible_removed(path: &str, before: &str) -> String {
    let mut out = format!("--- {path}\n+++ {path}\nremoved\n");
    for line in before.lines() {
        out.push('-');
        out.push_str(&visible(line));
        out.push('\n');
    }
    out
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
        } else if is_invisible_or_bidi(ch) {
            out.push_str(&format!("\\u{{{:x}}}", ch as u32));
        } else {
            out.push(ch);
        }
    }
    out
}

fn is_invisible_or_bidi(ch: char) -> bool {
    matches!(
        ch,
        '\u{00ad}'
            | '\u{061c}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{feff}'
    )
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
        let err = confirm_build_files(&state, "unused")
            .unwrap_err()
            .to_string();
        assert!(err.contains("changed") || err.contains("hash"), "{err}");
        require_build_files_confirmed(&state).unwrap_err();
    }

    #[test]
    fn confirmation_applies_once_and_later_owner_edits_do_not_lock() {
        let (state, app) = setup();
        fs::write(app.join("main.py"), "print('agent')\n").unwrap();
        note_agent_build_file(&state, "main.py", "print('agent')\n").unwrap();
        let shown = pending_build_text(&state).unwrap();
        let code = confirm_code_from(&shown);
        confirm_build_files(&state, &code).unwrap();
        require_build_files_confirmed(&state).unwrap();
        consume_build_confirmation(&state).unwrap();
        fs::write(app.join("main.py"), "print('owner')\n").unwrap();
        require_build_files_confirmed(&state).unwrap();
    }

    #[test]
    fn confirm_requires_the_shown_code_and_refuses_a_stale_one() {
        let (state, app) = setup();
        fs::write(app.join("main.py"), "print('agent')\n").unwrap();
        note_agent_build_file(&state, "main.py", "print('agent')\n").unwrap();
        let shown = pending_build_text(&state).unwrap();
        assert!(shown.contains("Confirm code:"), "{shown}");
        let code = confirm_code_from(&shown);
        confirm_build_files(&state, "nope").unwrap_err();
        fs::write(app.join("main.py"), "print('changed-again')\n").unwrap();
        let err = confirm_build_files(&state, &code).unwrap_err().to_string();
        assert!(err.contains("changed") || err.contains("code"), "{err}");
        let fresh = pending_build_text(&state).unwrap();
        assert!(fresh.contains("print('changed-again')"), "{fresh}");
        let new_code = confirm_code_from(&fresh);
        assert_ne!(new_code, code);
    }

    #[test]
    fn one_file_has_one_normalized_pending_entry() {
        let (state, app) = setup();
        fs::write(app.join("main.py"), "print('one')\n").unwrap();
        note_agent_build_file(&state, "./main.py", "print('one')\n").unwrap();
        note_agent_build_file(&state, "main.py", "print('two')\n").unwrap();
        fs::write(app.join("main.py"), "print('two')\n").unwrap();
        let shown = pending_build_text(&state).unwrap();
        let entries = shown.matches("sha256:").count();
        assert_eq!(entries, 1, "path variants created extra entries: {shown}");
        assert!(shown.contains("main.py"), "{shown}");
        assert!(!shown.contains("./main.py"), "{shown}");
    }

    #[test]
    fn pending_text_escapes_bidi_and_zero_width_characters() {
        let (state, app) = setup();
        let content = "safe\u{202e}txt\u{200b}end\n";
        fs::write(app.join("main.py"), content).unwrap();
        note_agent_build_file(&state, "main.py", content).unwrap();
        let shown = pending_build_text(&state).unwrap();
        assert!(
            !shown.contains('\u{202e}'),
            "raw bidi override was printed: {shown:?}"
        );
        assert!(
            !shown.contains('\u{200b}'),
            "raw zero-width space was printed: {shown:?}"
        );
        assert!(
            shown.contains("\\u{202e}") && shown.contains("\\u{200b}"),
            "bidi or zero-width character was not escaped: {shown:?}"
        );
    }

    fn confirm_code_from(shown: &str) -> String {
        shown
            .lines()
            .find_map(|line| line.strip_prefix("Confirm code: "))
            .unwrap_or("")
            .trim()
            .to_string()
    }

    #[test]
    fn change_after_confirmation_discards_it_and_asks_for_a_new_code() {
        let (state, app) = setup();
        fs::write(app.join("main.py"), "print('agent')\n").unwrap();
        note_agent_build_file(&state, "main.py", "print('agent')\n").unwrap();
        let shown = pending_build_text(&state).unwrap();
        let code = confirm_code_from(&shown);
        confirm_build_files(&state, &code).unwrap();
        fs::write(app.join("main.py"), "print('after-confirm')\n").unwrap();
        require_build_files_confirmed(&state).unwrap_err();
        let fresh = pending_build_text(&state).unwrap();
        assert!(
            fresh.contains("print('after-confirm')"),
            "new diff was not shown: {fresh}"
        );
        assert!(fresh.contains("Confirm code:"), "{fresh}");
        let new_code = confirm_code_from(&fresh);
        assert_ne!(new_code, code);
        confirm_build_files(&state, &code).unwrap_err();
        confirm_build_files(&state, &new_code).unwrap();
        require_build_files_confirmed(&state).unwrap();
    }

    #[test]
    fn confirm_does_not_succeed_when_nothing_was_pending() {
        let (state, _) = setup();
        let err = confirm_build_files(&state, "abcd1234")
            .unwrap_err()
            .to_string();
        assert!(err.contains("nothing") || err.contains("pending"), "{err}");
    }

    #[test]
    fn deleted_file_is_shown_as_removed_and_can_be_confirmed() {
        let (state, app) = setup();
        fs::write(app.join("main.py"), "print('agent')\n").unwrap();
        note_agent_build_file(&state, "main.py", "print('agent')\n").unwrap();
        fs::remove_file(app.join("main.py")).unwrap();
        let shown = pending_build_text(&state).unwrap();
        assert!(
            shown.to_ascii_lowercase().contains("removed"),
            "deleted file was not shown as removed: {shown}"
        );
        let code = confirm_code_from(&shown);
        confirm_build_files(&state, &code).unwrap();
        require_build_files_confirmed(&state).unwrap();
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
