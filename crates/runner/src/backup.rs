use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use crate::engine::EngineError;
use crate::secrets::{runtime_secrets_dir, secrets_dir, state_key};

const RESTIC_VERSION: &str = "0.20.0";

pub fn backup_dest(state_dir: &Path, dest: Option<&Path>) -> PathBuf {
    if let Some(dest) = dest {
        return dest.to_path_buf();
    }
    if let Ok(dir) = std::env::var("VAULTE_BACKUP_DEST") {
        if !dir.trim().is_empty() {
            return PathBuf::from(dir);
        }
    }
    default_test_dest(state_dir)
}

pub fn backup_key_path(state_dir: &Path) -> PathBuf {
    backup_key_root()
        .join(state_key(state_dir))
        .join("restic-password")
}

/// Snapshot app data while the app is stopped, so the copy is not taken mid-write.
pub fn backup_app(state_dir: &Path, dest: Option<&Path>) -> Result<String, EngineError> {
    require_restic()?;
    refuse_if_running(state_dir)?;
    cleanup_runtime_if_stale(state_dir);
    let dest = backup_dest(state_dir, dest);
    refuse_backup_dest(state_dir, &dest)?;
    ensure_password(state_dir)?;
    ensure_repo(state_dir, &dest)?;
    let staging = make_staging(state_dir)?;
    let result = stage_snapshot(state_dir, &staging).and_then(|_| restic_backup(state_dir, &dest, &staging));
    let _ = fs::remove_dir_all(&staging);
    result
}

/// Restore the latest snapshot into a separate folder and verify the files.
pub fn restore_app(
    state_dir: &Path,
    dest: Option<&Path>,
    out: &Path,
) -> Result<(), EngineError> {
    require_restic()?;
    let dest = backup_dest(state_dir, dest);
    refuse_restore_out(state_dir, out)?;
    if out.exists() {
        let empty = out
            .read_dir()
            .map(|mut items| items.next().is_none())
            .unwrap_or(false);
        if !empty {
            return Err(EngineError::Message(
                "restore destination must be empty. Choose a new folder.".into(),
            ));
        }
    }
    fs::create_dir_all(out).map_err(|err| EngineError::Message(err.to_string()))?;
    set_mode(out, 0o700)?;
    restic_restore(state_dir, &dest, out)?;
    restic_check(state_dir, &dest)?;
    verify_restored(out)?;
    Ok(())
}

/// Overwrite live app data only after the owner confirms. Never the default restore path.
pub fn restore_live(
    state_dir: &Path,
    dest: Option<&Path>,
    confirm: bool,
) -> Result<(), EngineError> {
    if !confirm {
        return Err(EngineError::Message(
            "restoring over live data needs --confirm".into(),
        ));
    }
    refuse_if_running(state_dir)?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|item| item.as_nanos())
        .unwrap_or(0);
    let staging = std::env::temp_dir().join(format!("vaulte-restore-live-{nanos}"));
    restore_app(state_dir, dest, &staging)?;
    let result = replace_live(state_dir, &staging);
    let _ = fs::remove_dir_all(&staging);
    result
}

fn default_test_dest(state_dir: &Path) -> PathBuf {
    backup_home()
        .join("backup-test")
        .join(state_key(state_dir))
}

fn backup_home() -> PathBuf {
    if let Ok(dir) = std::env::var("VAULTE_BACKUP_HOME") {
        if !dir.trim().is_empty() {
            return PathBuf::from(dir);
        }
    }
    vaulte_support_dir()
}

fn backup_key_root() -> PathBuf {
    if let Ok(dir) = std::env::var("VAULTE_BACKUP_KEY_DIR") {
        if !dir.trim().is_empty() {
            return PathBuf::from(dir);
        }
    }
    vaulte_support_dir().join("backup-keys")
}

fn vaulte_support_dir() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
        PathBuf::from(home).join("Library/Application Support/Vaulte")
    }
    #[cfg(not(target_os = "macos"))]
    {
        PathBuf::from("/var/lib/vaulte")
    }
}

fn cache_dir() -> PathBuf {
    backup_home().join("restic-cache")
}

fn refuse_if_running(state_dir: &Path) -> Result<(), EngineError> {
    if app_container_running(state_dir) {
        return Err(EngineError::Message(
            "stop the app before backup or live restore so data is not copied mid-write".into(),
        ));
    }
    Ok(())
}

fn cleanup_runtime_if_stale(state_dir: &Path) {
    if runtime_secrets_dir(state_dir).exists() && !app_container_running(state_dir) {
        let _ = fs::remove_dir_all(runtime_secrets_dir(state_dir));
    }
}

fn app_container_running(state_dir: &Path) -> bool {
    let Ok(text) = fs::read_to_string(state_dir.join("running.json")) else {
        return false;
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
        return false;
    };
    let Some(name) = value.get("app").and_then(|item| item.as_str()) else {
        return false;
    };
    if name.is_empty() {
        return false;
    }
    let output = Command::new("docker")
        .args(["inspect", "-f", "{{.State.Running}}", name])
        .output();
    matches!(output, Ok(out) if String::from_utf8_lossy(&out.stdout).trim() == "true")
}

fn refuse_backup_dest(state_dir: &Path, dest: &Path) -> Result<(), EngineError> {
    if dest.as_os_str().is_empty() {
        return Err(EngineError::Message("backup destination is empty".into()));
    }
    let dest_text = dest.to_string_lossy();
    if dest_text.contains("://") {
        return Ok(());
    }
    if overlaps(dest, state_dir) || overlaps(dest, &state_dir.join("data")) {
        return Err(EngineError::Message(
            "backup destination must stay outside the app state and data folders".into(),
        ));
    }
    if overlaps(dest, &backup_key_path(state_dir)) {
        return Err(EngineError::Message(
            "backup destination must not hold the restic password".into(),
        ));
    }
    Ok(())
}

fn refuse_restore_out(state_dir: &Path, out: &Path) -> Result<(), EngineError> {
    if overlaps(out, &state_dir.join("data"))
        || overlaps(out, &secrets_dir(state_dir))
        || overlaps(out, state_dir)
    {
        return Err(EngineError::Message(
            "restore into a separate folder. Live data is left untouched.".into(),
        ));
    }
    Ok(())
}

fn overlaps(left: &Path, right: &Path) -> bool {
    let left = normalize_path(left);
    let right = normalize_path(right);
    left == right || left.starts_with(&right) || right.starts_with(&left)
}

fn normalize_path(path: &Path) -> PathBuf {
    if let Ok(canon) = path.canonicalize() {
        return canon;
    }
    if let Some(parent) = path.parent() {
        if let Ok(canon_parent) = parent.canonicalize() {
            if let Some(name) = path.file_name() {
                return canon_parent.join(name);
            }
        }
        let parent_norm = normalize_path(parent);
        if let Some(name) = path.file_name() {
            return parent_norm.join(name);
        }
    }
    path.to_path_buf()
}

fn ensure_password(state_dir: &Path) -> Result<(), EngineError> {
    let path = backup_key_path(state_dir);
    if path.is_file() {
        set_mode(&path, 0o600)?;
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|err| EngineError::Message(err.to_string()))?;
        set_mode(parent, 0o700)?;
    }
    let output = Command::new("openssl")
        .args(["rand", "-hex", "32"])
        .output()
        .map_err(|err| EngineError::Message(format!("openssl failed to start: {err}")))?;
    if !output.status.success() {
        return Err(EngineError::Message(
            "could not create a restic password".into(),
        ));
    }
    let mut file = fs::File::create(&path).map_err(|err| EngineError::Message(err.to_string()))?;
    let password = String::from_utf8_lossy(&output.stdout);
    file.write_all(password.trim().as_bytes())
        .map_err(|err| EngineError::Message(err.to_string()))?;
    set_mode(&path, 0o600)?;
    Ok(())
}

fn ensure_repo(state_dir: &Path, dest: &Path) -> Result<(), EngineError> {
    if repo_ready(state_dir, dest)? {
        return Ok(());
    }
    if !dest.to_string_lossy().contains("://") {
        fs::create_dir_all(dest).map_err(|err| EngineError::Message(err.to_string()))?;
        set_mode(dest, 0o700)?;
    }
    let output = restic_cmd(state_dir, dest)
        .args(["init"])
        .output()
        .map_err(|err| EngineError::Message(format!("restic failed to start: {err}")))?;
    if !output.status.success() && !repo_ready(state_dir, dest)? {
        return Err(EngineError::Message(restic_error("init", &output.stderr)));
    }
    Ok(())
}

fn repo_ready(state_dir: &Path, dest: &Path) -> Result<bool, EngineError> {
    let output = restic_cmd(state_dir, dest)
        .args(["cat", "config"])
        .output()
        .map_err(|err| EngineError::Message(format!("restic failed to start: {err}")))?;
    Ok(output.status.success())
}

fn make_staging(state_dir: &Path) -> Result<PathBuf, EngineError> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|item| item.as_nanos())
        .unwrap_or(0);
    let staging = backup_home()
        .join("backup-staging")
        .join(format!("{}-{nanos}", state_key(state_dir)));
    fs::create_dir_all(&staging).map_err(|err| EngineError::Message(err.to_string()))?;
    set_mode(&staging, 0o700)?;
    Ok(staging)
}

fn stage_snapshot(state_dir: &Path, staging: &Path) -> Result<(), EngineError> {
    let data_src = state_dir.join("data");
    let data_dst = staging.join("data");
    if data_src.is_dir() {
        copy_tree(&data_src, &data_dst)?;
    } else {
        fs::create_dir_all(&data_dst).map_err(|err| EngineError::Message(err.to_string()))?;
    }
    let secrets_src = secrets_dir(state_dir);
    if secrets_src.is_dir() {
        copy_ciphertext(&secrets_src, &staging.join("secrets"))?;
    }
    Ok(())
}

fn copy_tree(src: &Path, dst: &Path) -> Result<(), EngineError> {
    fs::create_dir_all(dst).map_err(|err| EngineError::Message(err.to_string()))?;
    for entry in fs::read_dir(src).map_err(|err| EngineError::Message(err.to_string()))? {
        let entry = entry.map_err(|err| EngineError::Message(err.to_string()))?;
        let path = entry.path();
        let name = entry.file_name();
        let name_text = name.to_string_lossy();
        if name_text == ".DS_Store"
            || name_text.ends_with("-wal")
            || name_text.ends_with("-shm")
            || name_text.ends_with("-journal")
        {
            continue;
        }
        let target = dst.join(&name);
        if path.is_dir() {
            copy_tree(&path, &target)?;
        } else if is_sqlite(&path) {
            sqlite_backup(&path, &target)?;
        } else {
            fs::copy(&path, &target).map_err(|err| EngineError::Message(err.to_string()))?;
        }
    }
    Ok(())
}

fn copy_ciphertext(src: &Path, dst: &Path) -> Result<(), EngineError> {
    fs::create_dir_all(dst).map_err(|err| EngineError::Message(err.to_string()))?;
    for entry in fs::read_dir(src).map_err(|err| EngineError::Message(err.to_string()))? {
        let entry = entry.map_err(|err| EngineError::Message(err.to_string()))?;
        let path = entry.path();
        let name = entry.file_name();
        let name_text = name.to_string_lossy();
        if name_text == "age-identity" || name_text == "restic-password" {
            continue;
        }
        let target = dst.join(&name);
        if path.is_dir() {
            copy_ciphertext(&path, &target)?;
        } else {
            fs::copy(&path, &target).map_err(|err| EngineError::Message(err.to_string()))?;
        }
    }
    Ok(())
}

fn is_sqlite(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|item| item.to_str()),
        Some("db") | Some("sqlite") | Some("sqlite3")
    )
}

fn sqlite_backup(src: &Path, dst: &Path) -> Result<(), EngineError> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).map_err(|err| EngineError::Message(err.to_string()))?;
    }
    let dst_quoted = dst.to_string_lossy().replace('\'', "''");
    let output = Command::new("sqlite3")
        .arg(src)
        .arg(format!(".backup '{dst_quoted}'"))
        .output()
        .map_err(|err| EngineError::Message(format!("sqlite3 failed to start: {err}")))?;
    if !output.status.success() || !dst.is_file() {
        return Err(EngineError::Message(
            "sqlite3 could not take a consistent copy of the database".into(),
        ));
    }
    let check = Command::new("sqlite3")
        .arg(dst)
        .arg("PRAGMA integrity_check;")
        .output()
        .map_err(|err| EngineError::Message(format!("sqlite3 failed to start: {err}")))?;
    let text = String::from_utf8_lossy(&check.stdout);
    if !text.trim().eq_ignore_ascii_case("ok") {
        return Err(EngineError::Message(
            "sqlite backup failed its integrity check".into(),
        ));
    }
    Ok(())
}

fn restic_backup(state_dir: &Path, dest: &Path, staging: &Path) -> Result<String, EngineError> {
    let output = restic_cmd(state_dir, dest)
        .current_dir(staging)
        .args(["backup", ".", "--json", "--tag", "vaulte"])
        .output()
        .map_err(|err| EngineError::Message(format!("restic failed to start: {err}")))?;
    if !output.status.success() {
        return Err(EngineError::Message(restic_error("backup", &output.stderr)));
    }
    snapshot_id(&output.stdout).ok_or_else(|| {
        EngineError::Message("restic backup finished without a snapshot id".into())
    })
}

fn restic_restore(state_dir: &Path, dest: &Path, out: &Path) -> Result<(), EngineError> {
    let output = restic_cmd(state_dir, dest)
        .args(["restore", "latest", "--target"])
        .arg(out)
        .output()
        .map_err(|err| EngineError::Message(format!("restic failed to start: {err}")))?;
    if !output.status.success() {
        return Err(EngineError::Message(restic_error("restore", &output.stderr)));
    }
    Ok(())
}

fn restic_check(state_dir: &Path, dest: &Path) -> Result<(), EngineError> {
    let output = restic_cmd(state_dir, dest)
        .args(["check"])
        .output()
        .map_err(|err| EngineError::Message(format!("restic failed to start: {err}")))?;
    if !output.status.success() {
        return Err(EngineError::Message(restic_error("check", &output.stderr)));
    }
    Ok(())
}

fn restic_cmd(state_dir: &Path, dest: &Path) -> Command {
    let mut command = Command::new(restic_bin().unwrap_or_else(|_| PathBuf::from("restic")));
    command
        .env_remove("RESTIC_PASSWORD")
        .env("RESTIC_PASSWORD_FILE", backup_key_path(state_dir))
        .env("RESTIC_CACHE_DIR", cache_dir())
        .arg("-r")
        .arg(dest);
    let _ = fs::create_dir_all(cache_dir());
    command
}

fn snapshot_id(stdout: &[u8]) -> Option<String> {
    for line in String::from_utf8_lossy(stdout).lines().rev() {
        let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if let Some(id) = value.get("snapshot_id").and_then(|item| item.as_str()) {
            return Some(id.to_string());
        }
    }
    None
}

fn verify_restored(out: &Path) -> Result<(), EngineError> {
    let data = out.join("data");
    if !data.is_dir() {
        return Err(EngineError::Message(
            "restored snapshot is missing the data folder".into(),
        ));
    }
    verify_sqlite_tree(&data)?;
    let hashes = hash_tree(out)?;
    if hashes.is_empty() {
        return Err(EngineError::Message(
            "restored snapshot has no files to verify".into(),
        ));
    }
    Ok(())
}

fn verify_sqlite_tree(path: &Path) -> Result<(), EngineError> {
    if !path.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(path).map_err(|err| EngineError::Message(err.to_string()))? {
        let entry = entry.map_err(|err| EngineError::Message(err.to_string()))?;
        let child = entry.path();
        if child.is_dir() {
            verify_sqlite_tree(&child)?;
        } else if is_sqlite(&child) {
            let check = Command::new("sqlite3")
                .arg(&child)
                .arg("PRAGMA integrity_check;")
                .output()
                .map_err(|err| EngineError::Message(format!("sqlite3 failed to start: {err}")))?;
            let text = String::from_utf8_lossy(&check.stdout);
            if !text.trim().eq_ignore_ascii_case("ok") {
                return Err(EngineError::Message(
                    "restored sqlite file failed its integrity check".into(),
                ));
            }
        }
    }
    Ok(())
}

fn hash_tree(root: &Path) -> Result<Vec<(String, String)>, EngineError> {
    let mut out = Vec::new();
    hash_walk(root, root, &mut out)?;
    out.sort();
    Ok(out)
}

fn hash_walk(
    root: &Path,
    path: &Path,
    out: &mut Vec<(String, String)>,
) -> Result<(), EngineError> {
    if path.is_file() {
        let bytes = fs::read(path).map_err(|err| EngineError::Message(err.to_string()))?;
        let digest = Sha256::digest(&bytes);
        let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
        let rel = path
            .strip_prefix(root)
            .unwrap_or(path)
            .to_string_lossy()
            .to_string();
        out.push((rel, hex));
        return Ok(());
    }
    if !path.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(path).map_err(|err| EngineError::Message(err.to_string()))? {
        let entry = entry.map_err(|err| EngineError::Message(err.to_string()))?;
        hash_walk(root, &entry.path(), out)?;
    }
    Ok(())
}

pub fn snapshot_matches_live(state_dir: &Path, restored: &Path) -> Result<bool, EngineError> {
    let staging = make_staging(state_dir)?;
    let result = stage_snapshot(state_dir, &staging).and_then(|_| {
        Ok(hash_tree(&staging)? == hash_tree(restored)?)
    });
    let _ = fs::remove_dir_all(&staging);
    result
}

fn replace_live(state_dir: &Path, restored: &Path) -> Result<(), EngineError> {
    let live_data = state_dir.join("data");
    let restored_data = restored.join("data");
    if restored_data.is_dir() {
        if live_data.exists() {
            fs::remove_dir_all(&live_data).map_err(|err| EngineError::Message(err.to_string()))?;
        }
        copy_tree(&restored_data, &live_data)?;
    }
    let live_secrets = secrets_dir(state_dir);
    let restored_secrets = restored.join("secrets");
    if restored_secrets.is_dir() {
        if live_secrets.exists() {
            fs::remove_dir_all(&live_secrets).map_err(|err| EngineError::Message(err.to_string()))?;
        }
        copy_ciphertext(&restored_secrets, &live_secrets)?;
    }
    Ok(())
}

fn require_restic() -> Result<(), EngineError> {
    restic_bin()?;
    Ok(())
}

fn restic_bin() -> Result<PathBuf, EngineError> {
    find_bin("restic")
}

fn find_bin(name: &str) -> Result<PathBuf, EngineError> {
    let path = PathBuf::from("/opt/homebrew/bin").join(name);
    if path.is_file() {
        return Ok(path);
    }
    let local = PathBuf::from("/usr/local/bin").join(name);
    if local.is_file() {
        return Ok(local);
    }
    which(name).ok_or_else(|| {
        EngineError::Message(format!(
            "{name} is missing. Install restic {RESTIC_VERSION} first."
        ))
    })
}

fn which(name: &str) -> Option<PathBuf> {
    let output = Command::new("which").arg(name).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if path.is_empty() {
        return None;
    }
    Some(PathBuf::from(path))
}

fn restic_error(action: &str, stderr: &[u8]) -> String {
    let text = String::from_utf8_lossy(stderr);
    let line = text
        .lines()
        .find(|item| !item.trim().is_empty())
        .unwrap_or("restic failed");
    format!("restic {action} failed: {line}")
}

fn set_mode(path: &Path, mode: u32) -> Result<(), EngineError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .map_err(|err| EngineError::Message(err.to_string()))?;
    }
    let _ = (path, mode);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secrets::{
        cleanup_stale_runtime_secrets, inject_runtime_secrets, set_secret, wipe_runtime_secrets,
    };

    fn temp_state() -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vaulte-backup-{nanos}"));
        fs::create_dir_all(dir.join("data")).unwrap();
        fs::write(dir.join("data").join("note.txt"), b"fake-todo-data").unwrap();
        dir
    }

    fn cleanup(dir: &Path) {
        let key = backup_key_path(dir);
        if let Some(parent) = key.parent() {
            let _ = fs::remove_dir_all(parent);
        }
        let identity = crate::secrets::identity_path(dir);
        if let Some(parent) = identity.parent() {
            let _ = fs::remove_dir_all(parent);
        }
        let _ = fs::remove_dir_all(default_test_dest(dir));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn backup_and_restore_round_trip_without_touching_live_data() {
        let dir = temp_state();
        set_secret(&dir, "DEMO_SECRET", "fake-backup-secret").unwrap();
        let live_before = fs::read(dir.join("data").join("note.txt")).unwrap();
        let dest = std::env::temp_dir().join(format!(
            "vaulte-restic-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let out = dest.with_extension("restore");
        let snapshot = backup_app(&dir, Some(&dest)).unwrap();
        restore_app(&dir, Some(&dest), &out).unwrap();
        let matches = snapshot_matches_live(&dir, &out).unwrap();
        let restored = fs::read(out.join("data").join("note.txt")).unwrap();
        let live_after = fs::read(dir.join("data").join("note.txt")).unwrap();
        let identity_in_restore = out.join("age-identity").exists();
        let password_in_repo = dest.join("restic-password").exists();
        let no_confirm = restore_live(&dir, Some(&dest), false)
            .unwrap_err()
            .to_string();
        cleanup(&dir);
        let _ = fs::remove_dir_all(&dest);
        let _ = fs::remove_dir_all(&out);
        assert!(!snapshot.is_empty());
        assert!(matches);
        assert_eq!(restored, b"fake-todo-data");
        assert_eq!(live_before, live_after);
        assert!(!identity_in_restore);
        assert!(!password_in_repo);
        assert!(no_confirm.contains("--confirm"), "{no_confirm}");
    }

    #[test]
    fn backup_refuses_a_destination_inside_app_data() {
        let dir = temp_state();
        let dest = dir.join("data").join("backups");
        let result = backup_app(&dir, Some(&dest));
        let created = dest.exists();
        cleanup(&dir);
        let err = result.unwrap_err().to_string();
        assert!(err.contains("outside"), "{err}");
        assert!(!created);
    }

    #[test]
    fn leftover_plaintext_secrets_are_removed_when_the_app_is_not_running() {
        let dir = temp_state();
        set_secret(&dir, "DEMO_SECRET", "fake-crash-secret").unwrap();
        let runtime = inject_runtime_secrets(&dir).unwrap().unwrap();
        assert!(runtime.join("DEMO_SECRET").is_file());
        cleanup_stale_runtime_secrets(&dir);
        let gone = !runtime_secrets_dir(&dir).exists();
        wipe_runtime_secrets(&dir);
        cleanup(&dir);
        assert!(gone);
    }
}
