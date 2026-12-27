use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use sha2::{Digest, Sha256};

use crate::engine::EngineError;

const AGE_VERSION: &str = "1.4.0";

pub fn secrets_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("secrets")
}

/// The unlock key is stored apart from the ciphertext. Both still live on this Mac
/// unless the owner copies the identity off the machine.
pub fn identity_path(state_dir: &Path) -> PathBuf {
    identity_root()
        .join(state_key(state_dir))
        .join("age-identity")
}

pub fn identity_root() -> PathBuf {
    if let Ok(dir) = std::env::var("VAULTE_IDENTITY_DIR")
        && !dir.trim().is_empty()
    {
        return PathBuf::from(dir);
    }
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
        PathBuf::from(home).join("Library/Application Support/Vaulte/identities")
    }
    #[cfg(not(target_os = "macos"))]
    {
        vaulte_support_dir().join("identities")
    }
}

pub(crate) fn vaulte_support_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("VAULTE_HOME")
        && !dir.trim().is_empty()
    {
        return PathBuf::from(dir);
    }
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
        PathBuf::from(home).join("Library/Application Support/Vaulte")
    }
    #[cfg(not(target_os = "macos"))]
    {
        let system = PathBuf::from("/var/lib/vaulte");
        if dir_is_writable(&system) {
            return system;
        }
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
        PathBuf::from(home).join(".local/share/vaulte")
    }
}

#[cfg(not(target_os = "macos"))]
fn dir_is_writable(path: &Path) -> bool {
    if !path.is_dir() && fs::create_dir_all(path).is_err() {
        return false;
    }
    let probe = path.join(".vaulte-write-probe");
    let wrote = fs::write(&probe, b"").is_ok();
    let _ = fs::remove_file(&probe);
    wrote
}

pub fn runtime_secrets_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("run-secrets")
}

pub fn set_secret(state_dir: &Path, name: &str, value: &str) -> Result<(), EngineError> {
    let name = validate_name(name)?;
    if value.is_empty() {
        return Err(EngineError::Message("secret value is empty".into()));
    }
    require_age()?;
    fs::create_dir_all(state_dir).map_err(|err| EngineError::Message(err.to_string()))?;
    migrate_legacy_identity(state_dir)?;
    ensure_identity(state_dir)?;
    let dir = secrets_dir(state_dir);
    fs::create_dir_all(&dir).map_err(|err| EngineError::Message(err.to_string()))?;
    set_mode(&dir, 0o700)?;
    let recipient = recipient(state_dir)?;
    let dest = dir.join(format!("{name}.age"));
    encrypt_to(&recipient, value.as_bytes(), &dest)?;
    set_mode(&dest, 0o600)?;
    Ok(())
}

pub fn delete_secret(state_dir: &Path, name: &str, confirm: bool) -> Result<(), EngineError> {
    if !confirm {
        return Err(EngineError::Message(
            "secret delete needs --confirm after you read the name".into(),
        ));
    }
    let name = validate_name(name)?;
    let path = secrets_dir(state_dir).join(format!("{name}.age"));
    if !path.is_file() {
        return Err(EngineError::Message(format!("no secret named {name}")));
    }
    fs::remove_file(&path).map_err(|err| EngineError::Message(err.to_string()))?;
    Ok(())
}

pub fn export_identity(state_dir: &Path, dest: &Path) -> Result<(), EngineError> {
    migrate_legacy_identity(state_dir)?;
    let source = identity_path(state_dir);
    if !source.is_file() {
        return Err(EngineError::Message(
            "no age identity exists for this app yet".into(),
        ));
    }
    if dest.starts_with(state_dir) || dest.starts_with(secrets_dir(state_dir)) {
        return Err(EngineError::Message(
            "refusing to copy the identity next to the encrypted secrets".into(),
        ));
    }
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(|err| EngineError::Message(err.to_string()))?;
    }
    fs::copy(&source, dest).map_err(|err| EngineError::Message(err.to_string()))?;
    set_mode(dest, 0o600)?;
    Ok(())
}

pub fn list_secrets(state_dir: &Path) -> Result<Vec<String>, EngineError> {
    let dir = secrets_dir(state_dir);
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut names = Vec::new();
    for entry in fs::read_dir(&dir).map_err(|err| EngineError::Message(err.to_string()))? {
        let entry = entry.map_err(|err| EngineError::Message(err.to_string()))?;
        let file = entry.file_name().to_string_lossy().into_owned();
        if let Some(name) = file.strip_suffix(".age") {
            names.push(name.to_string());
        }
    }
    names.sort();
    Ok(names)
}

pub fn inject_runtime_secrets(state_dir: &Path) -> Result<Option<PathBuf>, EngineError> {
    let names = list_secrets(state_dir)?;
    if names.is_empty() {
        wipe_runtime_secrets(state_dir);
        return Ok(None);
    }
    require_age()?;
    migrate_legacy_identity(state_dir)?;
    let identity = identity_path(state_dir);
    if !identity.is_file() {
        return Err(EngineError::Message(
            "encrypted secrets exist but the age identity is missing".into(),
        ));
    }
    let runtime = runtime_secrets_dir(state_dir);
    wipe_runtime_secrets(state_dir);
    fs::create_dir_all(&runtime).map_err(|err| EngineError::Message(err.to_string()))?;
    set_mode(&runtime, 0o755)?;
    for name in names {
        let source = secrets_dir(state_dir).join(format!("{name}.age"));
        let dest = runtime.join(&name);
        decrypt_to(&identity, &source, &dest)?;
        set_mode(&dest, 0o444)?;
    }
    Ok(Some(runtime))
}

pub fn wipe_runtime_secrets(state_dir: &Path) {
    let runtime = runtime_secrets_dir(state_dir);
    let _ = fs::remove_dir_all(runtime);
}

/// After a crash or reboot the app container is gone, but decrypted files may remain.
pub fn cleanup_stale_runtime_secrets(state_dir: &Path) {
    if !runtime_secrets_dir(state_dir).exists() {
        return;
    }
    if app_container_running(state_dir) {
        return;
    }
    wipe_runtime_secrets(state_dir);
}

pub fn cleanup_all_stale_runtime_secrets(workspace: &Path) {
    let root = workspace.join(".vaulte");
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            cleanup_stale_runtime_secrets(&path);
        }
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

fn ensure_identity(state_dir: &Path) -> Result<(), EngineError> {
    let path = identity_path(state_dir);
    if path.is_file() {
        set_mode(&path, 0o600)?;
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|err| EngineError::Message(err.to_string()))?;
        set_mode(parent, 0o700)?;
    }
    let output = Command::new(age_keygen()?)
        .arg("-o")
        .arg(&path)
        .output()
        .map_err(|err| EngineError::Message(format!("age-keygen failed to start: {err}")))?;
    if !output.status.success() {
        return Err(EngineError::Message(
            "age-keygen could not create an identity".into(),
        ));
    }
    set_mode(&path, 0o600)?;
    Ok(())
}

fn migrate_legacy_identity(state_dir: &Path) -> Result<(), EngineError> {
    let legacy = state_dir.join("age-identity");
    let current = identity_path(state_dir);
    if current.is_file() {
        if legacy.is_file() {
            let _ = fs::remove_file(&legacy);
        }
        return Ok(());
    }
    if !legacy.is_file() {
        return Ok(());
    }
    if let Some(parent) = current.parent() {
        fs::create_dir_all(parent).map_err(|err| EngineError::Message(err.to_string()))?;
        set_mode(parent, 0o700)?;
    }
    fs::rename(&legacy, &current)
        .or_else(|_| {
            fs::copy(&legacy, &current)?;
            fs::remove_file(&legacy)
        })
        .map_err(|err| EngineError::Message(err.to_string()))?;
    set_mode(&current, 0o600)?;
    Ok(())
}

pub(crate) fn state_key(state_dir: &Path) -> String {
    let canon = state_dir
        .canonicalize()
        .unwrap_or_else(|_| state_dir.to_path_buf());
    let name = canon
        .file_name()
        .and_then(|item| item.to_str())
        .unwrap_or("app");
    let digest = Sha256::digest(canon.to_string_lossy().as_bytes());
    let short: String = digest
        .iter()
        .take(6)
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("{name}-{short}")
}

fn recipient(state_dir: &Path) -> Result<String, EngineError> {
    let output = Command::new(age_keygen()?)
        .arg("-y")
        .arg(identity_path(state_dir))
        .output()
        .map_err(|err| EngineError::Message(format!("age-keygen failed to start: {err}")))?;
    if !output.status.success() {
        return Err(EngineError::Message(
            "could not read the age recipient".into(),
        ));
    }
    let recipient = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if recipient.is_empty() {
        return Err(EngineError::Message("age recipient is empty".into()));
    }
    Ok(recipient)
}

fn encrypt_to(recipient: &str, plaintext: &[u8], dest: &Path) -> Result<(), EngineError> {
    let mut child = Command::new(age_bin()?)
        .args(["-r", recipient, "-o"])
        .arg(dest)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| EngineError::Message(format!("age failed to start: {err}")))?;
    {
        let stdin = child
            .stdin
            .as_mut()
            .ok_or_else(|| EngineError::Message("age stdin is missing".into()))?;
        stdin
            .write_all(plaintext)
            .map_err(|err| EngineError::Message(err.to_string()))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|err| EngineError::Message(err.to_string()))?;
    if !output.status.success() {
        let _ = fs::remove_file(dest);
        return Err(EngineError::Message(
            "age could not encrypt the secret".into(),
        ));
    }
    Ok(())
}

fn decrypt_to(identity: &Path, source: &Path, dest: &Path) -> Result<(), EngineError> {
    let output = Command::new(age_bin()?)
        .args(["-d", "-i"])
        .arg(identity)
        .arg("-o")
        .arg(dest)
        .arg(source)
        .output()
        .map_err(|err| EngineError::Message(format!("age failed to start: {err}")))?;
    if !output.status.success() {
        let _ = fs::remove_file(dest);
        return Err(EngineError::Message(
            "age could not decrypt a secret".into(),
        ));
    }
    Ok(())
}

fn require_age() -> Result<(), EngineError> {
    let output = Command::new(age_bin()?)
        .arg("--version")
        .output()
        .map_err(|_| EngineError::Message("age is missing. Install age 1.4.0 first.".into()))?;
    let text = String::from_utf8_lossy(&output.stdout);
    if !text.contains(AGE_VERSION) {
        return Err(EngineError::Message(format!(
            "age {AGE_VERSION} is required, found {}",
            text.trim()
        )));
    }
    let _ = age_keygen()?;
    Ok(())
}

fn age_bin() -> Result<PathBuf, EngineError> {
    find_bin("age")
}

fn age_keygen() -> Result<PathBuf, EngineError> {
    find_bin("age-keygen")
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
            "{name} is missing. Install age {AGE_VERSION} first."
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
        None
    } else {
        Some(PathBuf::from(path))
    }
}

fn validate_name(name: &str) -> Result<String, EngineError> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')
        || trimmed.contains("..")
    {
        return Err(EngineError::Message(
            "secret name must be letters, digits, _ or -".into(),
        ));
    }
    Ok(trimmed.to_string())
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
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_state() -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vaulte-secrets-{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn cleanup(dir: &Path) {
        let identity = identity_path(dir);
        if let Some(parent) = identity.parent() {
            let _ = fs::remove_dir_all(parent);
        }
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn secret_is_encrypted_and_list_hides_the_value() {
        let dir = temp_state();
        set_secret(&dir, "DB_PASSWORD", "not-a-real-secret-value").unwrap();
        let names = list_secrets(&dir).unwrap();
        let cipher = fs::read(secrets_dir(&dir).join("DB_PASSWORD.age")).unwrap();
        let listed = names.join(",");
        let identity = identity_path(&dir);
        let beside =
            dir.join("age-identity").exists() || secrets_dir(&dir).join("age-identity").exists();
        let identity_exists = identity.is_file();
        cleanup(&dir);
        assert_eq!(names, vec!["DB_PASSWORD".to_string()]);
        assert!(!listed.contains("not-a-real-secret-value"));
        assert!(!String::from_utf8_lossy(&cipher).contains("not-a-real-secret-value"));
        assert!(!cipher.is_empty());
        assert!(identity_exists);
        assert!(!beside);
        assert!(!identity.starts_with(&dir));
    }

    #[test]
    fn runtime_inject_decrypts_without_leaving_the_value_in_ciphertext() {
        let dir = temp_state();
        set_secret(&dir, "API_TOKEN", "runtime-secret-value").unwrap();
        let runtime = inject_runtime_secrets(&dir).unwrap().unwrap();
        let plain = fs::read_to_string(runtime.join("API_TOKEN")).unwrap();
        wipe_runtime_secrets(&dir);
        let gone = !runtime_secrets_dir(&dir).exists();
        let cipher = fs::read(secrets_dir(&dir).join("API_TOKEN.age")).unwrap();
        cleanup(&dir);
        assert_eq!(plain, "runtime-secret-value");
        assert!(gone);
        assert!(!String::from_utf8_lossy(&cipher).contains("runtime-secret-value"));
    }

    #[test]
    fn bad_secret_name_is_refused() {
        let dir = temp_state();
        let err = set_secret(&dir, "../escape", "value")
            .unwrap_err()
            .to_string();
        cleanup(&dir);
        assert!(err.contains("secret name"), "{err}");
    }

    #[test]
    fn replace_and_delete_a_secret() {
        let dir = temp_state();
        set_secret(&dir, "DEMO_SECRET", "first-fake-value").unwrap();
        set_secret(&dir, "DEMO_SECRET", "second-fake-value").unwrap();
        let runtime = inject_runtime_secrets(&dir).unwrap().unwrap();
        let plain = fs::read_to_string(runtime.join("DEMO_SECRET")).unwrap();
        let no_confirm = delete_secret(&dir, "DEMO_SECRET", false)
            .unwrap_err()
            .to_string();
        delete_secret(&dir, "DEMO_SECRET", true).unwrap();
        let names = list_secrets(&dir).unwrap();
        cleanup(&dir);
        assert_eq!(plain, "second-fake-value");
        assert!(no_confirm.contains("--confirm"), "{no_confirm}");
        assert!(names.is_empty());
    }

    #[test]
    fn identity_is_not_stored_beside_ciphertext() {
        let dir = temp_state();
        set_secret(&dir, "DEMO_SECRET", "fake-value").unwrap();
        let identity = identity_path(&dir);
        let cipher_dir = secrets_dir(&dir);
        let separated = identity.is_file()
            && identity.parent() != Some(cipher_dir.as_path())
            && !identity.starts_with(&dir);
        cleanup(&dir);
        assert!(separated);
    }
}
