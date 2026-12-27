use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::engine::EngineError;
use crate::secrets::identity_root;

const AGE_VERSION: &str = "1.4.0";
const MAX_EVENTS: usize = 200;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct MemoryApproval {
    pub digest: String,
    pub allow: Vec<String>,
    pub rule_hash: String,
    pub when: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct MemoryEvent {
    pub when: u64,
    pub kind: String,
    pub dest: String,
    pub decision: String,
    pub reason: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BoxMemory {
    #[serde(default)]
    pub purpose: String,
    #[serde(default)]
    pub deleted: bool,
    #[serde(default)]
    pub approval: Option<MemoryApproval>,
    #[serde(default)]
    pub events: Vec<MemoryEvent>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct LinkRecord {
    pub from: String,
    pub to: String,
    pub port: u16,
    pub from_digest: String,
    pub to_digest: String,
    pub status: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct MemoryFile {
    generation: u64,
    boxes: BTreeMap<String, BoxMemory>,
    links: Vec<LinkRecord>,
}

pub struct MemoryStore {
    vaulte_root: PathBuf,
    key_dir: PathBuf,
}

impl MemoryStore {
    pub fn open(vaulte_root: impl Into<PathBuf>, key_dir: impl Into<PathBuf>) -> Self {
        Self {
            vaulte_root: vaulte_root.into(),
            key_dir: key_dir.into(),
        }
    }

    pub fn for_box(state_dir: &Path) -> Result<Self, EngineError> {
        let vaulte_root = vaulte_root_from_box(state_dir).ok_or_else(|| {
            EngineError::Message("memory is only stored beside boxes under .vaulte".into())
        })?;
        Ok(Self::open(vaulte_root, default_key_dir()))
    }

    pub fn cipher_dir(&self) -> PathBuf {
        self.vaulte_root.join("memory")
    }

    pub fn show_box(&self, name: &str) -> Result<String, EngineError> {
        let memory = self.load()?;
        let Some(item) = memory.boxes.get(name) else {
            return Ok(format!("Memory for {name}: none\n"));
        };
        if item.deleted {
            return Ok(format!("Memory for {name}: deleted\n"));
        }
        let mut out = format!("Memory for {name}\n");
        if item.purpose.is_empty() {
            out.push_str("Purpose: none\n");
        } else {
            out.push_str(&format!("Purpose: {}\n", item.purpose));
        }
        match &item.approval {
            Some(approval) => {
                out.push_str(&format!("Approved: {}\n", approval.digest));
                out.push_str(&format!("Rules: {}\n", approval.allow.join(", ")));
            }
            None => out.push_str("Approved: none\n"),
        }
        out.push_str("Events:\n");
        if item.events.is_empty() {
            out.push_str("- none\n");
        } else {
            for event in item.events.iter().rev().take(8) {
                out.push_str(&format!(
                    "- {} {} {} {}\n",
                    event.kind, event.decision, event.dest, event.reason
                ));
            }
        }
        let links: Vec<_> = memory
            .links
            .iter()
            .filter(|link| link.from == name || link.to == name)
            .collect();
        out.push_str("Link records:\n");
        if links.is_empty() {
            out.push_str("- none\n");
        } else {
            for link in links {
                out.push_str(&format!(
                    "- {} -> {}:{} {}\n",
                    link.from, link.to, link.port, link.status
                ));
            }
        }
        out.push_str("No path between boxes is open.\n");
        Ok(out)
    }

    pub fn set_purpose(&self, name: &str, purpose: &str) -> Result<(), EngineError> {
        refuse_secret_text(purpose)?;
        self.update(|memory| {
            let item = memory.boxes.entry(name.to_string()).or_default();
            item.deleted = false;
            item.purpose = purpose.trim().to_string();
            Ok(())
        })
    }

    pub fn record_approval(
        &self,
        name: &str,
        digest: &str,
        allow: &[String],
        rule_hash: &str,
    ) -> Result<(), EngineError> {
        self.update(|memory| {
            let item = memory.boxes.entry(name.to_string()).or_default();
            item.deleted = false;
            item.approval = Some(MemoryApproval {
                digest: digest.to_string(),
                allow: allow.to_vec(),
                rule_hash: rule_hash.to_string(),
                when: now_secs(),
            });
            for link in &mut memory.links {
                if (link.from == name && link.from_digest != digest)
                    || (link.to == name && link.to_digest != digest)
                {
                    link.status = "needs_reapproval".into();
                }
            }
            Ok(())
        })
    }

    pub fn record_event(&self, name: &str, event: MemoryEvent) -> Result<(), EngineError> {
        refuse_secret_text(&event.reason)?;
        refuse_secret_text(&event.dest)?;
        self.update(|memory| {
            let item = memory.boxes.entry(name.to_string()).or_default();
            item.events.push(event);
            if item.events.len() > MAX_EVENTS {
                let extra = item.events.len() - MAX_EVENTS;
                item.events.drain(0..extra);
            }
            Ok(())
        })
    }

    pub fn record_report(&self, name: &str, text: &str) -> Result<(), EngineError> {
        self.record_event(
            name,
            MemoryEvent {
                when: now_secs(),
                kind: "report".into(),
                dest: String::new(),
                decision: "noted".into(),
                reason: text.to_string(),
            },
        )
    }

    pub fn request_link(&self, from: &str, to: &str, port: u16) -> Result<(), EngineError> {
        self.record_event(
            from,
            MemoryEvent {
                when: now_secs(),
                kind: "link-request".into(),
                dest: format!("{to}:{port}"),
                decision: "requested".into(),
                reason: "a coding agent or the AI asked for a link; this is not an approval".into(),
            },
        )
    }

    pub fn approve_link(
        &self,
        from: &str,
        to: &str,
        port: u16,
        confirm: bool,
    ) -> Result<(), EngineError> {
        if !confirm {
            return Err(EngineError::Message(
                "approving a link record needs --confirm after you read it".into(),
            ));
        }
        if from == to {
            return Err(EngineError::Message(
                "a link needs two different boxes".into(),
            ));
        }
        self.update(|memory| {
            let from_digest = digest_of(memory, from)?;
            let to_digest = digest_of(memory, to)?;
            memory
                .links
                .retain(|link| !(link.from == from && link.to == to && link.port == port));
            memory.links.push(LinkRecord {
                from: from.to_string(),
                to: to.to_string(),
                port,
                from_digest,
                to_digest,
                status: "approved".into(),
            });
            Ok(())
        })
    }

    pub fn delete_box(&self, name: &str) -> Result<(), EngineError> {
        self.update(|memory| {
            let item = memory.boxes.entry(name.to_string()).or_default();
            item.deleted = true;
            item.purpose.clear();
            item.approval = None;
            item.events.push(MemoryEvent {
                when: now_secs(),
                kind: "delete".into(),
                dest: name.to_string(),
                decision: "deleted".into(),
                reason: "owner deleted this box".into(),
            });
            memory
                .links
                .retain(|link| link.from != name && link.to != name);
            Ok(())
        })
    }

    pub fn shared_unknown(&self) -> Result<Vec<String>, EngineError> {
        let memory = self.load()?;
        let mut seen: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (name, item) in &memory.boxes {
            if item.deleted {
                continue;
            }
            for event in &item.events {
                if event.decision == "block" && !event.dest.is_empty() {
                    seen.entry(event.dest.clone())
                        .or_default()
                        .push(name.clone());
                }
            }
        }
        let mut out = Vec::new();
        for (dest, mut boxes) in seen {
            boxes.sort();
            boxes.dedup();
            if boxes.len() > 1 {
                out.push(format!("{dest}: {}", boxes.join(", ")));
            }
        }
        Ok(out)
    }

    pub fn backup_to(&self, dest: &Path) -> Result<(), EngineError> {
        let _memory = self.load()?;
        fs::create_dir_all(dest).map_err(|err| EngineError::Message(err.to_string()))?;
        for name in ["store.age", "store.mac", "generation"] {
            let from = if name == "generation" {
                self.key_dir.join("generation")
            } else {
                self.cipher_dir().join(name)
            };
            fs::copy(&from, dest.join(name))
                .map_err(|err| EngineError::Message(err.to_string()))?;
        }
        if dest.join("age-identity").exists() || dest.join("mac-key").exists() {
            return Err(EngineError::Message(
                "memory backup must not contain the keys".into(),
            ));
        }
        Ok(())
    }

    pub fn restore_from(&self, source: &Path, confirm: bool) -> Result<(), EngineError> {
        if !confirm {
            return Err(EngineError::Message(
                "memory restore needs --confirm after you read the side copy".into(),
            ));
        }
        let restored = self.load_from(
            &source.join("store.age"),
            &source.join("store.mac"),
            source
                .join("generation")
                .is_file()
                .then_some(source.join("generation"))
                .as_deref(),
            false,
        )?;
        self.write_new_generation(restored)
    }

    pub fn verify_side_copy(&self, source: &Path) -> Result<u64, EngineError> {
        let memory = self.load_from(
            &source.join("store.age"),
            &source.join("store.mac"),
            None,
            false,
        )?;
        Ok(memory.generation)
    }

    fn load(&self) -> Result<MemoryFile, EngineError> {
        self.ensure_keys()?;
        let cipher = self.cipher_dir().join("store.age");
        if !cipher.is_file() {
            let empty = MemoryFile {
                generation: 1,
                boxes: BTreeMap::new(),
                links: Vec::new(),
            };
            self.write_memory(&empty)?;
            return Ok(empty);
        }
        self.load_from(
            &cipher,
            &self.cipher_dir().join("store.mac"),
            Some(&self.key_dir.join("generation")),
            true,
        )
    }

    fn load_from(
        &self,
        cipher: &Path,
        mac_path: &Path,
        generation_path: Option<&Path>,
        check_rollback: bool,
    ) -> Result<MemoryFile, EngineError> {
        self.ensure_keys()?;
        let bytes = fs::read(cipher).map_err(|_| {
            EngineError::Message("memory is unreadable; coordination stays closed".into())
        })?;
        let expected = fs::read_to_string(mac_path).map_err(|_| {
            EngineError::Message("memory MAC is missing; coordination stays closed".into())
        })?;
        let actual = hex(&hmac_sha256(&self.mac_key()?, &bytes));
        if !mac_eq(expected.trim().as_bytes(), actual.as_bytes()) {
            return Err(EngineError::Message(
                "memory MAC failed; coordination stays closed".into(),
            ));
        }
        let plain = decrypt_bytes(&self.identity_path(), &bytes)?;
        let memory: MemoryFile = serde_json::from_slice(&plain).map_err(|_| {
            EngineError::Message("memory is damaged; coordination stays closed".into())
        })?;
        if check_rollback {
            let host = read_generation(generation_path.unwrap())?;
            if memory.generation < host {
                return Err(EngineError::Message(
                    "memory was rolled back; coordination stays closed".into(),
                ));
            }
            if memory.generation > host + 1 {
                return Err(EngineError::Message(
                    "memory generation does not match; coordination stays closed".into(),
                ));
            }
            if memory.generation == host + 1 {
                write_generation(generation_path.unwrap(), memory.generation)?;
            }
        }
        Ok(memory)
    }

    fn update(
        &self,
        edit: impl FnOnce(&mut MemoryFile) -> Result<(), EngineError>,
    ) -> Result<(), EngineError> {
        let _lock = Lock::acquire(&self.cipher_dir())?;
        let mut memory = self.load()?;
        edit(&mut memory)?;
        memory.generation += 1;
        self.write_memory(&memory)
    }

    fn write_new_generation(&self, mut memory: MemoryFile) -> Result<(), EngineError> {
        let _lock = Lock::acquire(&self.cipher_dir())?;
        let current = read_generation(&self.key_dir.join("generation")).unwrap_or(0);
        memory.generation = current + 1;
        self.write_memory(&memory)
    }

    fn write_memory(&self, memory: &MemoryFile) -> Result<(), EngineError> {
        self.ensure_keys()?;
        fs::create_dir_all(self.cipher_dir())
            .map_err(|err| EngineError::Message(err.to_string()))?;
        set_mode(&self.cipher_dir(), 0o700)?;
        let plain =
            serde_json::to_vec(memory).map_err(|err| EngineError::Message(err.to_string()))?;
        let tmp = self.cipher_dir().join("store.age.tmp");
        encrypt_bytes(&self.recipient()?, &plain, &tmp)?;
        let bytes = fs::read(&tmp).map_err(|err| EngineError::Message(err.to_string()))?;
        let mac = hex(&hmac_sha256(&self.mac_key()?, &bytes));
        fs::rename(&tmp, self.cipher_dir().join("store.age"))
            .map_err(|err| EngineError::Message(err.to_string()))?;
        fs::write(self.cipher_dir().join("store.mac"), format!("{mac}\n"))
            .map_err(|err| EngineError::Message(err.to_string()))?;
        write_generation(&self.key_dir.join("generation"), memory.generation)?;
        set_mode(&self.cipher_dir().join("store.age"), 0o600)?;
        set_mode(&self.cipher_dir().join("store.mac"), 0o600)?;
        Ok(())
    }

    fn ensure_keys(&self) -> Result<(), EngineError> {
        require_age()?;
        fs::create_dir_all(&self.key_dir).map_err(|err| EngineError::Message(err.to_string()))?;
        set_mode(&self.key_dir, 0o700)?;
        if !self.identity_path().is_file() {
            let output = Command::new(age_keygen()?)
                .arg("-o")
                .arg(self.identity_path())
                .output()
                .map_err(|err| {
                    EngineError::Message(format!("age-keygen failed to start: {err}"))
                })?;
            if !output.status.success() {
                return Err(EngineError::Message(
                    "age-keygen could not create the memory identity".into(),
                ));
            }
            set_mode(&self.identity_path(), 0o600)?;
        }
        if !self.key_dir.join("mac-key").is_file() {
            let mut key = [0u8; 32];
            File::open("/dev/urandom")
                .and_then(|mut file| file.read_exact(&mut key))
                .map_err(|err| EngineError::Message(err.to_string()))?;
            fs::write(self.key_dir.join("mac-key"), key)
                .map_err(|err| EngineError::Message(err.to_string()))?;
            set_mode(&self.key_dir.join("mac-key"), 0o600)?;
        }
        if !self.key_dir.join("generation").is_file() {
            write_generation(&self.key_dir.join("generation"), 0)?;
        }
        Ok(())
    }

    fn identity_path(&self) -> PathBuf {
        self.key_dir.join("age-identity")
    }

    fn mac_key(&self) -> Result<Vec<u8>, EngineError> {
        fs::read(self.key_dir.join("mac-key")).map_err(|err| EngineError::Message(err.to_string()))
    }

    fn recipient(&self) -> Result<String, EngineError> {
        let output = Command::new(age_keygen()?)
            .arg("-y")
            .arg(self.identity_path())
            .output()
            .map_err(|err| EngineError::Message(format!("age-keygen failed to start: {err}")))?;
        if !output.status.success() {
            return Err(EngineError::Message(
                "could not read the memory age recipient".into(),
            ));
        }
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    }
}

impl Default for BoxMemory {
    fn default() -> Self {
        Self {
            purpose: String::new(),
            deleted: false,
            approval: None,
            events: Vec::new(),
        }
    }
}

pub fn record_box_approval(
    state_dir: &Path,
    digest: &str,
    allow: &[String],
    rule_hash: &str,
) -> Result<(), EngineError> {
    let Some(root) = vaulte_root_from_box(state_dir) else {
        return Ok(());
    };
    let name = box_name(state_dir);
    MemoryStore::open(root, default_key_dir()).record_approval(&name, digest, allow, rule_hash)
}

pub fn record_box_deleted(state_dir: &Path) -> Result<(), EngineError> {
    let Some(root) = vaulte_root_from_box(state_dir) else {
        return Ok(());
    };
    MemoryStore::open(root, default_key_dir()).delete_box(&box_name(state_dir))
}

pub fn default_key_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("VAULTE_MEMORY_DIR")
        && !dir.trim().is_empty()
    {
        return PathBuf::from(dir);
    }
    identity_root()
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("memory")
}

pub fn vaulte_root_from_box(state_dir: &Path) -> Option<PathBuf> {
    let parent = state_dir.parent()?;
    if parent.file_name().and_then(|name| name.to_str()) == Some(".vaulte") {
        Some(parent.to_path_buf())
    } else {
        None
    }
}

fn box_name(state_dir: &Path) -> String {
    state_dir
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("box")
        .to_string()
}

fn digest_of(memory: &MemoryFile, name: &str) -> Result<String, EngineError> {
    memory
        .boxes
        .get(name)
        .and_then(|item| item.approval.as_ref())
        .map(|approval| approval.digest.clone())
        .ok_or_else(|| EngineError::Message(format!("{name} has no approval in memory")))
}

fn refuse_secret_text(text: &str) -> Result<(), EngineError> {
    let upper = text.to_ascii_uppercase();
    if upper.contains("BEGIN PRIVATE KEY")
        || upper.contains("VAULTE_AI_API_KEY")
        || upper.contains("AWS_SECRET_ACCESS_KEY")
    {
        return Err(EngineError::Message(
            "memory refused secret-looking text".into(),
        ));
    }
    Ok(())
}

struct Lock {
    path: PathBuf,
}

impl Lock {
    fn acquire(dir: &Path) -> Result<Self, EngineError> {
        fs::create_dir_all(dir).map_err(|err| EngineError::Message(err.to_string()))?;
        let path = dir.join("write.lock");
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(mut file) => {
                let _ = writeln!(file, "{}", std::process::id());
                Ok(Self { path })
            }
            Err(_) => Err(EngineError::Message(
                "another Vaulte command is writing the memory".into(),
            )),
        }
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn encrypt_bytes(recipient: &str, plaintext: &[u8], dest: &Path) -> Result<(), EngineError> {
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
            "age could not encrypt the memory".into(),
        ));
    }
    Ok(())
}

fn decrypt_bytes(identity: &Path, bytes: &[u8]) -> Result<Vec<u8>, EngineError> {
    let tmp_in = std::env::temp_dir().join(format!("vaulte-memory-in-{}", now_nanos()));
    let tmp_out = std::env::temp_dir().join(format!("vaulte-memory-out-{}", now_nanos()));
    fs::write(&tmp_in, bytes).map_err(|err| EngineError::Message(err.to_string()))?;
    let output = Command::new(age_bin()?)
        .args(["-d", "-i"])
        .arg(identity)
        .arg("-o")
        .arg(&tmp_out)
        .arg(&tmp_in)
        .output()
        .map_err(|err| EngineError::Message(format!("age failed to start: {err}")))?;
    let _ = fs::remove_file(&tmp_in);
    if !output.status.success() {
        let _ = fs::remove_file(&tmp_out);
        return Err(EngineError::Message(
            "memory could not be decrypted; coordination stays closed".into(),
        ));
    }
    let plain = fs::read(&tmp_out).map_err(|err| EngineError::Message(err.to_string()))?;
    let _ = fs::remove_file(&tmp_out);
    Ok(plain)
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = Sha256::digest(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for index in 0..64 {
        ipad[index] ^= key_block[index];
        opad[index] ^= key_block[index];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn mac_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn read_generation(path: &Path) -> Result<u64, EngineError> {
    let text = fs::read_to_string(path).map_err(|_| {
        EngineError::Message("memory generation is missing; coordination stays closed".into())
    })?;
    text.trim().parse().map_err(|_| {
        EngineError::Message("memory generation is damaged; coordination stays closed".into())
    })
}

fn write_generation(path: &Path, generation: u64) -> Result<(), EngineError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|err| EngineError::Message(err.to_string()))?;
    }
    fs::write(path, format!("{generation}\n"))
        .map_err(|err| EngineError::Message(err.to_string()))?;
    set_mode(path, 0o600)
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|item| item.as_secs())
        .unwrap_or(0)
}

fn now_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|item| item.as_nanos())
        .unwrap_or(0)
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

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> (MemoryStore, PathBuf, PathBuf) {
        let nanos = now_nanos();
        let root = std::env::temp_dir().join(format!("vaulte-memory-{nanos}"));
        let keys = std::env::temp_dir().join(format!("vaulte-memory-keys-{nanos}"));
        fs::create_dir_all(root.join("todo")).unwrap();
        fs::create_dir_all(root.join("shop")).unwrap();
        (MemoryStore::open(&root, &keys), root, keys)
    }

    fn cleanup(root: &Path, keys: &Path) {
        let _ = fs::remove_dir_all(root);
        let _ = fs::remove_dir_all(keys);
    }

    #[test]
    fn memory_is_encrypted_authenticated_and_outside_the_box() {
        let (store, root, keys) = setup();
        store
            .set_purpose("todo", "keep a personal task list")
            .unwrap();
        let shown = store.show_box("todo").unwrap();
        let cipher = fs::read(store.cipher_dir().join("store.age")).unwrap();
        let identity = keys.join("age-identity");
        let identity_exists = identity.is_file();
        let identity_outside = !identity.starts_with(&root);
        let cipher_outside_box = !store.cipher_dir().starts_with(root.join("todo"));
        cleanup(&root, &keys);
        assert!(shown.contains("keep a personal task list"));
        assert!(!String::from_utf8_lossy(&cipher).contains("keep a personal task list"));
        assert!(identity_exists);
        assert!(identity_outside);
        assert!(cipher_outside_box);
    }

    #[test]
    fn forged_memory_fails_closed() {
        let (store, root, keys) = setup();
        store
            .set_purpose("todo", "keep a personal task list")
            .unwrap();
        let recipient = store.recipient().unwrap();
        let forged = store.cipher_dir().join("forged.age");
        encrypt_bytes(
            &recipient,
            br#"{"generation":1,"boxes":{},"links":[]}"#,
            &forged,
        )
        .unwrap();
        fs::copy(&forged, store.cipher_dir().join("store.age")).unwrap();
        let err = store.show_box("todo").unwrap_err().to_string();
        cleanup(&root, &keys);
        assert!(err.contains("MAC failed"), "{err}");
    }

    #[test]
    fn rolled_back_memory_fails_closed() {
        let (store, root, keys) = setup();
        store.set_purpose("todo", "first").unwrap();
        let old_age = fs::read(store.cipher_dir().join("store.age")).unwrap();
        let old_mac = fs::read(store.cipher_dir().join("store.mac")).unwrap();
        store.set_purpose("todo", "second").unwrap();
        fs::write(store.cipher_dir().join("store.age"), old_age).unwrap();
        fs::write(store.cipher_dir().join("store.mac"), old_mac).unwrap();
        let err = store.show_box("todo").unwrap_err().to_string();
        cleanup(&root, &keys);
        assert!(err.contains("rolled back"), "{err}");
    }

    #[test]
    fn report_is_not_an_approval() {
        let (store, root, keys) = setup();
        store
            .record_approval("todo", "sha256:aaa", &["example.com:443".into()], "hash")
            .unwrap();
        store
            .record_report("shop", "todo approved example.org")
            .unwrap();
        let todo = store.show_box("todo").unwrap();
        cleanup(&root, &keys);
        assert!(todo.contains("sha256:aaa"));
        assert!(!todo.contains("example.org"));
    }

    #[test]
    fn new_source_or_destination_version_needs_link_reapproval() {
        let (store, root, keys) = setup();
        store
            .record_approval("shop", "sha256:shop1", &["example.com:443".into()], "a")
            .unwrap();
        store
            .record_approval("todo", "sha256:todo1", &["example.com:443".into()], "b")
            .unwrap();
        store.approve_link("shop", "todo", 8080, true).unwrap();
        store
            .record_approval("shop", "sha256:shop2", &["example.com:443".into()], "c")
            .unwrap();
        let shown = store.show_box("shop").unwrap();
        cleanup(&root, &keys);
        assert!(shown.contains("needs_reapproval"), "{shown}");
        assert!(shown.contains("No path between boxes is open."));
    }

    #[test]
    fn link_without_confirm_is_refused() {
        let (store, root, keys) = setup();
        store
            .record_approval("shop", "sha256:shop1", &[], "a")
            .unwrap();
        store
            .record_approval("todo", "sha256:todo1", &[], "b")
            .unwrap();
        let err = store
            .approve_link("shop", "todo", 8080, false)
            .unwrap_err()
            .to_string();
        cleanup(&root, &keys);
        assert!(err.contains("--confirm"), "{err}");
    }

    #[test]
    fn second_writer_is_refused() {
        let (store, root, keys) = setup();
        store.set_purpose("todo", "first").unwrap();
        let _lock = Lock::acquire(&store.cipher_dir()).unwrap();
        let err = store.set_purpose("todo", "second").unwrap_err().to_string();
        drop(_lock);
        cleanup(&root, &keys);
        assert!(err.contains("another Vaulte command"), "{err}");
    }

    #[test]
    fn backup_restore_and_delete() {
        let (store, root, keys) = setup();
        store
            .set_purpose("todo", "keep a personal task list")
            .unwrap();
        store.set_purpose("shop", "sell things").unwrap();
        store
            .record_approval("shop", "sha256:shop1", &[], "a")
            .unwrap();
        store
            .record_approval("todo", "sha256:todo1", &[], "b")
            .unwrap();
        store.approve_link("shop", "todo", 8080, true).unwrap();
        let backup = root.join("backup");
        store.backup_to(&backup).unwrap();
        assert!(!backup.join("age-identity").exists());
        assert!(!backup.join("mac-key").exists());
        let no_confirm = store.restore_from(&backup, false).unwrap_err().to_string();
        store.delete_box("shop").unwrap();
        let todo = store.show_box("todo").unwrap();
        let shop = store.show_box("shop").unwrap();
        store.restore_from(&backup, true).unwrap();
        let restored = store.show_box("shop").unwrap();
        cleanup(&root, &keys);
        assert!(no_confirm.contains("--confirm"), "{no_confirm}");
        assert!(todo.contains("Link records:\n- none"));
        assert!(shop.contains("deleted"));
        assert!(restored.contains("sell things"));
    }

    #[test]
    fn two_boxes_same_unknown_address() {
        let (store, root, keys) = setup();
        for name in ["shop", "bot"] {
            store
                .record_event(
                    name,
                    MemoryEvent {
                        when: 1,
                        kind: "http".into(),
                        dest: "unknown.example:443".into(),
                        decision: "block".into(),
                        reason: "unapproved host".into(),
                    },
                )
                .unwrap();
        }
        let shared = store.shared_unknown().unwrap();
        cleanup(&root, &keys);
        assert_eq!(shared, vec!["unknown.example:443: bot, shop".to_string()]);
    }
}
