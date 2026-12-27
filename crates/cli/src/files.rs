use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileRecord {
    pub files: BTreeMap<String, String>,
}

pub fn record_tested_files(state_dir: &Path, app_dir: &Path) {
    if let Ok(record) = hash_app_dir(app_dir) {
        let _ = write_record(&state_dir.join("tested-files.json"), &record);
    }
}

pub fn remember_approved_files(state_dir: &Path, app_dir: &Path) {
    if state_dir.join("approved-files.json").is_file() {
        return;
    }
    if let Ok(record) = hash_app_dir(app_dir) {
        let _ = write_record(&state_dir.join("approved-files.json"), &record);
    }
}

pub fn save_approved_files_from_test(state_dir: &Path) {
    if let Ok(record) = read_record(&state_dir.join("tested-files.json")) {
        let _ = write_record(&state_dir.join("approved-files.json"), &record);
        return;
    }
    if let Ok(test) = vaulte_runner::load_test(state_dir)
        && !test.app_dir.is_empty()
    {
        remember_approved_files(state_dir, Path::new(&test.app_dir));
        if let Ok(record) = hash_app_dir(Path::new(&test.app_dir)) {
            let _ = write_record(&state_dir.join("approved-files.json"), &record);
        }
    }
}

pub fn changed_files(state_dir: &Path) -> Option<Vec<String>> {
    let tested = read_record(&state_dir.join("tested-files.json")).ok()?;
    let approved = read_record(&state_dir.join("approved-files.json")).ok()?;
    let mut names = Vec::new();
    for (path, hash) in &tested.files {
        match approved.files.get(path) {
            Some(old) if old == hash => {}
            _ => names.push(path.clone()),
        }
    }
    for path in approved.files.keys() {
        if !tested.files.contains_key(path) {
            names.push(path.clone());
        }
    }
    names.sort();
    names.dedup();
    Some(names)
}

pub fn tested_file_names(state_dir: &Path) -> Vec<String> {
    read_record(&state_dir.join("tested-files.json"))
        .map(|record| record.files.keys().cloned().collect())
        .unwrap_or_default()
}

fn hash_app_dir(app_dir: &Path) -> Result<FileRecord, String> {
    let root = app_dir.canonicalize().map_err(|err| err.to_string())?;
    let mut files = BTreeMap::new();
    walk(&root, &root, &mut files)?;
    Ok(FileRecord { files })
}

fn walk(root: &Path, dir: &Path, files: &mut BTreeMap<String, String>) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|err| err.to_string())?;
    for entry in entries {
        let entry = entry.map_err(|err| err.to_string())?;
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name == ".git" || name == "__pycache__" || name == ".vaulte" {
            continue;
        }
        if path.is_dir() {
            walk(root, &path, files)?;
            continue;
        }
        if !path.is_file() {
            continue;
        }
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let bytes = fs::read(&path).map_err(|err| err.to_string())?;
        let hash = Sha256::digest(&bytes);
        files.insert(rel, format!("{hash:x}"));
    }
    Ok(())
}

fn write_record(path: &Path, record: &FileRecord) -> Result<(), String> {
    let text = serde_json::to_string_pretty(record).map_err(|err| err.to_string())?;
    fs::write(path, text).map_err(|err| err.to_string())
}

fn read_record(path: &Path) -> Result<FileRecord, String> {
    let text = fs::read_to_string(path).map_err(|err| err.to_string())?;
    serde_json::from_str(&text).map_err(|err| err.to_string())
}

pub fn folder_label(app_dir: &Path) -> String {
    app_dir
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("app")
        .to_string()
}

pub fn current_marker() -> PathBuf {
    vaulte_runner::Engine::workspace_root()
        .join(".vaulte")
        .join("current-state")
}
