use std::fs;
use std::path::Path;

use crate::AiError;
use crate::redact::redact_text;

const MAX_FILE_BYTES: u64 = 200_000;

#[derive(Clone, Debug)]
pub struct CopyFile {
    pub path: String,
    pub contents: String,
}

#[derive(Clone, Debug)]
pub struct CopyPreview {
    pub files: Vec<CopyFile>,
    pub excluded: Vec<String>,
}

pub fn build_copy(app_dir: &Path, copy_dir: &Path) -> Result<CopyPreview, AiError> {
    if !app_dir.is_dir() {
        return Err(AiError::Message(format!(
            "app folder {} is missing",
            app_dir.display()
        )));
    }
    if copy_dir.exists() {
        fs::remove_dir_all(copy_dir).map_err(|err| AiError::Message(err.to_string()))?;
    }
    fs::create_dir_all(copy_dir).map_err(|err| AiError::Message(err.to_string()))?;
    let mut preview = CopyPreview {
        files: Vec::new(),
        excluded: Vec::new(),
    };
    walk(app_dir, app_dir, copy_dir, &mut preview)?;
    preview.files.sort_by(|a, b| a.path.cmp(&b.path));
    preview.excluded.sort();
    Ok(preview)
}

pub fn preview_text(preview: &CopyPreview, config_summary: &str) -> String {
    let mut out = String::new();
    out.push_str("AI preview. Nothing has been sent yet.\n");
    out.push_str(config_summary);
    if !config_summary.ends_with('\n') {
        out.push('\n');
    }
    out.push_str("The API key is read from VAULTE_AI_API_KEY and is not shown.\n");
    out.push_str("Files that would be sent:\n");
    if preview.files.is_empty() {
        out.push_str("- none\n");
    } else {
        for file in &preview.files {
            out.push_str(&format!("- {}\n", file.path));
        }
    }
    out.push_str("Excluded .env files, keys, data, and logs:\n");
    if preview.excluded.is_empty() {
        out.push_str("- none\n");
    } else {
        for item in &preview.excluded {
            out.push_str(&format!("- {item}\n"));
        }
    }
    out.push_str("Redacted contents:\n");
    for file in &preview.files {
        out.push_str(&format!("--- {} ---\n{}\n", file.path, file.contents));
    }
    out.push_str(
        "Send only after you confirm. The AI cannot approve, deploy, override, or change rules.\n",
    );
    out
}

fn walk(
    root: &Path,
    dir: &Path,
    copy_dir: &Path,
    preview: &mut CopyPreview,
) -> Result<(), AiError> {
    let entries = fs::read_dir(dir).map_err(|err| AiError::Message(err.to_string()))?;
    for entry in entries {
        let entry = entry.map_err(|err| AiError::Message(err.to_string()))?;
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let rel = relative(root, &path);
        if excluded_name(&name) || excluded_path(&rel) {
            preview.excluded.push(rel);
            continue;
        }
        if path.is_dir() {
            walk(root, &path, copy_dir, preview)?;
            continue;
        }
        let meta = fs::metadata(&path).map_err(|err| AiError::Message(err.to_string()))?;
        if meta.len() > MAX_FILE_BYTES {
            preview.excluded.push(rel);
            continue;
        }
        let Ok(text) = fs::read_to_string(&path) else {
            preview.excluded.push(rel);
            continue;
        };
        let redacted = redact_text(&text);
        let dest = copy_dir.join(&rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).map_err(|err| AiError::Message(err.to_string()))?;
        }
        fs::write(&dest, &redacted).map_err(|err| AiError::Message(err.to_string()))?;
        preview.files.push(CopyFile {
            path: rel,
            contents: redacted,
        });
    }
    Ok(())
}

pub(crate) fn excluded_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == ".git"
        || lower == "target"
        || lower == ".vaulte"
        || lower == "__pycache__"
        || lower == ".env"
        || lower.starts_with(".env.")
        || lower == "id_rsa"
        || lower == "id_ed25519"
        || lower == "credentials.json"
        || lower == "secrets.json"
        || lower == "secret.key"
        || lower.ends_with(".pem")
        || lower.ends_with(".key")
        || lower.ends_with(".age")
        || lower.ends_with(".db")
        || lower.ends_with(".log")
        || lower.ends_with(".jsonl")
        || lower == "data"
        || lower == "logs"
        || lower == "history"
        || lower == "secrets"
        || lower == "age-identity"
        || lower == "run-secrets"
        || lower == "restic-password"
}

fn excluded_path(rel: &str) -> bool {
    rel.split('/').any(|part| excluded_name(part))
}

fn relative(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}
