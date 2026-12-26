use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::copy::excluded_name;
use crate::schema::ProposedChange;
use crate::{safe_relative, AiError};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Proposal {
    pub app_dir: String,
    pub original: BTreeMap<String, String>,
    pub changes: Vec<ProposedChange>,
    pub diff: String,
}

pub fn proposal_path(workspace: &Path, app_dir: &Path) -> PathBuf {
    let slug = proposal_slug(app_dir);
    workspace
        .join(".vaulte")
        .join("ai-proposal")
        .join(format!("{slug}.json"))
}

pub fn save_proposal(
    workspace: &Path,
    app_dir: &Path,
    changes: &[ProposedChange],
    diff: &str,
) -> Result<Proposal, AiError> {
    let proposal = Proposal {
        app_dir: canonical_app_dir(app_dir),
        original: snapshot_original(app_dir)?,
        changes: changes.to_vec(),
        diff: diff.to_string(),
    };
    let path = proposal_path(workspace, app_dir);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|err| AiError::Message(err.to_string()))?;
    }
    let text = serde_json::to_string_pretty(&proposal)
        .map_err(|err| AiError::Message(err.to_string()))?;
    fs::write(path, text).map_err(|err| AiError::Message(err.to_string()))?;
    Ok(proposal)
}

pub fn load_proposal(workspace: &Path, app_dir: &Path) -> Result<Proposal, AiError> {
    let path = proposal_path(workspace, app_dir);
    let text = fs::read_to_string(&path).map_err(|err| {
        AiError::Message(format!(
            "no proposed diff for {}. Run ask --confirm-send first. {err}",
            app_dir.display()
        ))
    })?;
    serde_json::from_str(&text).map_err(|err| AiError::Message(err.to_string()))
}

pub fn show_proposal(proposal: &Proposal) -> String {
    let mut out = String::new();
    out.push_str("Proposed diff:\n");
    if proposal.diff.trim().is_empty() {
        out.push_str("(no file changes)\n");
    } else {
        out.push_str(&proposal.diff);
        if !proposal.diff.ends_with('\n') {
            out.push('\n');
        }
    }
    out.push_str("Accepting writes these files into the app folder. It does not deploy.\n");
    out.push_str("Test, checks, and approval still apply.\n");
    out
}

pub fn accept_proposal(
    workspace: &Path,
    app_dir: &Path,
    confirm: bool,
) -> Result<Proposal, AiError> {
    let proposal = load_proposal(workspace, app_dir)?;
    if canonical_app_dir(app_dir) != proposal.app_dir {
        return Err(AiError::Message(
            "the proposed diff belongs to a different app folder".into(),
        ));
    }
    let current = snapshot_original(app_dir)?;
    if current != proposal.original {
        return Err(AiError::Message(
            "the original app changed since the proposal. Ask again before accepting.".into(),
        ));
    }
    if !confirm {
        return Err(AiError::Message(
            "accept needs --confirm after you read the diff".into(),
        ));
    }
    for change in &proposal.changes {
        let relative = safe_relative(&change.path)?;
        if relative.split('/').any(excluded_name) {
            return Err(AiError::Message(format!(
                "refusing to write a secret, data, or log path: {relative}"
            )));
        }
        let path = app_dir.join(&relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|err| AiError::Message(err.to_string()))?;
        }
        fs::write(&path, &change.content).map_err(|err| AiError::Message(err.to_string()))?;
    }
    Ok(proposal)
}

fn snapshot_original(app_dir: &Path) -> Result<BTreeMap<String, String>, AiError> {
    let mut files = BTreeMap::new();
    if !app_dir.is_dir() {
        return Err(AiError::Message(format!(
            "app folder {} is missing",
            app_dir.display()
        )));
    }
    walk_hashes(app_dir, app_dir, &mut files)?;
    Ok(files)
}

fn walk_hashes(
    root: &Path,
    dir: &Path,
    files: &mut BTreeMap<String, String>,
) -> Result<(), AiError> {
    let entries = fs::read_dir(dir).map_err(|err| AiError::Message(err.to_string()))?;
    for entry in entries {
        let entry = entry.map_err(|err| AiError::Message(err.to_string()))?;
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == ".vaulte" || name == ".git" || name == "target" {
            continue;
        }
        if path.is_dir() {
            walk_hashes(root, &path, files)?;
            continue;
        }
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let bytes = fs::read(&path).map_err(|err| AiError::Message(err.to_string()))?;
        files.insert(rel, sha256_hex(&bytes));
    }
    Ok(())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn canonical_app_dir(app_dir: &Path) -> String {
    app_dir
        .canonicalize()
        .unwrap_or_else(|_| app_dir.to_path_buf())
        .to_string_lossy()
        .into_owned()
}

fn proposal_slug(app_dir: &Path) -> String {
    canonical_app_dir(app_dir)
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '.' || ch == '-' {
                ch
            } else {
                '_'
            }
        })
        .collect()
}
