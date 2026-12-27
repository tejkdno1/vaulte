use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use vaulte_runner::{backup_dest, load_approved};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoxInfo {
    pub name: String,
    pub state_dir: PathBuf,
    pub detail: String,
}

#[derive(Clone, Debug)]
pub struct RecentEvent {
    pub when: SystemTime,
    pub box_name: String,
    pub text: String,
    pub blocked: bool,
}

pub fn list_boxes(current: &Path) -> Vec<BoxInfo> {
    let mut boxes = Vec::new();
    if let Some(root) = vaulte_root(current)
        && let Ok(entries) = fs::read_dir(root)
    {
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if skip_dir(&name) {
                continue;
            }
            if path.join("approved.json").is_file() || path.join("last-test.json").is_file() {
                boxes.push(info(&path));
            }
        }
    }
    if boxes.iter().all(|item| item.state_dir != current)
        && (current.join("approved.json").is_file() || current.join("last-test.json").is_file())
    {
        boxes.push(info(current));
    }
    boxes.sort_by(|left, right| left.name.cmp(&right.name));
    boxes
}

pub fn find_box(current: &Path, name: &str) -> Option<BoxInfo> {
    list_boxes(current)
        .into_iter()
        .find(|item| item.name == name)
}

pub fn recent_across(current: &Path) -> Vec<RecentEvent> {
    let mut events = Vec::new();
    for item in list_boxes(current) {
        collect_box_events(&item, &mut events);
    }
    events.sort_by_key(|item| std::cmp::Reverse(item.when));
    events.truncate(3);
    events
}

pub fn snapshot_count(state_dir: &Path) -> usize {
    let snaps = backup_dest(state_dir, None).join("snapshots");
    fs::read_dir(snaps)
        .map(|entries| {
            entries
                .flatten()
                .filter(|item| item.path().is_file())
                .count()
        })
        .unwrap_or(0)
}

pub fn blocked_reply(state_dir: &Path, box_name: &str) -> Vec<String> {
    let mut dests = Vec::new();
    collect_blocks(state_dir, &mut dests);
    dests.sort();
    dests.dedup();
    let mut lines = vec![box_name.to_string()];
    if dests.is_empty() {
        lines.push("No blocked address is recorded for this box.".into());
        lines.push("Type /review to see what changed.".into());
        return lines;
    }
    lines.push("It tried to reach an address you haven't allowed.".into());
    for dest in dests {
        lines.push(format!("blocked   {dest}"));
    }
    lines.push("Type /review to see what changed.".into());
    lines
}

fn info(state_dir: &Path) -> BoxInfo {
    let name = state_dir
        .file_name()
        .and_then(|item| item.to_str())
        .unwrap_or("box")
        .to_string();
    let detail = match load_approved(state_dir) {
        Ok(approved) => {
            let count = approved.allow.len();
            if count == 1 {
                "1 allowed".into()
            } else {
                format!("{count} allowed")
            }
        }
        Err(_) => "not approved".into(),
    };
    BoxInfo {
        name,
        state_dir: state_dir.to_path_buf(),
        detail,
    }
}

fn vaulte_root(current: &Path) -> Option<PathBuf> {
    let parent = current.parent()?;
    if parent.file_name().and_then(|name| name.to_str()) == Some(".vaulte") {
        Some(parent.to_path_buf())
    } else {
        None
    }
}

fn skip_dir(name: &str) -> bool {
    matches!(
        name,
        "ai-copy" | "ai-proposal" | "check-cache" | "trivy-cache"
    )
}

fn collect_box_events(item: &BoxInfo, events: &mut Vec<RecentEvent>) {
    if let Some(when) = latest_snapshot_time(&item.state_dir) {
        events.push(RecentEvent {
            when,
            box_name: item.name.clone(),
            text: "local snapshot saved".into(),
            blocked: false,
        });
    }
    if let Some(when) = file_time(&item.state_dir.join("approved.json")) {
        events.push(RecentEvent {
            when,
            box_name: item.name.clone(),
            text: "version approved".into(),
            blocked: false,
        });
    }
    if let Some(when) = file_time(&item.state_dir.join("last-check.json")) {
        events.push(RecentEvent {
            when,
            box_name: item.name.clone(),
            text: "check finished".into(),
            blocked: false,
        });
    }
    if let Some(when) = file_time(&item.state_dir.join("last-test.json")) {
        events.push(RecentEvent {
            when,
            box_name: item.name.clone(),
            text: "test finished".into(),
            blocked: false,
        });
    }
    if let Ok(text) = fs::read_to_string(item.state_dir.join("last-test-events.jsonl")) {
        for line in text.lines() {
            let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
                continue;
            };
            if value.get("decision").and_then(|v| v.as_str()) != Some("block") {
                continue;
            }
            let dest = value
                .get("dest")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown");
            let ms = value
                .get("time_unix_ms")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            events.push(RecentEvent {
                when: std::time::UNIX_EPOCH + std::time::Duration::from_millis(ms),
                box_name: item.name.clone(),
                text: format!("blocked {dest}"),
                blocked: true,
            });
        }
    }
}

fn collect_blocks(state_dir: &Path, dests: &mut Vec<String>) {
    let Ok(text) = fs::read_to_string(state_dir.join("last-test-events.jsonl")) else {
        return;
    };
    for line in text.lines() {
        let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if value.get("decision").and_then(|v| v.as_str()) != Some("block") {
            continue;
        }
        if let Some(dest) = value.get("dest").and_then(|v| v.as_str()) {
            dests.push(dest.to_string());
        }
    }
}

fn latest_snapshot_time(state_dir: &Path) -> Option<SystemTime> {
    let snaps = backup_dest(state_dir, None).join("snapshots");
    let entries = fs::read_dir(snaps).ok()?;
    let mut latest = None;
    for entry in entries.flatten() {
        if !entry.path().is_file() {
            continue;
        }
        let modified = entry.metadata().and_then(|meta| meta.modified()).ok()?;
        latest = Some(match latest {
            Some(current) if current >= modified => current,
            _ => modified,
        });
    }
    latest
}

fn file_time(path: &Path) -> Option<SystemTime> {
    fs::metadata(path).and_then(|meta| meta.modified()).ok()
}
