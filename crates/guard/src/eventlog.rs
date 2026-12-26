use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

#[derive(Serialize)]
pub struct Event {
    pub time_unix_ms: u128,
    pub mode: String,
    pub decision: String,
    pub reason: String,
    pub dest: String,
    pub kind: String,
}

pub struct EventLog {
    path: PathBuf,
    lock: Mutex<()>,
}

impl EventLog {
    pub fn new(path: impl AsRef<Path>) -> Self {
        Self {
            path: path.as_ref().to_path_buf(),
            lock: Mutex::new(()),
        }
    }

    pub fn write(&self, mode: &str, decision: &str, reason: &str, dest: &str, kind: &str) {
        let event = Event {
            time_unix_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis())
                .unwrap_or(0),
            mode: mode.into(),
            decision: decision.into(),
            reason: reason.into(),
            dest: dest.into(),
            kind: kind.into(),
        };
        let line = serde_json::to_string(&event).unwrap_or_else(|_| "{}".into());
        let _guard = self.lock.lock().unwrap_or_else(|err| err.into_inner());
        if let Some(parent) = self.path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(mut file) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
        {
            let _ = writeln!(file, "{line}");
        }
        eprintln!("{decision} {kind} {dest}: {reason}");
    }
}
