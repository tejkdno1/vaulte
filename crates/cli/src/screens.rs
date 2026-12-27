use std::fs;
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use vaulte_ai::config_from_env;
use vaulte_runner::{
    HTTPS_HOST_PORT, backup_dest, https_port_for, live_running, load_approved, load_check,
    load_test,
};

use crate::files::{changed_files, folder_label, tested_file_names};
use crate::sanitize::clean_text;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Screen {
    FirstRun,
    Home,
    Chat,
    Review,
    Files,
    Blocked,
    Error,
    Details,
    Confirm,
    Progress,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineKind {
    Heading,
    Message,
    Body,
    Choice,
    Blank,
    Hint,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ViewLine {
    pub kind: LineKind,
    pub text: String,
    pub selected: bool,
    pub danger: bool,
}

impl ViewLine {
    pub fn rail(&self) -> bool {
        matches!(self.kind, LineKind::Heading | LineKind::Message)
    }
}

#[derive(Clone, Debug)]
pub struct Facts {
    pub first_run: bool,
    pub app_name: String,
    pub live: bool,
    pub answering: bool,
    pub port: u16,
    pub check_ok: bool,
    pub check_summary: String,
    pub warnings: usize,
    pub backup: String,
    pub backup_detail: String,
    pub ai_ready: bool,
    pub allowed: Vec<String>,
    pub new_destinations: Vec<String>,
    pub files_changed: Option<Vec<String>>,
    pub tested_files: Vec<String>,
    pub serious: Vec<String>,
    pub failed_checks: Vec<String>,
    pub approved_digest: Option<String>,
    pub tested_digest: Option<String>,
    pub code_changed: bool,
    pub app_dir: Option<PathBuf>,
}

#[derive(Clone, Debug)]
pub struct Problem {
    pub title: String,
    pub reason: String,
    pub running: String,
    pub next: String,
}

pub fn ai_ready() -> bool {
    let config = config_from_env();
    if config.provider == "fake" {
        return true;
    }
    std::env::var("VAULTE_AI_API_KEY")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .is_some()
}

pub fn gather(state_dir: &Path) -> Facts {
    let approved = load_approved(state_dir).ok();
    let test = load_test(state_dir).ok();
    let first_run = approved.is_none() && test.is_none();
    let app_dir = test
        .as_ref()
        .filter(|item| !item.app_dir.is_empty())
        .map(|item| PathBuf::from(&item.app_dir));
    let app_name = app_dir
        .as_ref()
        .map(|path| {
            if path.file_name().and_then(|name| name.to_str()) == Some("v1")
                || path
                    .parent()
                    .and_then(|parent| parent.file_name())
                    .and_then(|name| name.to_str())
                    == Some("versions")
            {
                path.parent()
                    .and_then(|parent| parent.parent())
                    .map(folder_label)
                    .unwrap_or_else(|| folder_label(path))
            } else {
                folder_label(path)
            }
        })
        .unwrap_or_else(|| {
            state_dir
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("app")
                .to_string()
        });
    let live = live_running(state_dir);
    let port = live
        .as_ref()
        .map(|running| {
            if running.front_port == 0 {
                https_port_for(state_dir).unwrap_or(HTTPS_HOST_PORT)
            } else {
                running.front_port
            }
        })
        .unwrap_or_else(|| https_port_for(state_dir).unwrap_or(HTTPS_HOST_PORT));
    let answering = live.is_some() && port_open(port);
    let check = load_check(state_dir).ok();
    let serious = check
        .as_ref()
        .map(|report| {
            report
                .serious()
                .into_iter()
                .map(plain_finding)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let failed_checks = check
        .as_ref()
        .map(|report| report.failed_to_run.clone())
        .unwrap_or_default();
    let warnings = check
        .as_ref()
        .map(|report| report.warnings().len())
        .unwrap_or(0);
    let check_ok = check.is_some() && serious.is_empty() && failed_checks.is_empty();
    let check_summary = if check.is_none() {
        "No check has been run yet".into()
    } else if !failed_checks.is_empty() {
        format!("A check could not run: {}", failed_checks.join("; "))
    } else if !serious.is_empty() {
        serious[0].clone()
    } else {
        "No serious findings on the last tested version".into()
    };
    let allowed = approved
        .as_ref()
        .map(|item| item.allow.clone())
        .unwrap_or_default();
    let mut new_destinations = Vec::new();
    if let Some(test) = &test {
        for dest in &test.destinations {
            if !allowed.iter().any(|item| item == dest) {
                new_destinations.push(dest.clone());
            }
        }
    }
    let code_changed = match (&approved, &test) {
        (Some(approved), Some(test)) => approved.digest != test.digest,
        (None, Some(_)) => true,
        _ => false,
    };
    let (backup, backup_detail) = backup_lines(state_dir);
    Facts {
        first_run,
        app_name,
        live: live.is_some(),
        answering,
        port,
        check_ok,
        check_summary,
        warnings,
        backup,
        backup_detail,
        ai_ready: ai_ready(),
        allowed,
        new_destinations,
        files_changed: changed_files(state_dir),
        tested_files: tested_file_names(state_dir),
        serious,
        failed_checks,
        approved_digest: approved.map(|item| item.digest),
        tested_digest: test.as_ref().map(|item| item.digest.clone()),
        code_changed,
        app_dir,
    }
}

pub fn blocked_problem(facts: &Facts) -> Option<Problem> {
    if !facts.failed_checks.is_empty() {
        return Some(Problem {
            title: "BLOCKED".into(),
            reason: format!("A check could not run: {}.", facts.failed_checks.join("; ")),
            running: running_sentence(facts),
            next: "Keep the current version, or run the check again.".into(),
        });
    }
    if let Some(finding) = facts.serious.first() {
        return Some(Problem {
            title: "BLOCKED".into(),
            reason: finding.clone(),
            running: running_sentence(facts),
            next: "Keep the current version until that problem is fixed.".into(),
        });
    }
    if let Some(dest) = facts.new_destinations.first() {
        return Some(Problem {
            title: "BLOCKED".into(),
            reason: format!("This version tried to reach {dest}. That place is not allowed."),
            running: running_sentence(facts),
            next: "Keep the current version, or review the new place before you approve.".into(),
        });
    }
    None
}

pub fn error_problem(facts: &Facts, happened: &str) -> Problem {
    Problem {
        title: "Could not finish that step".into(),
        reason: plain_error(happened, facts.port),
        running: running_sentence(facts),
        next: if facts.live {
            "Leave it running, or try again.".into()
        } else {
            "Try again, or leave it stopped.".into()
        },
    }
}

pub fn running_sentence(facts: &Facts) -> String {
    if facts.live && facts.answering {
        "The app is running.".into()
    } else if facts.live {
        format!(
            "The app container is running, but 127.0.0.1:{} is not answering.",
            facts.port
        )
    } else {
        "The app is not running.".into()
    }
}

pub struct RenderInput<'a> {
    pub screen: Screen,
    pub facts: &'a Facts,
    pub selected: usize,
    pub chat: &'a [String],
    pub details: bool,
    pub problem: Option<&'a Problem>,
    pub progress: &'a str,
    pub confirm_prompt: &'a str,
}

pub fn render(input: RenderInput<'_>) -> Vec<ViewLine> {
    let RenderInput {
        screen,
        facts,
        selected,
        chat,
        details,
        problem,
        progress,
        confirm_prompt,
    } = input;
    match screen {
        Screen::FirstRun => first_run(selected),
        Screen::Home => home(facts, selected, details),
        Screen::Chat => chat_screen(facts, chat),
        Screen::Review => review(facts, selected),
        Screen::Files => files_screen(facts),
        Screen::Blocked => blocked(facts, selected, problem),
        Screen::Error => error_screen(selected, problem),
        Screen::Details => details_screen(facts),
        Screen::Confirm => confirm_screen(confirm_prompt),
        Screen::Progress => progress_screen(progress),
    }
}

pub fn choices(screen: Screen, facts: &Facts) -> Vec<&'static str> {
    match screen {
        Screen::FirstRun => vec!["Choose a folder", "Quit"],
        Screen::Home => {
            let mut items = Vec::new();
            if !facts.live && facts.approved_digest.is_some() {
                items.push("Start the approved version");
            }
            if facts.app_dir.is_some() {
                items.push("Update the app");
            }
            items.push("Chat");
            if facts.code_changed {
                items.push("Review this update");
            }
            items
        }
        Screen::Review => {
            let mut items = vec!["Keep the current version"];
            if facts.serious.is_empty() && facts.failed_checks.is_empty() {
                items.push("Approve this update");
            }
            items.push("Show the files");
            items.push("See technical detail");
            items
        }
        Screen::Blocked => vec!["Keep the current version", "See what blocked it"],
        Screen::Error => {
            if facts.live {
                vec![
                    "Leave the current app running",
                    "Try start again",
                    "See technical detail",
                ]
            } else {
                vec![
                    "Leave it stopped",
                    "Try start again",
                    "See technical detail",
                ]
            }
        }
        _ => Vec::new(),
    }
}

pub fn render_text(lines: &[ViewLine]) -> String {
    let mut out = String::new();
    for line in lines {
        if line.rail() {
            out.push_str("▌ ");
        } else if !line.text.is_empty() {
            out.push_str("  ");
        }
        if line.selected {
            out.push_str("▸ ");
        }
        out.push_str(&line.text);
        out.push('\n');
    }
    out
}

fn first_run(selected: usize) -> Vec<ViewLine> {
    let mut lines = vec![
        heading("Set up one app"),
        body("Choose the app folder. Vaulte tests it with fake data"),
        body("and starts it only after you approve."),
        blank(),
        message("Next: choose the app folder."),
        body("Type the folder path in the input line, then Enter."),
    ];
    lines.extend(choice_lines(&["Choose a folder", "Quit"], selected));
    lines
}

fn home(facts: &Facts, selected: usize, details: bool) -> Vec<ViewLine> {
    let mut lines = vec![heading(&format!(
        "Home                                         {}",
        facts.app_name
    ))];
    lines.push(blank());
    if facts.live && facts.answering {
        lines.push(message("App          Answering on this Mac"));
        lines.push(body(&format!(
            "Live check: 127.0.0.1:{} is open",
            facts.port
        )));
    } else if facts.live {
        lines.push(message("App          Running, not answering"));
        lines.push(body(&format!(
            "Live check found the app, but 127.0.0.1:{} is closed",
            facts.port
        )));
    } else {
        lines.push(message("App          Not running"));
        lines.push(body("Live check found no app container"));
    }
    lines.push(blank());
    lines.push(message(&format!("Last check   {}", facts.check_summary)));
    if facts.warnings > 0 {
        lines.push(body("Warnings are under details"));
    }
    lines.push(blank());
    lines.push(message(&format!("Backup       {}", facts.backup)));
    lines.push(body(&facts.backup_detail));
    lines.push(blank());
    let next = home_next(facts);
    lines.push(message(&format!("Next: {next}")));
    let items = choices(Screen::Home, facts);
    let labels: Vec<&str> = items;
    lines.extend(choice_lines(&labels, selected));
    if details {
        lines.push(blank());
        lines.extend(details_lines(facts));
    }
    if !facts.ai_ready {
        lines.push(blank());
        lines.push(body("Questions wait until AI is set up."));
    }
    lines
}

fn chat_screen(facts: &Facts, chat: &[String]) -> Vec<ViewLine> {
    let mut lines = vec![heading("Chat"), blank()];
    if chat.is_empty() {
        lines.push(message("Slash commands work from the input line."));
        lines.push(body("Type /status, /review, /traffic, /help, or /quit."));
    } else {
        for item in chat {
            for part in item.lines() {
                if part.trim().is_empty() {
                    lines.push(blank());
                } else {
                    lines.push(message(part));
                }
            }
            lines.push(blank());
        }
    }
    if !facts.ai_ready {
        lines.push(message("Questions wait until AI is set up."));
        lines.push(body("Slash commands work now."));
    }
    lines
}

fn review(facts: &Facts, selected: usize) -> Vec<ViewLine> {
    let mut lines = vec![heading("Review this update"), blank()];
    match &facts.files_changed {
        Some(files) if files.is_empty() => {
            lines.push(message("0 files changed"));
        }
        Some(files) => {
            lines.push(message(&format!("{} files changed", files.len())));
            lines.push(body("Show the files is in the list below."));
        }
        None => {
            lines.push(message(
                "Changed files are not recorded for the approved version yet.",
            ));
            lines.push(body("Show the files lists the tested version."));
        }
    }
    lines.push(blank());
    lines.push(message("Allowed destinations"));
    if facts.allowed.is_empty() {
        lines.push(body("none"));
    } else {
        for dest in &facts.allowed {
            lines.push(body(dest));
        }
    }
    lines.push(blank());
    lines.push(message("New destinations"));
    if facts.new_destinations.is_empty() {
        lines.push(body("none"));
    } else {
        for dest in &facts.new_destinations {
            lines.push(ViewLine {
                kind: LineKind::Body,
                text: dest.clone(),
                selected: false,
                danger: true,
            });
        }
    }
    lines.push(blank());
    lines.push(message("Checks"));
    lines.push(body(&facts.check_summary));
    if facts.warnings > 0 {
        lines.push(body("Warnings are under details"));
    }
    lines.push(blank());
    lines.push(message("The current app stays as it is until you approve."));
    lines.push(blank());
    let items = choices(Screen::Review, facts);
    lines.extend(choice_lines(&items, selected));
    lines.push(blank());
    lines.push(body("Keep is selected. Enter changes nothing."));
    lines.push(body("If you choose Approve, type APPROVE."));
    lines
}

fn files_screen(facts: &Facts) -> Vec<ViewLine> {
    let mut lines = vec![heading("Changed files"), blank()];
    let names = facts
        .files_changed
        .clone()
        .filter(|items| !items.is_empty())
        .unwrap_or_else(|| facts.tested_files.clone());
    if names.is_empty() {
        lines.push(message("No file list is recorded yet."));
    } else {
        for name in names {
            lines.push(message(&name));
        }
    }
    lines
}

fn blocked(facts: &Facts, selected: usize, problem: Option<&Problem>) -> Vec<ViewLine> {
    let fallback = blocked_problem(facts).unwrap_or(Problem {
        title: "BLOCKED".into(),
        reason: "This version cannot start.".into(),
        running: running_sentence(facts),
        next: "Keep the current version.".into(),
    });
    let problem = problem.unwrap_or(&fallback);
    let mut lines = vec![
        heading(&problem.title),
        blank(),
        message(&problem.reason),
        blank(),
        message(&problem.running),
        blank(),
    ];
    lines.extend(choice_lines(&choices(Screen::Blocked, facts), selected));
    lines.push(blank());
    lines.push(body(&problem.next));
    lines
}

fn error_screen(selected: usize, problem: Option<&Problem>) -> Vec<ViewLine> {
    let problem = problem.cloned().unwrap_or(Problem {
        title: "Could not finish that step".into(),
        reason: "The step failed.".into(),
        running: "The app is not running.".into(),
        next: "Try again, or leave it stopped.".into(),
    });
    let mut lines = vec![
        heading(&problem.title),
        blank(),
        message("What happened"),
        message(&problem.reason),
        blank(),
        message("App"),
        message(&problem.running),
        blank(),
        message("What to do"),
        message(&problem.next),
        blank(),
    ];
    let items = if problem.running.contains("not running") {
        vec![
            "Leave it stopped",
            "Try start again",
            "See technical detail",
        ]
    } else {
        vec![
            "Leave the current app running",
            "Try start again",
            "See technical detail",
        ]
    };
    lines.extend(choice_lines(&items, selected));
    lines
}

fn details_screen(facts: &Facts) -> Vec<ViewLine> {
    let mut lines = vec![heading("Details"), blank()];
    lines.extend(details_lines(facts));
    lines
}

fn confirm_screen(prompt: &str) -> Vec<ViewLine> {
    vec![
        heading("Type APPROVE to continue"),
        blank(),
        message(prompt),
        blank(),
        body("Any other text cancels. Esc goes back."),
    ]
}

fn progress_screen(progress: &str) -> Vec<ViewLine> {
    vec![
        heading("Working"),
        blank(),
        message(progress),
        blank(),
        body("This step cannot be cancelled safely."),
        body("Wait until it finishes."),
    ]
}

fn details_lines(facts: &Facts) -> Vec<ViewLine> {
    let mut lines = Vec::new();
    if let Some(digest) = &facts.approved_digest {
        lines.push(message(&format!(
            "Approved version   {}",
            short_digest(digest)
        )));
    } else {
        lines.push(message("Approved version   none"));
    }
    if facts.allowed.is_empty() {
        lines.push(message("Allowed            none"));
    } else {
        lines.push(message(&format!(
            "Allowed            {}",
            facts.allowed.join(", ")
        )));
    }
    if let Some(digest) = &facts.tested_digest {
        lines.push(message(&format!(
            "Last tested        {}",
            short_digest(digest)
        )));
    }
    lines.push(message(&format!("Snapshot           {}", facts.backup)));
    if let Some(dir) = &facts.app_dir {
        lines.push(message(&format!("App folder         {}", dir.display())));
    }
    lines
}

fn home_next(facts: &Facts) -> String {
    if !facts.serious.is_empty() || !facts.failed_checks.is_empty() {
        "see what blocked the last check.".into()
    } else if facts.code_changed {
        "review this update.".into()
    } else if !facts.live && facts.approved_digest.is_some() {
        "start the approved version.".into()
    } else if facts.live && !facts.answering {
        "find out why the app is not answering.".into()
    } else if facts.live {
        "the app is answering on this Mac.".into()
    } else {
        "update the app.".into()
    }
}

fn choice_lines(items: &[&str], selected: usize) -> Vec<ViewLine> {
    items
        .iter()
        .enumerate()
        .map(|(index, item)| choice(item, index == selected))
        .collect()
}

fn heading(text: &str) -> ViewLine {
    ViewLine {
        kind: LineKind::Heading,
        text: text.to_string(),
        selected: false,
        danger: false,
    }
}

fn message(text: &str) -> ViewLine {
    ViewLine {
        kind: LineKind::Message,
        text: text.to_string(),
        selected: false,
        danger: false,
    }
}

fn body(text: &str) -> ViewLine {
    ViewLine {
        kind: LineKind::Body,
        text: text.to_string(),
        selected: false,
        danger: false,
    }
}

fn choice(text: &str, selected: bool) -> ViewLine {
    ViewLine {
        kind: LineKind::Choice,
        text: text.to_string(),
        selected,
        danger: false,
    }
}

fn blank() -> ViewLine {
    ViewLine {
        kind: LineKind::Blank,
        text: String::new(),
        selected: false,
        danger: false,
    }
}

fn plain_finding(finding: &vaulte_runner::Finding) -> String {
    let detail = clean_text(&finding.detail);
    if detail.trim().is_empty() {
        clean_text(&finding.title)
    } else {
        format!("{} {}", clean_text(&finding.title), detail)
    }
}

fn plain_error(happened: &str, port: u16) -> String {
    let cleaned = clean_text(happened);
    let lower = cleaned.to_ascii_lowercase();
    if lower.contains("18443") || lower.contains("caddy") || lower.contains("https") {
        format!("The local HTTPS address 127.0.0.1:{port} did not open.")
    } else {
        cleaned
    }
}

fn short_digest(digest: &str) -> String {
    if digest.len() > 18 {
        format!("{}…", &digest[..18])
    } else {
        digest.to_string()
    }
}

fn port_open(port: u16) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok()
}

fn backup_lines(state_dir: &Path) -> (String, String) {
    let dest = backup_dest(state_dir, None);
    let snaps = dest.join("snapshots");
    let Ok(entries) = fs::read_dir(&snaps) else {
        return (
            "No local snapshot found".into(),
            "A local folder is not a copy off this Mac".into(),
        );
    };
    let mut latest: Option<(SystemTime, String)> = None;
    let mut count = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        count += 1;
        let modified = entry
            .metadata()
            .and_then(|meta| meta.modified())
            .unwrap_or(UNIX_EPOCH);
        let name = entry.file_name().to_string_lossy().into_owned();
        match &latest {
            Some((time, _)) if *time >= modified => {}
            _ => latest = Some((modified, name)),
        }
    }
    let Some((modified, name)) = latest else {
        return (
            "No local snapshot found".into(),
            "A local folder is not a copy off this Mac".into(),
        );
    };
    let age = age_text(modified);
    let short = if name.len() > 8 { &name[..8] } else { &name };
    (
        format!("Last local snapshot: {age}"),
        format!("{count} snapshot files on this Mac only  {short}"),
    )
}

fn age_text(modified: SystemTime) -> String {
    let Ok(elapsed) = SystemTime::now().duration_since(modified) else {
        return "just now".into();
    };
    let secs = elapsed.as_secs();
    if secs < 90 {
        "just now".into()
    } else if secs < 90 * 60 {
        format!("{} minutes ago", secs / 60)
    } else if secs < 36 * 3600 {
        let hours = secs / 3600;
        if hours == 1 {
            "1 hour ago".into()
        } else {
            format!("{hours} hours ago")
        }
    } else {
        format!("{} days ago", secs / 86400)
    }
}
