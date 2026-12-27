use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;

use vaulte_runner::{
    Engine, approve_keep_rules, approve_learned, confirm_ready, deploy, live_running,
    load_approved, load_running, load_test, run_check_for_test, run_test_app, state_dir_for_app,
    stop_running,
};

use crate::boxes::{blocked_reply, find_box, list_boxes, snapshot_count};
use crate::chat::{PendingChat, preview_chat, preview_generic_chat, send_chat};
use crate::commands::{Input, Slash, parse_input, slash_arg, split_target, stage2_text};
use crate::files::{
    current_marker, record_tested_files, remember_approved_files, save_approved_files_from_test,
};
use crate::sanitize::clean_text;
use crate::screens::{
    Facts, Problem, Screen, ViewLine, blocked_problem, choices, error_problem, gather, render,
};

const COMPLETE: &[&str] = &[
    "/new", "/use", "/review", "/help", "/status", "/traffic", "/delete", "/update", "/quit",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PendingAction {
    Approve,
    RetryStart,
}

enum JobResult {
    Update(Result<(), String>),
    Start(Result<(), String>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TalkLine {
    pub prompt: bool,
    pub text: String,
    pub danger: bool,
}

pub struct App {
    pub state_dir: PathBuf,
    pub screen: Screen,
    pub selected: usize,
    pub input: String,
    pub details: bool,
    pub chat: Vec<String>,
    pub pending_chat: Option<PendingChat>,
    pub problem: Option<Problem>,
    pub progress: String,
    pub confirm_prompt: String,
    pub talk: Vec<TalkLine>,
    pub delete_pending: Option<(String, PathBuf)>,
    pub awaiting_folder: bool,
    aim: Option<PathBuf>,
    pending_action: Option<PendingAction>,
    back: Screen,
    job: Option<Receiver<JobResult>>,
    complete_at: usize,
    pub suggest_sel: usize,
}

impl App {
    pub fn new(state_dir: PathBuf) -> Self {
        vaulte_runner::clear_stale_running(&state_dir);
        remember_if_current(&state_dir);
        let facts = gather(&state_dir);
        let screen = if list_boxes(&state_dir).is_empty() && facts.first_run {
            Screen::FirstRun
        } else {
            Screen::Home
        };
        Self {
            state_dir,
            screen,
            selected: 0,
            input: String::new(),
            details: false,
            chat: Vec::new(),
            pending_chat: None,
            problem: None,
            progress: String::new(),
            confirm_prompt: String::new(),
            talk: Vec::new(),
            delete_pending: None,
            awaiting_folder: false,
            aim: None,
            pending_action: None,
            back: Screen::Home,
            job: None,
            complete_at: 0,
            suggest_sel: 0,
        }
    }

    pub fn box_label(&self) -> String {
        self.state_dir
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("todo")
            .to_string()
    }

    pub fn suggestions(&self) -> Vec<String> {
        let token = current_token(&self.input);
        if token.starts_with('@') {
            let prefix = token.trim_start_matches('@');
            return list_boxes(&self.state_dir)
                .into_iter()
                .filter(|item| item.name.starts_with(prefix))
                .map(|item| format!("@{}", item.name))
                .collect();
        }
        if token.starts_with('/') {
            return COMPLETE
                .iter()
                .copied()
                .filter(|item| item.starts_with(token))
                .map(str::to_string)
                .collect();
        }
        Vec::new()
    }

    pub fn open_help(&mut self) {
        self.input.clear();
        self.run_slash(Slash::Help, "/help");
    }

    pub fn facts(&self) -> Facts {
        gather(&self.state_dir)
    }

    pub fn current_name(&self) -> String {
        self.aim
            .as_ref()
            .and_then(|path| path.file_name())
            .and_then(|name| name.to_str())
            .unwrap_or("vaulte")
            .to_string()
    }

    pub fn lines(&self) -> Vec<ViewLine> {
        let facts = self.facts();
        render(crate::screens::RenderInput {
            screen: self.screen,
            facts: &facts,
            selected: self.selected,
            chat: &self.chat,
            details: self.details,
            problem: self.problem.as_ref(),
            progress: &self.progress,
            confirm_prompt: &self.confirm_prompt,
        })
    }

    pub fn talk_text(&self) -> String {
        self.talk
            .iter()
            .map(|line| line.text.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub fn hint(&self) -> &'static str {
        match self.screen {
            Screen::FirstRun => "/help /quit",
            Screen::Chat => "/status /review /traffic /help /send /quit",
            Screen::Confirm => "Type APPROVE, or Esc to go back",
            Screen::Progress => "Working",
            Screen::Home => "/ commands · @ pick a box · tab complete · esc cancel",
            _ => "/status /review /traffic /help /quit",
        }
    }

    pub fn esc_label(&self) -> &'static str {
        match self.screen {
            Screen::FirstRun | Screen::Home => "Esc cancel",
            _ => "Esc back",
        }
    }

    pub fn poll_job(&mut self) {
        let Some(job) = &self.job else {
            return;
        };
        match job.try_recv() {
            Ok(JobResult::Update(result)) => {
                self.job = None;
                match result {
                    Ok(()) => {
                        remember_if_current(&self.state_dir);
                        let facts = self.facts();
                        if blocked_problem(&facts).is_some() {
                            self.problem = blocked_problem(&facts);
                            self.screen = Screen::Blocked;
                        } else {
                            self.screen = Screen::Review;
                        }
                        self.selected = 0;
                    }
                    Err(err) => self.show_error(&err),
                }
            }
            Ok(JobResult::Start(result)) => {
                self.job = None;
                match result {
                    Ok(()) => {
                        self.screen = Screen::Home;
                        self.aim = None;
                    }
                    Err(err) => self.show_error(&err),
                }
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.job = None;
                self.show_error("The step stopped before it finished.");
            }
        }
    }

    pub fn busy(&self) -> bool {
        self.job.is_some()
    }

    pub fn move_sel(&mut self, delta: isize) {
        if self.screen == Screen::Home {
            let count = self.suggestions().len();
            if count == 0 {
                return;
            }
            let current = self.suggest_sel as isize + delta;
            self.suggest_sel = current.rem_euclid(count as isize) as usize;
            return;
        }
        let facts = self.facts();
        let count = choices(self.screen, &facts).len();
        if count == 0 {
            return;
        }
        let current = self.selected as isize + delta;
        let next = current.rem_euclid(count as isize);
        self.selected = next as usize;
    }

    pub fn complete(&mut self) {
        let matches = self.suggestions();
        if matches.is_empty() {
            return;
        }
        let next = matches[self.suggest_sel % matches.len()].clone();
        let start = token_start(&self.input);
        self.input.replace_range(start.., &format!("{next} "));
        self.suggest_sel = (self.suggest_sel + 1) % matches.len();
        self.complete_at = self.complete_at.wrapping_add(1);
    }

    pub fn on_esc(&mut self) -> bool {
        if self.busy() {
            return false;
        }
        if let Some((name, _)) = self.delete_pending.take() {
            self.aim = None;
            self.push_rail(&name, "Delete cancelled. Nothing changed.", false);
            self.input.clear();
            return false;
        }
        if self.awaiting_folder {
            self.awaiting_folder = false;
            self.push_rail("vaulte", "New box cancelled.", false);
            self.input.clear();
            return false;
        }
        if !self.input.is_empty() {
            self.input.clear();
            self.complete_at = 0;
            self.suggest_sel = 0;
            return false;
        }
        match self.screen {
            Screen::FirstRun | Screen::Home => true,
            Screen::Confirm => {
                self.screen = self.back;
                self.pending_action = None;
                self.input.clear();
                false
            }
            Screen::Chat
            | Screen::Review
            | Screen::Blocked
            | Screen::Error
            | Screen::Details
            | Screen::Files => {
                self.screen = Screen::Home;
                self.aim = None;
                self.details = false;
                false
            }
            Screen::Progress => false,
        }
    }

    pub fn submit(&mut self) -> bool {
        if self.busy() {
            return false;
        }
        let typed = clean_text(&self.input);
        self.input.clear();
        self.complete_at = 0;
        self.suggest_sel = 0;
        if self.screen == Screen::Confirm {
            return self.finish_confirm(&typed);
        }
        if self.screen == Screen::Home && !typed.is_empty() {
            self.push_prompt(&typed);
        }
        if self.delete_pending.is_some() {
            return self.finish_delete(&typed);
        }
        if self.awaiting_folder {
            self.choose_folder(&typed);
            return false;
        }
        let (target, rest) = split_target(&typed);
        if let Some(name) = target {
            if !self.point_at(&name) {
                self.home_note(&format!("No box named {name}."));
                return false;
            }
            if rest.is_empty() {
                self.home_note(&format!(
                    "Type a command after @{name}. Example: @{name} /review"
                ));
                return false;
            }
            return self.dispatch(&rest);
        }
        self.aim = None;
        if self.screen == Screen::FirstRun {
            match parse_input(&typed) {
                Input::Slash(slash) => return self.run_slash(slash, ""),
                Input::Empty => return self.activate(),
                Input::Chat(text) => {
                    self.choose_folder(&text);
                    return false;
                }
            }
        }
        self.dispatch(&typed)
    }

    fn dispatch(&mut self, typed: &str) -> bool {
        match parse_input(typed) {
            Input::Slash(slash) => self.run_slash(slash, typed),
            Input::Empty => self.activate(),
            Input::Chat(text) => {
                self.ask(&text);
                false
            }
        }
    }

    fn activate(&mut self) -> bool {
        if self.screen == Screen::Home {
            return false;
        }
        let facts = self.facts();
        let items = choices(self.screen, &facts);
        let Some(choice) = items.get(self.selected).copied() else {
            return false;
        };
        match (self.screen, choice) {
            (Screen::FirstRun, "Quit") => true,
            (Screen::FirstRun, "Choose a folder") => false,
            (Screen::Review, "Keep the current version") => {
                self.screen = Screen::Home;
                self.aim = None;
                false
            }
            (Screen::Review, "Approve this update") => {
                self.begin_confirm(
                    PendingAction::Approve,
                    "This allows the tested version. It does not start it.",
                );
                false
            }
            (Screen::Review, "Show the files") => {
                self.screen = Screen::Files;
                self.back = Screen::Review;
                false
            }
            (Screen::Review, "See technical detail") => {
                self.screen = Screen::Details;
                self.back = Screen::Review;
                false
            }
            (Screen::Blocked, "Keep the current version") => {
                self.screen = Screen::Home;
                self.aim = None;
                false
            }
            (Screen::Blocked, "See what blocked it") => {
                self.screen = Screen::Details;
                self.back = Screen::Blocked;
                false
            }
            (Screen::Error, "Leave it stopped")
            | (Screen::Error, "Leave the current app running") => {
                self.screen = Screen::Home;
                self.aim = None;
                false
            }
            (Screen::Error, "Try start again") => {
                self.begin_confirm(
                    PendingAction::RetryStart,
                    "This starts the approved version on this Mac.",
                );
                false
            }
            (Screen::Error, "See technical detail") => {
                self.screen = Screen::Details;
                self.back = Screen::Error;
                false
            }
            _ => false,
        }
    }

    fn run_slash(&mut self, slash: Slash, typed: &str) -> bool {
        match slash {
            Slash::Quit => true,
            Slash::Help => {
                self.home_note(&plain_help());
                false
            }
            Slash::Status => {
                if !self.need_aim("/status") {
                    return false;
                }
                self.home_note(&plain_status(&self.facts()));
                false
            }
            Slash::Review => {
                if !self.need_aim("/review") {
                    return false;
                }
                self.open_review();
                false
            }
            Slash::Update => {
                if !self.need_aim("/update") {
                    return false;
                }
                self.start_update(None);
                false
            }
            Slash::New => {
                let arg = slash_arg(typed);
                if arg.is_empty() {
                    self.awaiting_folder = true;
                    self.home_note("Type the app folder path, then Enter. Esc cancels.");
                } else {
                    self.choose_folder(&arg);
                }
                false
            }
            Slash::Use => {
                self.home_note("No box is selected. Pick one with @name, then run the command. Example: @todo /review");
                false
            }
            Slash::Delete => {
                if !self.need_aim("/delete") {
                    return false;
                }
                self.begin_delete();
                false
            }
            Slash::Traffic => {
                if !self.need_aim("/traffic") {
                    return false;
                }
                self.home_note(&plain_traffic(&self.state_dir));
                false
            }
            Slash::Send => {
                let Some(pending) = self.pending_chat.take() else {
                    self.home_note("Nothing is waiting to send. Type a question first.");
                    return false;
                };
                if !self.facts().ai_ready {
                    self.home_note("Questions wait until AI is set up.");
                    return false;
                }
                self.home_note("Consent recorded. Sending the previewed chat.");
                match send_chat(&pending) {
                    Ok(reply) => self.home_note(&reply),
                    Err(err) => self.home_note(&format!(
                        "{err}\nSlash commands still work with no API key."
                    )),
                }
                false
            }
            Slash::Cancel => {
                if self.pending_chat.take().is_some() {
                    self.home_note("Pending chat preview dropped. Nothing was sent.");
                } else {
                    self.home_note("No pending chat preview.");
                }
                false
            }
            Slash::Stage2(name) => {
                if !self.need_aim(&format!("/{name}")) {
                    return false;
                }
                self.home_note(&stage2_text(&name));
                false
            }
            Slash::Unknown(name) => {
                self.home_note(&format!("Unknown slash command /{name}. Type /help."));
                false
            }
        }
    }

    fn ask(&mut self, text: &str) {
        if self.aim.is_none() {
            self.ask_generic(text);
            return;
        }
        if looks_blocked(text) {
            let name = self.current_name();
            for (index, line) in blocked_reply(&self.state_dir, &name)
                .into_iter()
                .enumerate()
            {
                let danger = line.starts_with("blocked");
                if index == 0 {
                    self.push_rail_raw(&line, false);
                } else if danger {
                    self.push_rail_raw(&format!("  {line}"), true);
                } else {
                    self.push_rail_raw(&line, false);
                }
            }
            return;
        }
        if !self.facts().ai_ready {
            self.home_note("Questions wait until AI is set up. Slash commands work now.");
            return;
        }
        match preview_chat(&self.state_dir, text) {
            Ok(pending) => {
                self.home_note(&pending.preview);
                self.pending_chat = Some(pending);
            }
            Err(err) => self.home_note(&err),
        }
    }

    fn ask_generic(&mut self, text: &str) {
        if !crate::screens::ai_ready() {
            self.home_note(
                "Questions wait until AI is set up. You can talk to Vaulte without picking a box.\n\
Use @name for one box, for example @todo /status. Slash commands work now.",
            );
            return;
        }
        match preview_generic_chat(&self.state_dir, text) {
            Ok(pending) => {
                self.home_note(&pending.preview);
                self.pending_chat = Some(pending);
            }
            Err(err) => self.home_note(&err),
        }
    }

    fn choose_folder(&mut self, text: &str) {
        self.awaiting_folder = false;
        let path = PathBuf::from(text.trim());
        if !path.is_dir() {
            self.home_note("That folder was not found. Type a folder path, then Enter.");
            return;
        }
        let state_dir = state_dir_for_app(&path);
        let _ = std::fs::create_dir_all(&state_dir);
        write_marker(&state_dir);
        self.state_dir = state_dir;
        self.aim = None;
        self.screen = Screen::Home;
        if load_test(&self.state_dir).is_err() {
            self.start_update(Some(path));
        }
    }

    fn start_update(&mut self, app_dir: Option<PathBuf>) {
        let dir = app_dir.or_else(|| self.facts().app_dir.clone());
        let Some(dir) = dir else {
            self.show_error("No app folder is recorded. Choose a folder first.");
            return;
        };
        self.screen = Screen::Progress;
        self.progress = "Testing with fake data.".into();
        let state_dir = self.state_dir.clone();
        let (tx, rx) = mpsc::channel();
        self.job = Some(rx);
        thread::spawn(move || {
            let result = run_update(&state_dir, &dir);
            let _ = tx.send(JobResult::Update(result));
        });
    }

    fn start_deploy(&mut self) {
        self.screen = Screen::Progress;
        self.progress = "Starting the approved version.".into();
        let state_dir = self.state_dir.clone();
        let (tx, rx) = mpsc::channel();
        self.job = Some(rx);
        thread::spawn(move || {
            let result = run_start(&state_dir);
            let _ = tx.send(JobResult::Start(result));
        });
    }

    fn begin_confirm(&mut self, action: PendingAction, prompt: &str) {
        self.back = self.screen;
        self.pending_action = Some(action);
        self.confirm_prompt = prompt.into();
        self.screen = Screen::Confirm;
        self.selected = 0;
    }

    fn finish_confirm(&mut self, typed: &str) -> bool {
        if typed.trim() != "APPROVE" {
            self.push_chat("That was not APPROVE. Nothing changed.");
            self.screen = self.back;
            self.pending_action = None;
            return false;
        }
        match self.pending_action.take() {
            Some(PendingAction::RetryStart) => {
                self.start_deploy();
            }
            Some(PendingAction::Approve) => {
                if let Err(err) = approve_tested(&self.state_dir) {
                    self.show_error(&err);
                } else {
                    save_approved_files_from_test(&self.state_dir);
                    self.screen = Screen::Home;
                    self.aim = None;
                }
            }
            None => {
                self.screen = Screen::Home;
            }
        }
        false
    }

    fn begin_delete(&mut self) {
        let name = self.current_name();
        let snaps = snapshot_count(&self.state_dir);
        self.push_rail_raw(&format!("{name} · delete this box?"), false);
        self.push_rail_raw("Removes    its containers, networks, rules and data", false);
        self.push_rail_raw("Keeps      backups and keys", false);
        if snaps == 0 {
            self.push_rail_raw(
                "Backup     none yet. Backup is not on this screen yet.",
                false,
            );
        } else {
            self.push_rail_raw("Backup     local snapshots stay", false);
        }
        self.push_rail_raw(&format!("Type {name} to confirm, or esc to cancel."), false);
        self.delete_pending = Some((name, self.state_dir.clone()));
    }

    fn finish_delete(&mut self, typed: &str) -> bool {
        let Some((name, dir)) = self.delete_pending.take() else {
            return false;
        };
        if typed.trim() != name {
            self.aim = None;
            self.push_rail(&name, "That was not the box name. Nothing changed.", false);
            return false;
        }
        match delete_box(&dir) {
            Ok(()) => {
                self.aim = None;
                let remaining = list_boxes(&dir);
                if remaining.is_empty() {
                    self.screen = Screen::FirstRun;
                } else {
                    self.state_dir = remaining[0].state_dir.clone();
                    self.screen = Screen::Home;
                }
                self.push_rail(&name, "Box deleted. Backups and keys were kept.", false);
            }
            Err(err) => self.push_rail(&name, &err, false),
        }
        false
    }

    fn open_review(&mut self) {
        remember_if_current(&self.state_dir);
        let facts = self.facts();
        if let Some(problem) = blocked_problem(&facts)
            && (!facts.serious.is_empty() || !facts.failed_checks.is_empty())
        {
            self.problem = Some(problem);
            self.screen = Screen::Blocked;
        } else if load_test(&self.state_dir).is_err() {
            self.home_note("No test has been run yet.");
        } else {
            self.screen = Screen::Review;
        }
        self.selected = 0;
    }

    fn show_error(&mut self, happened: &str) {
        let facts = self.facts();
        self.problem = Some(error_problem(&facts, happened));
        self.screen = Screen::Error;
        self.selected = 0;
    }

    fn point_at(&mut self, name: &str) -> bool {
        let Some(item) = find_box(&self.state_dir, name) else {
            return false;
        };
        vaulte_runner::clear_stale_running(&item.state_dir);
        self.state_dir = item.state_dir.clone();
        self.aim = Some(item.state_dir);
        self.screen = Screen::Home;
        true
    }

    fn need_aim(&mut self, action: &str) -> bool {
        if self.aim.is_some() {
            return true;
        }
        let example = list_boxes(&self.state_dir)
            .first()
            .map(|item| format!("@{} {action}", item.name))
            .unwrap_or_else(|| format!("@box {action}"));
        self.home_note(&format!(
            "No box is selected. Pick one with @name first. Example: {example}"
        ));
        false
    }

    fn home_note(&mut self, text: &str) {
        self.screen = Screen::Home;
        self.push_rail_raw(&self.current_name(), false);
        for line in clean_text(text).lines() {
            if line.is_empty() {
                continue;
            }
            self.push_rail_raw(line, looks_blocked(line));
        }
    }

    fn push_prompt(&mut self, typed: &str) {
        self.talk.push(TalkLine {
            prompt: true,
            text: typed.to_string(),
            danger: false,
        });
    }

    fn push_rail(&mut self, name: &str, text: &str, danger: bool) {
        self.push_rail_raw(name, false);
        self.push_rail_raw(text, danger);
    }

    fn push_rail_raw(&mut self, text: &str, danger: bool) {
        self.talk.push(TalkLine {
            prompt: false,
            text: clean_text(text),
            danger,
        });
    }

    fn push_chat(&mut self, text: &str) {
        self.chat.push(clean_text(text));
    }
}

fn token_start(input: &str) -> usize {
    input
        .rfind(char::is_whitespace)
        .map(|index| index + 1)
        .unwrap_or(0)
}

fn current_token(input: &str) -> &str {
    &input[token_start(input)..]
}

fn looks_blocked(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("block")
}

fn write_marker(state_dir: &Path) {
    let marker = current_marker();
    let Some(root) = marker.parent() else {
        return;
    };
    if !state_dir.starts_with(root) {
        return;
    }
    let _ = std::fs::create_dir_all(root);
    let _ = std::fs::write(marker, state_dir.to_string_lossy().as_bytes());
}

fn delete_box(state_dir: &Path) -> Result<(), String> {
    if live_running(state_dir).is_some()
        && let Ok(running) = load_running(state_dir)
    {
        let runtime = tokio::runtime::Runtime::new().map_err(|err| err.to_string())?;
        runtime.block_on(async {
            let engine = Engine::connect().map_err(|err| err.to_string())?;
            stop_running(&engine, &running).await;
            Ok::<(), String>(())
        })?;
        if live_running(state_dir).is_some() {
            return Err("The box is still running. Nothing was deleted.".into());
        }
    }
    let entries = fs::read_dir(state_dir).map_err(|err| err.to_string())?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        if name == "secrets" {
            continue;
        }
        let path = entry.path();
        if path.is_dir() {
            fs::remove_dir_all(&path).map_err(|err| err.to_string())?;
        } else {
            fs::remove_file(&path).map_err(|err| err.to_string())?;
        }
    }
    vaulte_runner::record_box_deleted(state_dir).map_err(|err| err.to_string())?;
    Ok(())
}

fn remember_if_current(state_dir: &Path) {
    let Ok(approved) = load_approved(state_dir) else {
        return;
    };
    let Ok(test) = load_test(state_dir) else {
        return;
    };
    if approved.digest == test.digest && !test.app_dir.is_empty() {
        remember_approved_files(state_dir, Path::new(&test.app_dir));
        record_tested_files(state_dir, Path::new(&test.app_dir));
    }
}

fn approve_tested(state_dir: &Path) -> Result<(), String> {
    let test = load_test(state_dir).map_err(|err| err.to_string())?;
    if let Ok(approved) = load_approved(state_dir)
        && approved.digest == test.digest
    {
        return Err("This tested version is already approved.".into());
    }
    if confirm_ready(state_dir).is_ok() {
        approve_keep_rules(state_dir, &test.digest).map_err(|err| err.to_string())?;
    } else {
        approve_learned(state_dir, &test.digest).map_err(|err| err.to_string())?;
    }
    Ok(())
}

fn run_update(state_dir: &Path, app_dir: &Path) -> Result<(), String> {
    let runtime = tokio::runtime::Runtime::new().map_err(|err| err.to_string())?;
    runtime.block_on(async {
        let engine = Engine::connect().map_err(|err| err.to_string())?;
        let record = run_test_app(&engine, state_dir, app_dir)
            .await
            .map_err(|err| err.to_string())?;
        record_tested_files(state_dir, app_dir);
        run_check_for_test(state_dir, &record, None, None).map_err(|err| err.to_string())?;
        Ok(())
    })
}

fn run_start(state_dir: &Path) -> Result<(), String> {
    let runtime = tokio::runtime::Runtime::new().map_err(|err| err.to_string())?;
    runtime.block_on(async {
        let engine = Engine::connect().map_err(|err| err.to_string())?;
        deploy(&engine, state_dir)
            .await
            .map_err(|err| err.to_string())?;
        Ok(())
    })
}

fn plain_help() -> String {
    let mut text = String::from(
        "Slash commands\n\
/new              Create a box from an app folder\n\
@box /review      See what changed\n\
@box /status      Show whether that box is running\n\
@box /traffic     Show allowed and blocked destinations\n\
@box /delete      Delete that box after you type its name\n\
@box /update      Test a new version\n\
/help             Show this list\n\
/quit             Close Vaulte\n\
Plain questions talk to Vaulte. Use @name for one box.\n\
Slash commands work with no API key.\n",
    );
    if !crate::screens::ai_ready() {
        text.push_str("Questions wait until AI is set up.\n");
    }
    text.push_str("Linux is untested. Nothing is approved for production.\n");
    text
}

fn plain_status(facts: &Facts) -> String {
    let mut text = String::new();
    if facts.live && facts.answering {
        text.push_str("Status: the app is running and answering.\n");
    } else if facts.live {
        text.push_str("Status: the app container is running, but it is not answering.\n");
    } else {
        text.push_str("Status: the app is not running.\n");
        text.push_str("Live check found no app container.\n");
    }
    text.push_str(&facts.check_summary);
    text.push('\n');
    if facts.allowed.is_empty() {
        text.push_str("Allowed: none\n");
    } else {
        text.push_str(&format!("Allowed: {}\n", facts.allowed.join(", ")));
    }
    text
}

fn plain_traffic(state_dir: &Path) -> String {
    let raw = vaulte_runner::traffic_text(state_dir);
    clean_text(&raw)
        .replace("Last tested image:", "Last tested version:")
        .replace("image", "version")
}
