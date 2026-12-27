use std::path::PathBuf;

use vaulte_runner::{clear_stale_running, review_text};

use crate::chat::{PendingChat, preview_chat, send_chat};
use crate::commands::{Input, Slash, help_text, parse_input, stage2_text};
use crate::sanitize::{clean_text, looks_like_block};

#[derive(Clone, Debug)]
pub struct Line {
    pub text: String,
    pub block: bool,
}

#[derive(Clone, Debug)]
pub struct Session {
    pub state_dir: PathBuf,
    pub lines: Vec<Line>,
    pub pending: Option<PendingChat>,
}

impl Session {
    pub fn new(state_dir: PathBuf) -> Self {
        clear_stale_running(&state_dir);
        let mut session = Self {
            state_dir,
            lines: Vec::new(),
            pending: None,
        };
        session.push_block(
            "Vaulte terminal. Type /help for slash commands.\n\
Plain text talks to the AI after preview and consent.\n\
Slash commands work with no API key.\n\
Linux is untested. Nothing is approved for production.",
        );
        session
    }

    pub fn submit(&mut self, raw: &str) -> bool {
        let cleaned = clean_text(raw);
        match parse_input(&cleaned) {
            Input::Empty => false,
            Input::Chat(text) => {
                self.push_user(&text);
                match preview_chat(&self.state_dir, &text) {
                    Ok(pending) => {
                        self.push_ai(&pending.preview);
                        self.pending = Some(pending);
                    }
                    Err(err) => self.push_ai(&err),
                }
                false
            }
            Input::Slash(slash) => self.run_slash(slash),
        }
    }

    fn run_slash(&mut self, slash: Slash) -> bool {
        match slash {
            Slash::Help => {
                self.push_block(&help_text());
                false
            }
            Slash::Status => {
                self.push_block(&vaulte_runner::status_text(&self.state_dir));
                false
            }
            Slash::Review => {
                match review_text(&self.state_dir) {
                    Ok(text) => self.push_block(&text),
                    Err(err) => self.push_block(&err.to_string()),
                }
                false
            }
            Slash::Update => {
                self.push_block(&stage2_text("update"));
                false
            }
            Slash::New | Slash::Use | Slash::Delete => {
                self.push_block("Use the start screen for /new, /use, and /delete.");
                false
            }
            Slash::Traffic => {
                self.push_block(&vaulte_runner::traffic_text(&self.state_dir));
                false
            }
            Slash::Send => {
                let Some(pending) = self.pending.take() else {
                    self.push_block("Nothing is waiting to send. Type a question first.");
                    return false;
                };
                self.push_block("Consent recorded. Sending the previewed chat.");
                match send_chat(&pending) {
                    Ok(reply) => self.push_ai(&reply),
                    Err(err) => self.push_ai(&format!(
                        "{err}\nSlash commands still work with no API key."
                    )),
                }
                false
            }
            Slash::Cancel => {
                if self.pending.take().is_some() {
                    self.push_block("Pending chat preview dropped. Nothing was sent.");
                } else {
                    self.push_block("No pending chat preview.");
                }
                false
            }
            Slash::Quit => true,
            Slash::Stage2(name) => {
                self.push_block(&stage2_text(&name));
                false
            }
            Slash::Unknown(name) => {
                self.push_block(&format!("Unknown slash command /{name}. Type /help."));
                false
            }
        }
    }

    fn push_user(&mut self, text: &str) {
        self.push_prefixed("you", text);
    }

    fn push_ai(&mut self, text: &str) {
        self.push_prefixed("ai", text);
    }

    fn push_block(&mut self, text: &str) {
        self.push_prefixed("vaulte", text);
    }

    fn push_prefixed(&mut self, who: &str, text: &str) {
        let cleaned = clean_text(text);
        for (index, line) in cleaned.lines().enumerate() {
            let prefix = if index == 0 {
                format!("{who}> ")
            } else {
                "    ".into()
            };
            self.lines.push(Line {
                block: looks_like_block(line),
                text: format!("{prefix}{line}"),
            });
        }
        if cleaned.is_empty() {
            self.lines.push(Line {
                block: false,
                text: format!("{who}>"),
            });
        }
    }
}

pub fn transcript(session: &Session) -> String {
    session
        .lines
        .iter()
        .map(|line| line.text.as_str())
        .collect::<Vec<_>>()
        .join("\n")
}
