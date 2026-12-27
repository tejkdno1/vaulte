#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Input {
    Slash(Slash),
    Chat(String),
    Empty,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Slash {
    Help,
    Status,
    Review,
    Traffic,
    Update,
    New,
    Use,
    Delete,
    Send,
    Cancel,
    Quit,
    Stage2(String),
    Unknown(String),
}

const STAGE2: &[&str] = &[
    "check",
    "override",
    "test",
    "confirm",
    "approve",
    "deploy",
    "rollback",
    "stop",
    "accept",
    "secret-set",
    "secret-list",
    "secret-delete",
    "backup",
    "restore",
    "restore-live",
];

pub fn split_target(line: &str) -> (Option<String>, String) {
    let trimmed = line.trim();
    if let Some(rest) = trimmed.strip_prefix('@') {
        let mut parts = rest.splitn(2, char::is_whitespace);
        let name = parts.next().unwrap_or("").to_string();
        let tail = parts.next().unwrap_or("").trim().to_string();
        if name.is_empty() {
            (None, trimmed.to_string())
        } else {
            (Some(name), tail)
        }
    } else {
        (None, trimmed.to_string())
    }
}

pub fn slash_arg(line: &str) -> String {
    line.split_whitespace().nth(1).unwrap_or("").to_string()
}

pub fn parse_input(line: &str) -> Input {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Input::Empty;
    }
    if let Some(rest) = trimmed.strip_prefix('/') {
        let name = rest
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        let slash = match name.as_str() {
            "help" | "?" => Slash::Help,
            "status" => Slash::Status,
            "review" => Slash::Review,
            "traffic" | "logs" => Slash::Traffic,
            "update" => Slash::Update,
            "new" => Slash::New,
            "use" => Slash::Use,
            "delete" => Slash::Delete,
            "send" | "confirm-send" => Slash::Send,
            "cancel" => Slash::Cancel,
            "quit" | "exit" => Slash::Quit,
            other if STAGE2.contains(&other) => Slash::Stage2(other.to_string()),
            other => Slash::Unknown(other.to_string()),
        };
        return Input::Slash(slash);
    }
    Input::Chat(trimmed.to_string())
}

pub fn help_text() -> String {
    "\
Slash commands use the same rules as the CLI.
/status    Show what is approved and running
/review    Show the plain-language summary
/traffic   Show allowed and blocked destinations
/help      Show this list
/send      Consent to send the previewed chat to the model
/cancel    Drop a pending chat preview
/quit      Close the terminal interface

Plain text goes to the AI. It can explain and suggest only.
It cannot run commands, approve, or deploy.
Preview and consent come before anything is sent to a cloud model.
Stage 2 will add actions with typed confirmation.
Those owner actions stay on the CLI until then.
Slash commands work with no API key.
Linux is untested. Nothing is approved for production.
"
    .to_string()
}

pub fn stage2_text(name: &str) -> String {
    format!(
        "/{name} is an owner action. Stage 1 does not run it.\n\
Typed approval will be required in stage 2.\n\
Until then use the CLI, for example: vaulte {name}\n\
The AI cannot approve or deploy."
    )
}
