use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use vaulte_ai::redact_text;
use vaulte_runner::{
    MemoryStore, is_build_file, load_test, note_agent_build_file, review_text, status_text,
    traffic_text,
};

use crate::boxes::{find_box, list_boxes};

const PROTOCOL: &str = "2024-11-05";
const MAX_FILE_BYTES: u64 = 200_000;

#[derive(Clone, Copy)]
enum Framing {
    Headers,
    Ndjson,
}

pub fn run_stdio(state_dir: PathBuf) -> Result<(), String> {
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    let mut reader = stdin.lock();
    loop {
        let Some((request, framing)) = read_message(&mut reader).map_err(|err| err.to_string())?
        else {
            return Ok(());
        };
        if let Some(response) = handle_request(&state_dir, &request) {
            write_message(&mut stdout, &response, framing).map_err(|err| err.to_string())?;
        }
    }
}

pub fn handle_request(state_dir: &Path, request: &Value) -> Option<Value> {
    let method = request.get("method").and_then(Value::as_str).unwrap_or("");
    let id = request.get("id").cloned();
    if method.starts_with("notifications/") {
        return None;
    }
    id.as_ref()?;
    let result = match method {
        "initialize" => Ok(initialize_result(request)),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({ "tools": tool_list() })),
        "tools/call" => call_tool(state_dir, request.get("params").unwrap_or(&Value::Null)),
        "prompts/list" => Ok(json!({ "prompts": [] })),
        "resources/list" => Ok(json!({ "resources": [] })),
        "logging/setLevel" => Ok(json!({})),
        other => Err(format!("unknown method {other}")),
    };
    Some(match result {
        Ok(value) => json!({"jsonrpc":"2.0","id": id, "result": value}),
        Err(err) => json!({
            "jsonrpc":"2.0",
            "id": id,
            "error": { "code": -32000, "message": err }
        }),
    })
}

fn initialize_result(request: &Value) -> Value {
    let version = request
        .pointer("/params/protocolVersion")
        .and_then(Value::as_str)
        .unwrap_or(PROTOCOL);
    json!({
        "protocolVersion": version,
        "capabilities": { "tools": {} },
        "serverInfo": { "name": "vaulte", "version": "0.1.0" },
        "instructions": "Vaulte MCP. Read status, files, and one box's memory, and change app source. You can request a link. You cannot confirm, approve, deploy, override, change rules, or read secrets."
    })
}

fn tool_list() -> Vec<Value> {
    vec![
        tool(
            "vaulte_help",
            "Explain what a coding agent may do in Vaulte.",
            json!({}),
            json!([]),
        ),
        tool(
            "vaulte_list_boxes",
            "List Vaulte boxes.",
            json!({}),
            json!([]),
        ),
        tool(
            "vaulte_status",
            "Show whether a box is approved and running.",
            json!({"box": {"type": "string", "description": "Box name. Defaults to the current box."}}),
            json!([]),
        ),
        tool(
            "vaulte_review",
            "Show the plain-language review for a box.",
            json!({"box": {"type": "string"}}),
            json!([]),
        ),
        tool(
            "vaulte_traffic",
            "Show allowed and blocked destinations.",
            json!({"box": {"type": "string"}}),
            json!([]),
        ),
        tool(
            "vaulte_list_files",
            "List readable app source files. Secrets, data, and logs stay hidden.",
            json!({"box": {"type": "string"}}),
            json!([]),
        ),
        tool(
            "vaulte_read_file",
            "Read one app source file with secrets redacted.",
            json!({
                "box": {"type": "string"},
                "path": {"type": "string", "description": "Path inside the app folder."}
            }),
            json!(["path"]),
        ),
        tool(
            "vaulte_memory",
            "Show Vaulte memory for one box. Secrets stay out.",
            json!({"box": {"type": "string"}}),
            json!([]),
        ),
        tool(
            "vaulte_request_link",
            "Ask for a one-way link. This records a request. It does not approve or open a path.",
            json!({
                "from": {"type": "string"},
                "to": {"type": "string"},
                "port": {"type": "integer"}
            }),
            json!(["from", "to", "port"]),
        ),
        tool(
            "vaulte_write_file",
            "Change one app source file. Does not approve or deploy.",
            json!({
                "box": {"type": "string"},
                "path": {"type": "string"},
                "content": {"type": "string"}
            }),
            json!(["path", "content"]),
        ),
    ]
}

fn tool(name: &str, description: &str, properties: Value, required: Value) -> Value {
    json!({
        "name": name,
        "description": description,
        "inputSchema": {
            "type": "object",
            "properties": properties,
            "required": required
        }
    })
}

fn call_tool(state_dir: &Path, params: &Value) -> Result<Value, String> {
    let name = params.get("name").and_then(Value::as_str).unwrap_or("");
    let args = arguments(params.get("arguments"));
    let outcome = match name {
        "vaulte_help" => Ok(help_text()),
        "vaulte_list_boxes" => Ok(list_boxes_text(state_dir)),
        "vaulte_status" => Ok(status_text(&box_dir(state_dir, &args)?)),
        "vaulte_review" => review_text(&box_dir(state_dir, &args)?).map_err(|err| err.to_string()),
        "vaulte_traffic" => Ok(traffic_text(&box_dir(state_dir, &args)?)),
        "vaulte_list_files" => list_files(&box_dir(state_dir, &args)?),
        "vaulte_read_file" => read_file(&box_dir(state_dir, &args)?, arg(&args, "path")?),
        "vaulte_write_file" => write_file(
            &box_dir(state_dir, &args)?,
            arg(&args, "path")?,
            arg(&args, "content")?,
        ),
        "vaulte_memory" => memory_text(&box_dir(state_dir, &args)?),
        "vaulte_request_link" => request_link(state_dir, &args),
        "vaulte_approve"
        | "vaulte_deploy"
        | "approve"
        | "deploy"
        | "override"
        | "vaulte_confirm"
        | "confirm"
        | "vaulte_approve_link"
        | "approve_link"
        | "vaulte_memory_restore" => Err(
            "The agent cannot confirm, approve, deploy, or override. Those stay owner actions."
                .into(),
        ),
        other => Err(format!("unknown tool {other}")),
    };
    Ok(match outcome {
        Ok(text) => json!({
            "content": [{ "type": "text", "text": text }],
            "isError": false
        }),
        Err(err) => json!({
            "content": [{ "type": "text", "text": err }],
            "isError": true
        }),
    })
}

fn help_text() -> String {
    "Vaulte MCP for coding agents.\n\
     You can list boxes, read status, review, traffic, one box's memory, and app source, and change app source files.\n\
     You can request a link. You cannot confirm, approve, deploy, override, change rules, or read or write secrets.\n\
     After a file change, the owner still tests, reviews, and types APPROVE before anything goes live.\n\
     Dockerfile and dependency edits wait for vaulte confirm-build before any build. Writes never follow a symlink."
        .into()
}

fn list_boxes_text(state_dir: &Path) -> String {
    let boxes = list_boxes(state_dir);
    if boxes.is_empty() {
        return "Boxes: none".into();
    }
    let mut out = String::from("Boxes:\n");
    for item in boxes {
        out.push_str(&format!("- {}: {}\n", item.name, item.detail));
    }
    out
}

fn memory_text(state_dir: &Path) -> Result<String, String> {
    let store = MemoryStore::for_box(state_dir).map_err(|err| err.to_string())?;
    let name = state_dir
        .file_name()
        .and_then(|item| item.to_str())
        .unwrap_or("box");
    store.show_box(name).map_err(|err| err.to_string())
}

fn request_link(state_dir: &Path, args: &Value) -> Result<String, String> {
    let from = arg(args, "from")?;
    let to = arg(args, "to")?;
    let port = args
        .get("port")
        .and_then(|value| {
            value
                .as_u64()
                .or_else(|| value.as_str().and_then(|text| text.parse().ok()))
        })
        .ok_or_else(|| "missing port".to_string())?;
    if port == 0 || port > u16::MAX as u64 {
        return Err("port must be between 1 and 65535".into());
    }
    let from_dir = find_box(state_dir, from)
        .map(|item| item.state_dir)
        .ok_or_else(|| format!("No box named {from}."))?;
    if find_box(state_dir, to).is_none() {
        return Err(format!("No box named {to}."));
    }
    let store = MemoryStore::for_box(&from_dir).map_err(|err| err.to_string())?;
    store
        .request_link(from, to, port as u16)
        .map_err(|err| err.to_string())?;
    Ok(format!(
        "Recorded a request for {from} -> {to}:{port}. This is not an approval. No path is open."
    ))
}

fn box_dir(state_dir: &Path, args: &Value) -> Result<PathBuf, String> {
    if let Some(name) = args
        .get("box")
        .and_then(Value::as_str)
        .filter(|item| !item.is_empty())
    {
        return find_box(state_dir, name)
            .map(|item| item.state_dir)
            .ok_or_else(|| format!("No box named {name}."));
    }
    if state_dir.join("approved.json").is_file() || state_dir.join("last-test.json").is_file() {
        return Ok(state_dir.to_path_buf());
    }
    let boxes = list_boxes(state_dir);
    if boxes.len() == 1 {
        return Ok(boxes[0].state_dir.clone());
    }
    Err("Pass box. More than one box is available, or none is current.".into())
}

fn app_dir(state_dir: &Path) -> Result<PathBuf, String> {
    let test = load_test(state_dir).map_err(|err| err.to_string())?;
    if test.app_dir.is_empty() {
        return Err("No app folder is recorded for this box.".into());
    }
    let path = PathBuf::from(test.app_dir);
    if !path.is_dir() {
        return Err(format!("App folder {} is missing.", path.display()));
    }
    Ok(path)
}

fn list_files(state_dir: &Path) -> Result<String, String> {
    let root = app_dir(state_dir)?;
    let mut files = Vec::new();
    walk_files(&root, &root, &mut files)?;
    files.sort();
    if files.is_empty() {
        return Ok("Files: none".into());
    }
    Ok(format!("Files:\n- {}", files.join("\n- ")))
}

fn read_file(state_dir: &Path, rel: &str) -> Result<String, String> {
    let path = safe_app_path(&app_dir(state_dir)?, rel, false)?;
    let meta = fs::metadata(&path).map_err(|err| err.to_string())?;
    if meta.len() > MAX_FILE_BYTES {
        return Err(format!("{rel} is too large to read."));
    }
    let text = fs::read_to_string(&path).map_err(|err| err.to_string())?;
    Ok(redact_text(&text))
}

fn write_file(state_dir: &Path, rel: &str, content: &str) -> Result<String, String> {
    if content.len() as u64 > MAX_FILE_BYTES {
        return Err("Refusing to write a file that large.".into());
    }
    if looks_secret(content) {
        return Err("Refusing to write secret-looking content.".into());
    }
    let root = app_dir(state_dir)?;
    let path = safe_app_path(&root, rel, true)?;
    refuse_symlink(&root, &path, rel)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|err| err.to_string())?;
        refuse_symlink(&root, &path, rel)?;
    }
    fs::write(&path, content).map_err(|err| err.to_string())?;
    if is_build_file(rel) {
        note_agent_build_file(state_dir, rel, content).map_err(|err| err.to_string())?;
        return Ok(format!(
            "Wrote {rel}. This did not approve or deploy. The owner must confirm this build file with vaulte confirm-build before any build. Test, checks, and owner approval still apply."
        ));
    }
    Ok(format!(
        "Wrote {rel}. This did not approve or deploy. Test, checks, and owner approval still apply."
    ))
}

fn refuse_symlink(root: &Path, path: &Path, rel: &str) -> Result<(), String> {
    let root = root
        .canonicalize()
        .map_err(|err| format!("App folder cannot be resolved: {err}"))?;
    let mut current = root.clone();
    let relative = path.strip_prefix(&root).unwrap_or(path);
    for component in relative.components() {
        current.push(component);
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(format!("Refusing to write through a symlink: {rel}"));
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err.to_string()),
        }
    }
    Ok(())
}

fn safe_app_path(root: &Path, rel: &str, writing: bool) -> Result<PathBuf, String> {
    let trimmed = rel.trim().trim_start_matches("./");
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.contains("..")
        || Path::new(trimmed).is_absolute()
    {
        return Err(format!("Refusing path outside the app folder: {rel}"));
    }
    if trimmed.split('/').any(excluded_name) {
        return Err(format!("Refusing secret, data, or log path: {rel}"));
    }
    let root = root
        .canonicalize()
        .map_err(|err| format!("App folder cannot be resolved: {err}"))?;
    let candidate = root.join(trimmed);
    if writing {
        if fs::symlink_metadata(&candidate)
            .map(|meta| meta.file_type().is_symlink())
            .unwrap_or(false)
        {
            return Err(format!("Refusing to write through a symlink: {rel}"));
        }
    } else if candidate.exists() {
        let real = candidate
            .canonicalize()
            .map_err(|err| format!("Refusing path {rel}: {err}"))?;
        if !real.starts_with(&root) {
            return Err(format!("Refusing path outside the app folder: {rel}"));
        }
        return Ok(real);
    }
    if !writing && !candidate.exists() {
        return Err(format!("{rel} is missing."));
    }
    if candidate.exists() && !writing {
        return Ok(candidate);
    }
    if !writing {
        return Err(format!("{rel} is missing."));
    }
    let mut ancestor = candidate
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| root.clone());
    while !ancestor.exists() {
        ancestor = ancestor
            .parent()
            .map(Path::to_path_buf)
            .ok_or_else(|| format!("Refusing path outside the app folder: {rel}"))?;
    }
    let real_ancestor = ancestor
        .canonicalize()
        .map_err(|err| format!("Refusing path {rel}: {err}"))?;
    if !real_ancestor.starts_with(&root) {
        return Err(format!("Refusing path outside the app folder: {rel}"));
    }
    Ok(candidate)
}

fn walk_files(root: &Path, dir: &Path, files: &mut Vec<String>) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|err| err.to_string())?;
    for entry in entries {
        let entry = entry.map_err(|err| err.to_string())?;
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if excluded_name(&name) {
            continue;
        }
        if path.is_dir() {
            if fs::symlink_metadata(&path)
                .map(|meta| meta.file_type().is_symlink())
                .unwrap_or(true)
            {
                continue;
            }
            walk_files(root, &path, files)?;
            continue;
        }
        if fs::symlink_metadata(&path)
            .map(|meta| meta.file_type().is_symlink())
            .unwrap_or(true)
        {
            continue;
        }
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        files.push(rel);
    }
    Ok(())
}

fn excluded_name(name: &str) -> bool {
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

fn looks_secret(text: &str) -> bool {
    let upper = text.to_ascii_uppercase();
    upper.contains("BEGIN PRIVATE KEY")
        || upper.contains("BEGIN RSA PRIVATE KEY")
        || upper.contains("BEGIN OPENSSH PRIVATE KEY")
        || upper.contains("VAULTE_AI_API_KEY")
        || upper.contains("AWS_SECRET_ACCESS_KEY")
}

fn arguments(value: Option<&Value>) -> Value {
    match value {
        Some(Value::Object(_)) => value.cloned().unwrap_or_else(|| json!({})),
        Some(Value::String(text)) => serde_json::from_str(text).unwrap_or_else(|_| json!({})),
        _ => json!({}),
    }
}

fn arg<'a>(args: &'a Value, name: &str) -> Result<&'a str, String> {
    args.get(name)
        .and_then(Value::as_str)
        .filter(|item| !item.is_empty())
        .ok_or_else(|| format!("missing {name}"))
}

fn read_message(reader: &mut impl BufRead) -> io::Result<Option<(Value, Framing)>> {
    let mut line = String::new();
    loop {
        line.clear();
        let read = reader.read_line(&mut line)?;
        if read == 0 {
            return Ok(None);
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(length) = header_length(trimmed) {
            let length: usize = length
                .parse()
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
            loop {
                line.clear();
                reader.read_line(&mut line)?;
                if line.trim().is_empty() {
                    break;
                }
            }
            let mut buf = vec![0; length];
            reader.read_exact(&mut buf)?;
            let value = serde_json::from_slice(&buf)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
            return Ok(Some((value, Framing::Headers)));
        }
        if trimmed.starts_with('{') {
            let value = serde_json::from_str(trimmed)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
            return Ok(Some((value, Framing::Ndjson)));
        }
    }
}

fn header_length(line: &str) -> Option<&str> {
    let (name, value) = line.split_once(':')?;
    if name.eq_ignore_ascii_case("Content-Length") {
        Some(value.trim())
    } else {
        None
    }
}

fn write_message(stdout: &mut impl Write, value: &Value, framing: Framing) -> io::Result<()> {
    match framing {
        Framing::Headers => {
            let body = serde_json::to_vec(value)?;
            write!(stdout, "Content-Length: {}\r\n\r\n", body.len())?;
            stdout.write_all(&body)?;
        }
        Framing::Ndjson => {
            serde_json::to_writer(&mut *stdout, value)?;
            stdout.write_all(b"\n")?;
        }
    }
    stdout.flush()
}
