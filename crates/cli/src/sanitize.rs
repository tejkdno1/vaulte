use vaulte_ai::redact_text;

/// Strip terminal control codes, then hide secret-looking text.
pub fn clean_text(text: &str) -> String {
    redact_assignments(&redact_text(&strip_controls(text)))
}

fn redact_assignments(text: &str) -> String {
    let mut out = String::new();
    for (index, line) in text.lines().enumerate() {
        if index > 0 {
            out.push('\n');
        }
        if looks_secret_assignment(line) {
            out.push_str("[redacted]");
            continue;
        }
        out.push_str(&redact_assignment_tokens(line));
    }
    if text.ends_with('\n') {
        out.push('\n');
    }
    out
}

fn redact_assignment_tokens(line: &str) -> String {
    let mut out = String::new();
    let mut token = String::new();
    for ch in line.chars() {
        if ch.is_whitespace() {
            if looks_secret_assignment(&token) {
                out.push_str("[redacted]");
            } else {
                out.push_str(&token);
            }
            token.clear();
            out.push(ch);
        } else {
            token.push(ch);
        }
    }
    if looks_secret_assignment(&token) {
        out.push_str("[redacted]");
    } else {
        out.push_str(&token);
    }
    out
}

fn looks_secret_assignment(text: &str) -> bool {
    let trimmed = text.trim();
    let Some((key, value)) = trimmed.split_once('=') else {
        return false;
    };
    if key.is_empty() || value.is_empty() || key.contains(' ') {
        return false;
    }
    if !key
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')
    {
        return false;
    }
    let upper = key.to_ascii_uppercase();
    [
        "SECRET",
        "PASSWORD",
        "TOKEN",
        "API_KEY",
        "API-KEY",
        "PRIVATE_KEY",
        "PRIVATE-KEY",
    ]
    .iter()
    .any(|item| upper.contains(item))
}

pub fn strip_controls(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\u{1b}' {
            skip_escape(&mut chars);
            continue;
        }
        if ch == '\n' || ch == '\t' {
            out.push(ch);
            continue;
        }
        if ch.is_control() || ('\u{80}'..='\u{9f}').contains(&ch) {
            continue;
        }
        out.push(ch);
    }
    out
}

fn skip_escape(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    match chars.peek().copied() {
        Some('[') => {
            chars.next();
            for ch in chars.by_ref() {
                if ('\u{40}'..='\u{7e}').contains(&ch) {
                    break;
                }
            }
        }
        Some(']') => {
            chars.next();
            while let Some(ch) = chars.next() {
                if ch == '\u{7}' {
                    break;
                }
                if ch == '\u{1b}' && chars.peek() == Some(&'\\') {
                    chars.next();
                    break;
                }
            }
        }
        Some(_) => {
            chars.next();
        }
        None => {}
    }
}

pub fn looks_like_block(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    lower.contains("block")
        || lower.contains("gate: block")
        || lower.contains("refused")
        || lower.starts_with("- serious")
}
