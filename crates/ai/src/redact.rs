pub fn redact_text(text: &str) -> String {
    let mut out = String::new();
    for line in text.lines() {
        if looks_secret_line(line) {
            out.push_str("[redacted]\n");
        } else {
            out.push_str(&redact_tokens(line));
            out.push('\n');
        }
    }
    if !text.ends_with('\n') && out.ends_with('\n') {
        out.pop();
    }
    out
}

fn looks_secret_line(line: &str) -> bool {
    let upper = line.to_ascii_uppercase();
    upper.contains("BEGIN PRIVATE KEY")
        || upper.contains("BEGIN RSA PRIVATE KEY")
        || upper.contains("BEGIN OPENSSH PRIVATE KEY")
        || upper.contains("AWS_SECRET_ACCESS_KEY")
        || upper.contains("VAULTE_AI_API_KEY")
}

fn redact_tokens(line: &str) -> String {
    let mut out = String::new();
    let mut token = String::new();
    for ch in line.chars() {
        if ch.is_whitespace() {
            out.push_str(&redact_token(&token));
            token.clear();
            out.push(ch);
        } else {
            token.push(ch);
        }
    }
    out.push_str(&redact_token(&token));
    out
}

fn redact_token(token: &str) -> String {
    let core = token.trim_matches(|ch: char| {
        !ch.is_ascii_alphanumeric() && ch != '-' && ch != '_'
    });
    if core.starts_with("AKIA") && core.len() >= 16 {
        "[redacted]".to_string()
    } else if core.starts_with("sk-") && core.len() >= 12 {
        "[redacted]".to_string()
    } else {
        token.to_string()
    }
}
