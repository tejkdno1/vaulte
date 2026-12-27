pub const HINT: &str = "  / commands    @ pick a box    ? help";

pub fn line_width(term_width: usize) -> usize {
    term_width.max(1)
}

pub fn prompt_label(box_name: &str) -> String {
    if box_name.is_empty() || box_name == "vaulte" {
        "vaulte".into()
    } else {
        format!("vaulte:{box_name}")
    }
}

pub fn rule(width: usize) -> String {
    "─".repeat(width)
}

pub fn prompt_lines(width: usize, label: &str, input: &str) -> Vec<String> {
    let width = width.max(1);
    let shown = if input.is_empty() { "_" } else { input };
    let prefix = format!("  {label} ▸ ");
    let prefix_w = prefix.chars().count();
    if prefix_w >= width {
        return wrap_plain(&format!("{prefix}{shown}"), width);
    }
    let first_budget = width - prefix_w;
    let chars: Vec<char> = shown.chars().collect();
    let mut lines = Vec::new();
    let mut index = 0;
    let take = first_budget.min(chars.len());
    let first: String = chars[..take].iter().collect();
    lines.push(format!("{prefix}{first}"));
    index += take;
    while index < chars.len() {
        let take = width.min(chars.len() - index);
        let chunk: String = chars[index..index + take].iter().collect();
        lines.push(chunk);
        index += take;
    }
    lines
}

fn wrap_plain(text: &str, width: usize) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    if chars.is_empty() {
        return vec![String::new()];
    }
    chars
        .chunks(width.max(1))
        .map(|chunk| chunk.iter().collect())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_prompt_uses_the_full_terminal_width() {
        assert_eq!(line_width(80), 80);
        assert_eq!(line_width(40), 40);
        assert_eq!(rule(80).chars().count(), 80);
        let lines = prompt_lines(80, "vaulte:todo", "");
        assert_eq!(lines, vec!["  vaulte:todo ▸ _".to_string()]);
        assert_eq!(HINT, "  / commands    @ pick a box    ? help");
    }

    #[test]
    fn long_input_wraps_without_touching_the_rules() {
        let long = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789++++abcdefghijklmnopqrstuvwxyz";
        let lines = prompt_lines(52, "vaulte:todo", long);
        assert!(lines.len() > 1, "{lines:?}");
        assert!(lines[0].starts_with("  vaulte:todo ▸ "));
        assert!(lines.iter().all(|line| line.chars().count() <= 52));
        assert_eq!(rule(52).chars().count(), 52);
    }
}
