use std::path::Path;
use std::time::SystemTime;

use crate::boxes::{list_boxes, recent_across};
use crate::screens::Facts;

pub const STACK_BELOW: usize = 76;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoxRow {
    pub name: String,
    pub detail: String,
    pub selected: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecentItem {
    pub age: String,
    pub box_name: String,
    pub text: String,
    pub blocked: bool,
}

#[derive(Clone, Debug)]
pub struct StartModel {
    pub current: String,
    pub boxes: Vec<BoxRow>,
    pub recent: Vec<RecentItem>,
}

pub fn model(state_dir: &Path, facts: &Facts) -> StartModel {
    let listed = list_boxes(state_dir);
    let boxes = listed
        .iter()
        .map(|item| BoxRow {
            name: item.name.clone(),
            detail: item.detail.clone(),
            selected: false,
        })
        .collect();
    let recent = recent_across(state_dir)
        .into_iter()
        .map(|item| RecentItem {
            age: age_short(item.when),
            box_name: item.box_name,
            text: item.text,
            blocked: item.blocked,
        })
        .collect();
    StartModel {
        current: facts.app_name.clone(),
        boxes,
        recent,
    }
}

pub fn render(width: usize, model: &StartModel) -> Vec<String> {
    let width = width.max(20);
    if width < STACK_BELOW {
        stacked(width, model)
    } else {
        split(width, model)
    }
}

pub fn prompt_prefix() -> String {
    "vaulte".into()
}

pub fn borders_aligned(lines: &[String]) -> bool {
    if lines.is_empty() {
        return false;
    }
    let width = display_width(&lines[0]);
    lines.iter().all(|line| display_width(line) == width)
        && lines.iter().all(|line| {
            let chars: Vec<char> = line.chars().collect();
            matches!(chars.first(), Some('╔' | '║' | '╠' | '╚' | '╟'))
                && matches!(chars.last(), Some('╗' | '║' | '╣' | '╝' | '╢'))
        })
}

fn split(width: usize, model: &StartModel) -> Vec<String> {
    let inner = width.saturating_sub(3);
    let left_w = inner / 2;
    let right_w = inner - left_w;
    let left = left_lines(left_w, model);
    let top = recent_lines(right_w, model);
    let bottom = command_lines(right_w);
    let mut out = Vec::new();
    out.push(format!("╔{}╦{}╗", "═".repeat(left_w), "═".repeat(right_w)));
    for index in 0..4 {
        let left_text = left.get(index).map(String::as_str).unwrap_or("");
        let right_text = top.get(index).map(String::as_str).unwrap_or("");
        out.push(format!(
            "║{}║{}║",
            pad(left_text, left_w),
            pad(right_text, right_w)
        ));
    }
    let tag = left.get(4).map(String::as_str).unwrap_or("");
    out.push(format!("║{}╟{}╢", pad(tag, left_w), "─".repeat(right_w)));
    let rest = left.len().saturating_sub(5).max(bottom.len());
    for index in 0..rest {
        let left_text = left.get(index + 5).map(String::as_str).unwrap_or("");
        let right_text = bottom.get(index).map(String::as_str).unwrap_or("");
        out.push(format!(
            "║{}║{}║",
            pad(left_text, left_w),
            pad(right_text, right_w)
        ));
    }
    out.push(format!("╚{}╩{}╝", "═".repeat(left_w), "═".repeat(right_w)));
    out
}

fn stacked(width: usize, model: &StartModel) -> Vec<String> {
    let inner = width.saturating_sub(2);
    let mut out = Vec::new();
    out.push(format!("╔{}╗", "═".repeat(inner)));
    for line in left_lines(inner, model) {
        out.push(format!("║{}║", pad(&line, inner)));
    }
    out.push(format!("╠{}╣", "═".repeat(inner)));
    for line in recent_lines(inner, model) {
        out.push(format!("║{}║", pad(&line, inner)));
    }
    out.push(format!("╠{}╣", "═".repeat(inner)));
    for line in command_lines(inner) {
        out.push(format!("║{}║", pad(&line, inner)));
    }
    out.push(format!("╚{}╝", "═".repeat(inner)));
    out
}

fn left_lines(width: usize, model: &StartModel) -> Vec<String> {
    let mut lines = vec![
        "   ┏━━━┓".into(),
        "   ┃ ◆ ┃   V A U L T E".into(),
        "   ┗━━━┛".into(),
        "   nothing new gets out".into(),
        "   without your yes".into(),
        String::new(),
        "   BOXES".into(),
    ];
    if model.boxes.is_empty() {
        lines.push("     no boxes yet".into());
    }
    for item in &model.boxes {
        let mark = if item.selected { "▸" } else { " " };
        let tail = format!(" {}", item.detail);
        let budget = width.saturating_sub(5 + 8 + display_width(&tail)).max(1);
        let name = clip(&item.name, budget.max(8));
        lines.push(clip_owned(&format!("   {mark} {name:<8}{tail}"), width));
    }
    lines.push(String::new());
    lines
}

fn recent_lines(width: usize, model: &StartModel) -> Vec<String> {
    let mut lines = vec!["   RECENT".into()];
    for index in 0..3 {
        if let Some(item) = model.recent.get(index) {
            lines.push(clip_owned(
                &format!("   {:<4} {:<6} {}", item.age, item.box_name, item.text),
                width,
            ));
        } else {
            lines.push(String::new());
        }
    }
    lines
}

fn command_lines(width: usize) -> Vec<String> {
    vec![
        "   COMMANDS".into(),
        clip_owned("   /new            create a box", width),
        clip_owned("   @box /review    see what changed", width),
        clip_owned("   @box /delete    remove a box", width),
        clip_owned("   /help           show everything", width),
    ]
}

fn age_short(modified: SystemTime) -> String {
    let Ok(elapsed) = SystemTime::now().duration_since(modified) else {
        return "now".into();
    };
    let secs = elapsed.as_secs();
    if secs < 90 {
        "now".into()
    } else if secs < 90 * 60 {
        format!("{}m", (secs / 60).max(1))
    } else if secs < 36 * 3600 {
        format!("{}h", (secs / 3600).max(1))
    } else {
        format!("{}d", (secs / 86400).max(1))
    }
}

fn pad(text: &str, width: usize) -> String {
    let clipped = clip(text, width);
    let used = display_width(&clipped);
    if used >= width {
        clipped
    } else {
        format!("{clipped}{}", " ".repeat(width - used))
    }
}

fn clip_owned(text: &str, width: usize) -> String {
    clip(text, width)
}

fn clip(text: &str, width: usize) -> String {
    if display_width(text) <= width {
        return text.to_string();
    }
    if width == 0 {
        return String::new();
    }
    let mut out = String::new();
    let mut used = 0;
    for ch in text.chars() {
        let next = used + char_width(ch);
        if next > width.saturating_sub(1) {
            break;
        }
        out.push(ch);
        used = next;
    }
    out.push('…');
    out
}

pub fn display_width(text: &str) -> usize {
    text.chars().map(char_width).sum()
}

fn char_width(ch: char) -> usize {
    if ch == '\u{200d}' || ('\u{0300}'..='\u{036f}').contains(&ch) {
        0
    } else {
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(name: &str, recent: &str) -> StartModel {
        StartModel {
            current: name.into(),
            boxes: vec![
                BoxRow {
                    name: name.into(),
                    detail: "2 allowed".into(),
                    selected: false,
                },
                BoxRow {
                    name: "hello".into(),
                    detail: "not approved".into(),
                    selected: false,
                },
            ],
            recent: vec![RecentItem {
                age: "3h".into(),
                box_name: name.into(),
                text: recent.into(),
                blocked: false,
            }],
        }
    }

    #[test]
    fn split_borders_stay_aligned_with_long_text() {
        let model = sample(
            "todo-with-a-very-long-application-name-that-would-break-a-border",
            "blocked destination.example.com:443 with extra words that keep going",
        );
        let lines = render(80, &model);
        assert!(lines.iter().any(|line| line.contains('╦')));
        assert!(borders_aligned(&lines), "{}", lines.join("\n"));
        assert!(lines.iter().all(|line| display_width(line) == 80));
    }

    #[test]
    fn halves_stack_below_76_columns() {
        let model = sample("todo", "version approved");
        let lines = render(75, &model);
        assert!(lines.iter().all(|line| !line.contains('╦')));
        assert!(lines.iter().any(|line| line.contains('╠')));
        assert!(borders_aligned(&lines), "{}", lines.join("\n"));
        let wide = render(76, &model);
        assert!(wide.iter().any(|line| line.contains('╦')));
        assert!(borders_aligned(&wide), "{}", wide.join("\n"));
        let text = wide.join("\n");
        assert!(text.contains("BOXES"), "{text}");
        assert!(text.contains("/new"), "{text}");
        assert!(text.contains("without your yes"), "{text}");
    }
}
