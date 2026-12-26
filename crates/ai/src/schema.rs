use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::AiError;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AgentReply {
    pub questions: Vec<String>,
    pub changes: Vec<ProposedChange>,
    pub explanation: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProposedChange {
    pub path: String,
    pub content: String,
}

#[derive(Debug, Deserialize)]
struct RawChange {
    path: Option<String>,
    content: Option<String>,
}

pub fn parse_model_output(raw: &str) -> Result<AgentReply, AiError> {
    let value: Value = serde_json::from_str(strip_fence(raw)).map_err(|_| {
        AiError::Message("model output was not valid JSON and was ignored".into())
    })?;
    let questions = value
        .get("questions")
        .and_then(|item| item.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str().map(sanitize))
                .filter(|item| !item.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let explanation = value
        .get("explanation")
        .and_then(|item| item.as_str())
        .map(sanitize)
        .unwrap_or_default();
    let mut changes = Vec::new();
    if let Some(items) = value.get("changes").and_then(|item| item.as_array()) {
        for item in items {
            let parsed: RawChange = serde_json::from_value(item.clone()).unwrap_or(RawChange {
                path: None,
                content: None,
            });
            if let (Some(path), Some(content)) = (parsed.path, parsed.content) {
                changes.push(ProposedChange {
                    path: sanitize(&path),
                    content: sanitize_keep_newlines(&content),
                });
            }
        }
    }
    Ok(AgentReply {
        questions,
        changes,
        explanation,
    })
}

fn strip_fence(raw: &str) -> &str {
    let trimmed = raw.trim();
    trimmed
        .strip_prefix("```json")
        .or_else(|| trimmed.strip_prefix("```"))
        .and_then(|item| item.strip_suffix("```"))
        .map(str::trim)
        .unwrap_or(trimmed)
}

fn sanitize(text: &str) -> String {
    text.chars()
        .filter(|ch| !ch.is_control() || *ch == '\n' || *ch == '\t')
        .collect::<String>()
        .trim()
        .to_string()
}

fn sanitize_keep_newlines(text: &str) -> String {
    text.chars()
        .filter(|ch| !ch.is_control() || *ch == '\n' || *ch == '\t')
        .collect()
}
