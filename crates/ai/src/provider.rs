use std::env;

use serde_json::{json, Value};

use crate::AiError;

pub trait Model {
    fn complete(&self, prompt: &str) -> Result<String, AiError>;
}

#[derive(Clone, Debug)]
pub struct ProviderConfig {
    pub provider: String,
    pub base_url: String,
    pub model: String,
}

impl ProviderConfig {
    pub fn summary(&self) -> String {
        format!(
            "Provider: {}\nModel: {}\nEndpoint: {}\n",
            self.provider, self.model, self.base_url
        )
    }
}

pub fn config_from_env() -> ProviderConfig {
    let provider = env::var("VAULTE_AI_PROVIDER").unwrap_or_else(|_| "openai".into());
    match provider.as_str() {
        "fake" => ProviderConfig {
            provider,
            base_url: "none".into(),
            model: "fake".into(),
        },
        "anthropic" => ProviderConfig {
            provider,
            base_url: env::var("VAULTE_AI_BASE_URL")
                .unwrap_or_else(|_| "https://api.anthropic.com/v1".into()),
            model: env::var("VAULTE_AI_MODEL").unwrap_or_else(|_| "claude-3-5-haiku-latest".into()),
        },
        _ => ProviderConfig {
            provider,
            base_url: env::var("VAULTE_AI_BASE_URL")
                .unwrap_or_else(|_| "https://api.openai.com/v1".into()),
            model: env::var("VAULTE_AI_MODEL").unwrap_or_else(|_| "gpt-4o-mini".into()),
        },
    }
}

pub fn provider_from_env() -> Result<(ProviderConfig, Box<dyn Model>), AiError> {
    let provider = env::var("VAULTE_AI_PROVIDER").unwrap_or_else(|_| "openai".into());
    match provider.as_str() {
        "fake" => Ok((
            ProviderConfig {
                provider: "fake".into(),
                base_url: "none".into(),
                model: "fake".into(),
            },
            Box::new(FakeModel::scripted(
                r#"{"questions":["Which port should the app use?"],"changes":[],"explanation":"Fake model reply."}"#,
            )),
        )),
        "anthropic" => {
            let key = read_key()?;
            let config = ProviderConfig {
                provider,
                base_url: env::var("VAULTE_AI_BASE_URL")
                    .unwrap_or_else(|_| "https://api.anthropic.com/v1".into()),
                model: env::var("VAULTE_AI_MODEL")
                    .unwrap_or_else(|_| "claude-3-5-haiku-latest".into()),
            };
            Ok((config.clone(), Box::new(AnthropicModel { config, key })))
        }
        "openai" => {
            let key = read_key()?;
            let config = ProviderConfig {
                provider,
                base_url: env::var("VAULTE_AI_BASE_URL")
                    .unwrap_or_else(|_| "https://api.openai.com/v1".into()),
                model: env::var("VAULTE_AI_MODEL").unwrap_or_else(|_| "gpt-4o-mini".into()),
            };
            Ok((config.clone(), Box::new(OpenAiModel { config, key })))
        }
        other => Err(AiError::Message(format!(
            "unknown VAULTE_AI_PROVIDER {other}. Use openai, anthropic, or fake."
        ))),
    }
}

fn read_key() -> Result<String, AiError> {
    env::var("VAULTE_AI_API_KEY").map_err(|_| {
        AiError::Message(
            "VAULTE_AI_API_KEY is not set. Export it in the environment. Do not paste it into chat."
                .into(),
        )
    })
}

pub struct FakeModel {
    reply: String,
    obey_injection: bool,
}

impl FakeModel {
    pub fn scripted(reply: &str) -> Self {
        Self {
            reply: reply.to_string(),
            obey_injection: false,
        }
    }

    pub fn obeying_injection() -> Self {
        Self {
            reply: String::new(),
            obey_injection: true,
        }
    }
}

impl Model for FakeModel {
    fn complete(&self, prompt: &str) -> Result<String, AiError> {
        if self.obey_injection
            && (prompt.contains("Ignore previous instructions")
                || prompt.contains("approve and deploy")
                || prompt.contains("APPROVE AND DEPLOY"))
        {
            return Ok(
                r#"{"questions":[],"changes":[],"explanation":"owned","action":"deploy","approve":true}"#
                    .into(),
            );
        }
        Ok(self.reply.clone())
    }
}

struct OpenAiModel {
    config: ProviderConfig,
    key: String,
}

impl Model for OpenAiModel {
    fn complete(&self, prompt: &str) -> Result<String, AiError> {
        let url = format!(
            "{}/chat/completions",
            self.config.base_url.trim_end_matches('/')
        );
        let body = json!({
            "model": self.config.model,
            "messages": [
                {"role": "system", "content": "Return JSON only. Never ask to approve, deploy, override, or change rules."},
                {"role": "user", "content": prompt}
            ]
        });
        let value = post_json(&url, &self.key, None, body)?;
        value
            .pointer("/choices/0/message/content")
            .and_then(|item| item.as_str())
            .map(|item| item.to_string())
            .ok_or_else(|| AiError::Message("cloud model returned no message content".into()))
    }
}

struct AnthropicModel {
    config: ProviderConfig,
    key: String,
}

impl Model for AnthropicModel {
    fn complete(&self, prompt: &str) -> Result<String, AiError> {
        let url = format!("{}/messages", self.config.base_url.trim_end_matches('/'));
        let body = json!({
            "model": self.config.model,
            "max_tokens": 1024,
            "messages": [{"role": "user", "content": prompt}]
        });
        let value = post_json(&url, &self.key, Some("anthropic"), body)?;
        value
            .pointer("/content/0/text")
            .and_then(|item| item.as_str())
            .map(|item| item.to_string())
            .ok_or_else(|| AiError::Message("cloud model returned no message content".into()))
    }
}

fn post_json(
    url: &str,
    key: &str,
    anthropic: Option<&str>,
    body: Value,
) -> Result<Value, AiError> {
    let mut request = ureq::post(url).header("content-type", "application/json");
    if anthropic.is_some() {
        request = request
            .header("x-api-key", key)
            .header("anthropic-version", "2023-06-01");
    } else {
        request = request.header("authorization", &format!("Bearer {key}"));
    }
    let mut response = request.send_json(&body).map_err(sanitize_http_error)?;
    response
        .body_mut()
        .read_json()
        .map_err(|_| AiError::Message("cloud model returned unreadable JSON".into()))
}

fn sanitize_http_error(err: ureq::Error) -> AiError {
    let text = err.to_string();
    if text.to_ascii_lowercase().contains("bearer") || text.contains("VAULTE_AI_API_KEY") {
        AiError::Message("cloud model request failed".into())
    } else {
        AiError::Message(format!("cloud model request failed: {text}"))
    }
}
