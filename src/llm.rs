//! LLM & Local-Agent gateway — the BPMN lane `safeLLMCall()`.
//!
//! Speaks the OpenAI-compatible Chat Completions API, so it works with any such
//! provider (NanoGPT, OpenRouter, OpenAI, Groq, Together, DeepSeek, Mistral,
//! local Ollama/LM Studio, …) by swapping `base_url`; see PROVIDERS. The server calls
//! `complete()` from a blocking task; the API key stays server-side and is never
//! sent to the browser. If no key is configured or a call fails, the harness
//! stays usable in deterministic fallback mode (BPMN GW_LLMOk -> LlmFallback).
//!
//! The key is NEVER compiled in. It is read at runtime from, in order:
//!   1. env `NANOGPT_API_KEY`  (also `NANOGPT_MODEL`, `NANOGPT_BASE_URL`)
//!   2. `config/llm.json`

use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Clone, Serialize, Deserialize)]
pub struct LlmConfig {
    pub base_url: String,
    pub api_key: String,
    pub model: String,
    /// Provider id (one of PROVIDERS, or "custom"). Cosmetic/UX only — the
    /// gateway is generic and drives everything from `base_url`.
    #[serde(default = "default_provider")]
    pub provider: String,
}

fn default_provider() -> String {
    "nanogpt".into()
}

impl Default for LlmConfig {
    fn default() -> Self {
        Self {
            base_url: "https://nano-gpt.com/api/v1".into(),
            api_key: String::new(),
            model: "deepseek/deepseek-v4.1-flash-1214-uncensored".into(),
            provider: default_provider(),
        }
    }
}

/// Known OpenAI-compatible providers: (id, label, base_url, sample_model).
/// The gateway speaks the OpenAI Chat Completions shape (POST
/// `{base_url}/chat/completions`, Bearer auth), so any of these works by
/// swapping `base_url`; the API key and model stay operator-supplied. "custom"
/// points at any other compatible endpoint (self-hosted, a gateway, etc.).
/// Sample models are suggestions the operator can overwrite, not hardcoded
/// requirements.
pub const PROVIDERS: &[(&str, &str, &str, &str)] = &[
    ("nanogpt", "NanoGPT", "https://nano-gpt.com/api/v1", "deepseek/deepseek-v4.1-flash-1214-uncensored"),
    ("openrouter", "OpenRouter", "https://openrouter.ai/api/v1", "deepseek/deepseek-chat"),
    ("openai", "OpenAI", "https://api.openai.com/v1", "gpt-4o-mini"),
    ("groq", "Groq", "https://api.groq.com/openai/v1", "llama-3.3-70b-versatile"),
    ("together", "Together AI", "https://api.together.xyz/v1", "meta-llama/Llama-3.3-70B-Instruct-Turbo"),
    ("deepseek", "DeepSeek", "https://api.deepseek.com/v1", "deepseek-chat"),
    ("mistral", "Mistral", "https://api.mistral.ai/v1", "mistral-large-latest"),
    ("fireworks", "Fireworks", "https://api.fireworks.ai/inference/v1", "accounts/fireworks/models/llama-v3p3-70b-instruct"),
    ("perplexity", "Perplexity", "https://api.perplexity.ai", "sonar"),
    ("xai", "xAI (Grok)", "https://api.x.ai/v1", "grok-2-latest"),
    ("ollama", "Ollama (local)", "http://localhost:11434/v1", "llama3.1"),
    ("lmstudio", "LM Studio (local)", "http://localhost:1234/v1", "local-model"),
    ("custom", "Custom (any OpenAI-compatible)", "", ""),
];

/// Provider presets as JSON for the Settings UI.
pub fn providers_json() -> serde_json::Value {
    let list: Vec<serde_json::Value> = PROVIDERS
        .iter()
        .map(|(id, label, base, sample)| {
            serde_json::json!({ "id": id, "label": label, "base_url": base, "sample_model": sample })
        })
        .collect();
    serde_json::Value::Array(list)
}

impl LlmConfig {
    pub fn load() -> Self {
        let mut cfg = Self::default();
        for path in ["config/llm.json", "llm.json"] {
            if let Ok(txt) = std::fs::read_to_string(path) {
                if let Ok(file_cfg) = serde_json::from_str::<LlmConfig>(&txt) {
                    cfg = file_cfg;
                    break;
                }
            }
        }
        // config/llm.json is authoritative for the key when it provides one;
        // NANOGPT_API_KEY is only a fallback for key-less deployments. (This
        // avoids a stale env var shadowing an explicitly-configured key.)
        if !cfg.has_key() {
            if let Ok(k) = std::env::var("NANOGPT_API_KEY") {
                if !k.trim().is_empty() {
                    cfg.api_key = k.trim().to_string();
                }
            }
        }
        if let Ok(m) = std::env::var("NANOGPT_MODEL") {
            if !m.trim().is_empty() {
                cfg.model = m.trim().to_string();
            }
        }
        if let Ok(b) = std::env::var("NANOGPT_BASE_URL") {
            if !b.trim().is_empty() {
                cfg.base_url = b.trim().to_string();
            }
        }
        // Provider-neutral env overrides (take precedence over the NANOGPT_*
        // back-compat vars when both are set), so any provider can be configured
        // without the UI.
        if let Ok(k) = std::env::var("LLM_API_KEY") {
            if !k.trim().is_empty() {
                cfg.api_key = k.trim().to_string();
            }
        }
        if let Ok(b) = std::env::var("LLM_BASE_URL") {
            if !b.trim().is_empty() {
                cfg.base_url = b.trim().to_string();
            }
        }
        if let Ok(m) = std::env::var("LLM_MODEL") {
            if !m.trim().is_empty() {
                cfg.model = m.trim().to_string();
            }
        }
        if let Ok(p) = std::env::var("LLM_PROVIDER") {
            if !p.trim().is_empty() {
                cfg.provider = p.trim().to_string();
            }
        }
        cfg
    }

    pub fn has_key(&self) -> bool {
        self.api_key.trim().len() > 8
    }

    /// Human label for the configured provider (falls back to the raw id).
    pub fn provider_label(&self) -> String {
        PROVIDERS
            .iter()
            .find(|(id, ..)| *id == self.provider)
            .map(|(_, label, ..)| label.to_string())
            .unwrap_or_else(|| {
                if self.provider.trim().is_empty() {
                    "Custom".into()
                } else {
                    self.provider.clone()
                }
            })
    }
}

/// (key present?, source) for UI display — never returns the key itself.
/// Mirrors `load()` precedence: config file first, then env fallback.
pub fn key_status() -> (bool, String) {
    for path in ["config/llm.json", "llm.json"] {
        if let Ok(txt) = std::fs::read_to_string(path) {
            if let Ok(cfg) = serde_json::from_str::<LlmConfig>(&txt) {
                if cfg.has_key() {
                    return (true, path.to_string());
                }
            }
        }
    }
    if std::env::var("NANOGPT_API_KEY").map(|k| k.trim().len() > 8).unwrap_or(false) {
        return (true, "env NANOGPT_API_KEY".into());
    }
    (false, "not configured".into())
}

#[derive(Clone, Deserialize, Serialize, Default)]
pub struct Suggestion {
    #[serde(default)]
    pub operator: String,
    #[serde(default)]
    pub tool: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub rationale: String,
}

/// Blocking chat completion. Call inside `tokio::task::spawn_blocking`.
pub fn complete(cfg: &LlmConfig, system: &str, user: &str) -> Result<String, String> {
    if !cfg.has_key() {
        return Err("no API key configured".into());
    }
    let url = format!("{}/chat/completions", cfg.base_url.trim_end_matches('/'));
    let body = serde_json::json!({
        "model": cfg.model,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user}
        ],
        "temperature": 0.3,
        // Generous budget: reasoning models spend tokens on hidden reasoning
        // before emitting visible content.
        "max_tokens": 1800
    });
    // RAW request as it crosses the wire (the API key lives in the header, which
    // we deliberately do NOT record).
    let raw_req = body.to_string();
    let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(90)).build();
    let resp = agent
        .post(&url)
        .set("Authorization", &format!("Bearer {}", cfg.api_key))
        .set("Content-Type", "application/json")
        .send_string(&raw_req);

    match resp {
        Ok(r) => {
            let status = r.status();
            match r.into_string() {
                Ok(txt) => {
                    crate::ledger::record("complete", &url, &raw_req, &txt, Some(status), true);
                    extract_content(&txt)
                }
                Err(e) => {
                    let m = format!("read body: {e}");
                    crate::ledger::record("complete", &url, &raw_req, &m, Some(status), false);
                    Err(m)
                }
            }
        }
        Err(ureq::Error::Status(code, r)) => {
            let detail = r.into_string().unwrap_or_default();
            crate::ledger::record("complete", &url, &raw_req, &detail, Some(code), false);
            let snippet: String = detail.chars().take(240).collect();
            Err(format!("HTTP {code}: {snippet}"))
        }
        Err(e) => {
            let m = format!("transport: {e}");
            crate::ledger::record("complete", &url, &raw_req, &m, None, false);
            Err(m)
        }
    }
}

fn extract_content(json_txt: &str) -> Result<String, String> {
    let v: serde_json::Value = serde_json::from_str(json_txt).map_err(|e| format!("parse: {e}"))?;
    if let Some(c) = v["choices"][0]["message"]["content"].as_str() {
        if !c.trim().is_empty() {
            return Ok(c.trim().to_string());
        }
    }
    // Reasoning models (e.g. kimi-*) may populate `reasoning` when visible
    // content is empty — surface it rather than fail.
    if let Some(c) = v["choices"][0]["message"]["reasoning"].as_str() {
        if !c.trim().is_empty() {
            return Ok(c.trim().to_string());
        }
    }
    if let Some(c) = v["content"].as_str() {
        return Ok(c.trim().to_string());
    }
    if let Some(err) = v["error"]["message"].as_str() {
        return Err(err.to_string());
    }
    Err("no content field in response".into())
}

// ----------------------------------------------------------------------------
// Real tool-calling chat (the AI agent loop's gateway).
// ----------------------------------------------------------------------------

/// An OpenAI-style function/tool the model may call.
#[derive(Clone, Debug)]
pub struct ToolSpec {
    pub name: String,
    pub description: String,
    /// JSON-Schema object for the tool's arguments.
    pub parameters: serde_json::Value,
}

/// One message in the running conversation.
#[derive(Clone, Debug)]
pub struct ChatMessage {
    pub role: String, // "system" | "user" | "assistant" | "tool"
    pub content: String,
}

impl ChatMessage {
    pub fn system(c: impl Into<String>) -> Self {
        Self { role: "system".into(), content: c.into() }
    }
    pub fn user(c: impl Into<String>) -> Self {
        Self { role: "user".into(), content: c.into() }
    }
    pub fn assistant(c: impl Into<String>) -> Self {
        Self { role: "assistant".into(), content: c.into() }
    }
    pub fn tool(c: impl Into<String>) -> Self {
        Self { role: "tool".into(), content: c.into() }
    }
}

/// A tool invocation the model asked for.
#[derive(Clone, Debug)]
pub struct ToolCall {
    pub name: String,
    pub arguments: serde_json::Value,
}

pub struct ChatResult {
    pub content: String,
    pub tool_calls: Vec<ToolCall>,
}

/// Chat completion that advertises real `tools` and parses `tool_calls`, with a
/// JSON-action fallback for providers/models that answer in prose. Blocking —
/// call inside `tokio::task::spawn_blocking`.
pub fn chat_with_tools(
    cfg: &LlmConfig,
    messages: &[ChatMessage],
    tools: &[ToolSpec],
) -> Result<ChatResult, String> {
    if !cfg.has_key() {
        return Err("no API key configured".into());
    }
    let url = format!("{}/chat/completions", cfg.base_url.trim_end_matches('/'));
    let msgs: Vec<serde_json::Value> = messages
        .iter()
        .map(|m| serde_json::json!({ "role": m.role, "content": m.content }))
        .collect();
    let tool_defs: Vec<serde_json::Value> = tools
        .iter()
        .map(|t| {
            serde_json::json!({
                "type": "function",
                "function": {
                    "name": t.name,
                    "description": t.description,
                    "parameters": t.parameters,
                }
            })
        })
        .collect();
    let mut body = serde_json::json!({
        "model": cfg.model,
        "messages": msgs,
        "temperature": 0.2,
        "max_tokens": 1800,
    });
    if !tool_defs.is_empty() {
        body["tools"] = serde_json::Value::Array(tool_defs);
        body["tool_choice"] = serde_json::Value::String("auto".into());
    }

    let raw_req = body.to_string();
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(90))
        .build();
    let resp = agent
        .post(&url)
        .set("Authorization", &format!("Bearer {}", cfg.api_key))
        .set("Content-Type", "application/json")
        .send_string(&raw_req);

    let txt = match resp {
        Ok(r) => {
            let status = r.status();
            match r.into_string() {
                Ok(txt) => {
                    crate::ledger::record("chat_with_tools", &url, &raw_req, &txt, Some(status), true);
                    txt
                }
                Err(e) => {
                    let m = format!("read body: {e}");
                    crate::ledger::record("chat_with_tools", &url, &raw_req, &m, Some(status), false);
                    return Err(m);
                }
            }
        }
        Err(ureq::Error::Status(code, r)) => {
            let detail = r.into_string().unwrap_or_default();
            crate::ledger::record("chat_with_tools", &url, &raw_req, &detail, Some(code), false);
            let snippet: String = detail.chars().take(240).collect();
            return Err(format!("HTTP {code}: {snippet}"));
        }
        Err(e) => {
            let m = format!("transport: {e}");
            crate::ledger::record("chat_with_tools", &url, &raw_req, &m, None, false);
            return Err(m);
        }
    };
    parse_chat_result(&txt)
}

fn parse_chat_result(json_txt: &str) -> Result<ChatResult, String> {
    let v: serde_json::Value =
        serde_json::from_str(json_txt).map_err(|e| format!("parse: {e}"))?;
    if let Some(err) = v["error"]["message"].as_str() {
        return Err(err.to_string());
    }
    let msg = &v["choices"][0]["message"];
    let content = msg["content"].as_str().unwrap_or("").trim().to_string();
    let mut tool_calls = Vec::new();

    // 1) Native tool_calls array.
    if let Some(arr) = msg["tool_calls"].as_array() {
        for tc in arr {
            let name = tc["function"]["name"].as_str().unwrap_or("").to_string();
            if name.is_empty() {
                continue;
            }
            let args = match tc["function"]["arguments"].as_str() {
                // arguments is a JSON string per the OpenAI spec.
                Some(s) => serde_json::from_str(s).unwrap_or(serde_json::json!({})),
                // some gateways inline it as an object.
                None => tc["function"]["arguments"].clone(),
            };
            tool_calls.push(ToolCall { name, arguments: args });
        }
    }

    // 2) Fallback: a JSON action embedded in the content.
    if tool_calls.is_empty() {
        if let Some(tc) = parse_json_action(&content) {
            tool_calls.push(tc);
        }
    }

    if content.is_empty() && tool_calls.is_empty() {
        // Reasoning models sometimes only populate `reasoning`.
        if let Some(r) = msg["reasoning"].as_str() {
            return Ok(ChatResult { content: r.trim().to_string(), tool_calls });
        }
        return Err("empty response (no content or tool_calls)".into());
    }
    Ok(ChatResult { content, tool_calls })
}

/// Parse a `{"tool":"name","args":{...}}` (or `{"action":...}`/`{"name":...}`)
/// object from prose. Tolerant of a fenced ```json block.
pub fn parse_json_action(text: &str) -> Option<ToolCall> {
    let candidate = if let Some(start) = text.find("```") {
        let rest = &text[start + 3..];
        let end = rest.find("```")?;
        rest[..end].trim_start_matches("json").trim().to_string()
    } else {
        let a = text.find('{')?;
        let b = text.rfind('}')?;
        if b <= a {
            return None;
        }
        text[a..=b].to_string()
    };
    let v: serde_json::Value = serde_json::from_str(&candidate).ok()?;
    let name = v["tool"]
        .as_str()
        .or_else(|| v["action"].as_str())
        .or_else(|| v["name"].as_str())?
        .to_string();
    if name.is_empty() {
        return None;
    }
    let args = if v["args"].is_object() {
        v["args"].clone()
    } else if v["arguments"].is_object() {
        v["arguments"].clone()
    } else {
        serde_json::json!({})
    };
    Some(ToolCall { name, arguments: args })
}

/// 3-tier parse: fenced ```json block -> first {...} -> none.
#[allow(dead_code)]
pub fn parse_action(text: &str) -> Option<Suggestion> {
    if let Some(start) = text.find("```") {
        if let Some(rest) = text[start + 3..].find("```") {
            let inner = &text[start + 3..start + 3 + rest];
            let inner = inner.trim_start_matches("json").trim();
            if let Ok(s) = serde_json::from_str::<Suggestion>(inner) {
                return Some(s);
            }
        }
    }
    if let (Some(a), Some(b)) = (text.find('{'), text.rfind('}')) {
        if b > a {
            if let Ok(s) = serde_json::from_str::<Suggestion>(&text[a..=b]) {
                return Some(s);
            }
        }
    }
    None
}
