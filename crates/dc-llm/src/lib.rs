use serde_json::{Value, json};
use std::fmt;
use std::time::Duration;

#[derive(Clone, PartialEq, Eq)]
pub enum Provider {
    Ollama { base_url: String },
    OpenAi { base_url: String, api_key: String },
    Anthropic { base_url: String, api_key: String },
}

impl fmt::Debug for Provider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Provider::Ollama { base_url } => f.debug_struct("Ollama").field("base_url", base_url).finish(),
            Provider::OpenAi { base_url, .. } => f.debug_struct("OpenAi").field("base_url", base_url).field("api_key", &"<redacted>").finish(),
            Provider::Anthropic { base_url, .. } => f.debug_struct("Anthropic").field("base_url", base_url).field("api_key", &"<redacted>").finish(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    System,
    User,
    Assistant,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub role: Role,
    pub content: String,
}

impl Message {
    pub fn system(content: impl Into<String>) -> Message {
        Message { role: Role::System, content: content.into() }
    }
    pub fn user(content: impl Into<String>) -> Message {
        Message { role: Role::User, content: content.into() }
    }
    pub fn assistant(content: impl Into<String>) -> Message {
        Message { role: Role::Assistant, content: content.into() }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ToolSpec {
    pub name: String,
    pub description: String,
    pub schema: Value,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ToolCall {
    pub name: String,
    pub arguments: Value,
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct Reply {
    pub text: String,
    pub call: Option<ToolCall>,
    /// Tokens this call used, as the provider reported them (zero when it reported none).
    pub usage: Usage,
}

/// Tokens one or more model calls used.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    pub input_tokens: u64,
    pub output_tokens: u64,
}

impl Usage {
    pub fn add(&mut self, other: Usage) {
        self.input_tokens = self.input_tokens.saturating_add(other.input_tokens);
        self.output_tokens = self.output_tokens.saturating_add(other.output_tokens);
    }
}

/// What the operator pays for a model, in USD per million tokens.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Price {
    pub input_per_mtok: f64,
    pub output_per_mtok: f64,
}

impl Price {
    pub fn cost(&self, usage: Usage) -> f64 {
        usage.input_tokens as f64 * self.input_per_mtok / 1_000_000.0 + usage.output_tokens as f64 * self.output_per_mtok / 1_000_000.0
    }
}

fn usage_at(object: Option<&Value>, input: &str, output: &str) -> Usage {
    let read = |key: &str| object.and_then(|o| o.get(key)).and_then(Value::as_u64).unwrap_or(0);
    Usage { input_tokens: read(input), output_tokens: read(output) }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ChatRequest {
    pub model: String,
    pub messages: Vec<Message>,
    pub max_tokens: u32,
    pub tools: Vec<ToolSpec>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct HttpSpec {
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Value,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LlmError {
    Http(String),
    Status(u16, String),
    Shape(String),
    NoJson,
}

impl fmt::Display for LlmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LlmError::Http(e) => write!(f, "model request failed: {e}"),
            LlmError::Status(code, body) => write!(f, "model returned {code}: {body}"),
            LlmError::Shape(e) => write!(f, "unexpected model response: {e}"),
            LlmError::NoJson => write!(f, "model reply contained no JSON object"),
        }
    }
}

impl std::error::Error for LlmError {}

fn role_name(role: Role) -> &'static str {
    match role {
        Role::System => "system",
        Role::User => "user",
        Role::Assistant => "assistant",
    }
}

pub fn build_request(provider: &Provider, req: &ChatRequest) -> HttpSpec {
    let mut spec = build_plain(provider, req);
    if req.tools.is_empty() {
        return spec;
    }
    let Some(body) = spec.body.as_object_mut() else {
        return spec;
    };
    match provider {
        Provider::OpenAi { .. } => {
            body.remove("response_format");
            body.insert(
                "tools".into(),
                json!(req.tools.iter().map(|t| json!({"type": "function", "function": {"name": t.name, "description": t.description, "parameters": t.schema}})).collect::<Vec<_>>()),
            );
            body.insert("tool_choice".into(), json!("auto"));
        }
        Provider::Anthropic { .. } => {
            body.insert(
                "tools".into(),
                json!(req.tools.iter().map(|t| json!({"name": t.name, "description": t.description, "input_schema": t.schema})).collect::<Vec<_>>()),
            );
        }
        Provider::Ollama { .. } => {}
    }
    spec
}

fn build_plain(provider: &Provider, req: &ChatRequest) -> HttpSpec {
    match provider {
        Provider::Ollama { base_url } => HttpSpec {
            url: format!("{}/api/chat", base_url.trim_end_matches('/')),
            headers: vec![("content-type".into(), "application/json".into())],
            body: json!({
                "model": req.model,
                "stream": false,
                "format": "json",
                "options": {"temperature": 0, "num_predict": req.max_tokens},
                "messages": req.messages.iter().map(|m| json!({"role": role_name(m.role), "content": m.content})).collect::<Vec<_>>(),
            }),
        },
        Provider::OpenAi { base_url, api_key } => HttpSpec {
            url: format!("{}/v1/chat/completions", base_url.trim_end_matches('/')),
            headers: vec![("content-type".into(), "application/json".into()), ("authorization".into(), format!("Bearer {api_key}"))],
            body: json!({
                "model": req.model,
                "temperature": 0,
                "max_tokens": req.max_tokens,
                "response_format": {"type": "json_object"},
                "messages": req.messages.iter().map(|m| json!({"role": role_name(m.role), "content": m.content})).collect::<Vec<_>>(),
            }),
        },
        Provider::Anthropic { base_url, api_key } => {
            let system: Vec<&str> = req.messages.iter().filter(|m| m.role == Role::System).map(|m| m.content.as_str()).collect();
            let turns: Vec<Value> = req
                .messages
                .iter()
                .filter(|m| m.role != Role::System)
                .map(|m| json!({"role": role_name(m.role), "content": m.content}))
                .collect();
            HttpSpec {
                url: format!("{}/v1/messages", base_url.trim_end_matches('/')),
                headers: vec![
                    ("content-type".into(), "application/json".into()),
                    ("x-api-key".into(), api_key.clone()),
                    ("anthropic-version".into(), "2023-06-01".into()),
                ],
                body: json!({
                    "model": req.model,
                    "max_tokens": req.max_tokens,
                    "temperature": 0,
                    "system": system.join("\n\n"),
                    "messages": turns,
                }),
            }
        }
    }
}

pub fn extract_text(provider: &Provider, body: &Value) -> Result<String, LlmError> {
    if matches!(provider, Provider::OpenAi { .. }) {
        let finish = body.pointer("/choices/0/finish_reason").and_then(Value::as_str).unwrap_or("");
        let content = body.pointer("/choices/0/message/content").and_then(Value::as_str).unwrap_or("");
        if content.trim().is_empty() && finish == "length" {
            return Err(LlmError::Shape("the reply ran out of tokens before any visible text; raise --max-tokens (reasoning models need more)".into()));
        }
    }
    let text = match provider {
        Provider::Ollama { .. } => body.pointer("/message/content").and_then(Value::as_str),
        Provider::OpenAi { .. } => body.pointer("/choices/0/message/content").and_then(Value::as_str),
        Provider::Anthropic { .. } => body
            .get("content")
            .and_then(Value::as_array)
            .and_then(|blocks| blocks.iter().find(|b| b.get("type").and_then(Value::as_str) == Some("text")))
            .and_then(|b| b.get("text"))
            .and_then(Value::as_str),
    };
    text.map(str::to_string).ok_or_else(|| LlmError::Shape("no text in the reply".into()))
}

pub fn extract_json_object(text: &str) -> Result<&str, LlmError> {
    let start = text.find('{').ok_or(LlmError::NoJson)?;
    let bytes = text.as_bytes();
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for (offset, &b) in bytes[start..].iter().enumerate() {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' => depth += 1,
            b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Ok(&text[start..=start + offset]);
                }
            }
            _ => {}
        }
    }
    Err(LlmError::NoJson)
}

fn chain(e: &reqwest::Error) -> String {
    let mut out = e.to_string();
    let mut source = std::error::Error::source(e);
    while let Some(cause) = source {
        out.push_str(&format!(" <- {cause}"));
        source = cause.source();
    }
    out
}

pub fn extract_reply(provider: &Provider, body: &Value) -> Result<Reply, LlmError> {
    match provider {
        Provider::Ollama { .. } => Ok(Reply { text: extract_text(provider, body)?, call: None, usage: usage_at(Some(body), "prompt_eval_count", "eval_count") }),
        Provider::OpenAi { .. } => {
            let message = body.pointer("/choices/0/message");
            let text = message.and_then(|m| m.get("content")).and_then(Value::as_str).unwrap_or("").to_string();
            let finish = body.pointer("/choices/0/finish_reason").and_then(Value::as_str).unwrap_or("");
            let call = message
                .and_then(|m| m.get("tool_calls"))
                .and_then(Value::as_array)
                .and_then(|calls| calls.first())
                .and_then(|c| c.get("function"))
                .and_then(|f| {
                    let name = f.get("name")?.as_str()?.to_string();
                    let raw = f.get("arguments").and_then(Value::as_str).unwrap_or("{}");
                    Some(ToolCall { name, arguments: serde_json::from_str(raw).unwrap_or_else(|_| json!({})) })
                });
            finish_check(&text, call.is_some(), finish)?;
            Ok(Reply { text, call, usage: usage_at(body.get("usage"), "prompt_tokens", "completion_tokens") })
        }
        Provider::Anthropic { .. } => {
            let blocks = body.get("content").and_then(Value::as_array).cloned().unwrap_or_default();
            let text: String = blocks.iter().filter(|b| b.get("type").and_then(Value::as_str) == Some("text")).filter_map(|b| b.get("text").and_then(Value::as_str)).collect::<Vec<_>>().join("\n");
            let call = blocks.iter().find(|b| b.get("type").and_then(Value::as_str) == Some("tool_use")).and_then(|b| {
                Some(ToolCall { name: b.get("name")?.as_str()?.to_string(), arguments: b.get("input").cloned().unwrap_or_else(|| json!({})) })
            });
            if text.trim().is_empty() && call.is_none() {
                return Err(LlmError::Shape("no text in the reply".into()));
            }
            Ok(Reply { text, call, usage: usage_at(body.get("usage"), "input_tokens", "output_tokens") })
        }
    }
}

fn finish_check(text: &str, has_call: bool, finish: &str) -> Result<(), LlmError> {
    if text.trim().is_empty() && !has_call {
        if finish == "length" {
            return Err(LlmError::Shape("the reply ran out of tokens before any visible text; raise --max-tokens (reasoning models need more)".into()));
        }
        return Err(LlmError::Shape("no text in the reply".into()));
    }
    Ok(())
}

pub async fn complete_reply(provider: &Provider, req: &ChatRequest, timeout: Duration) -> Result<Reply, LlmError> {
    let spec = build_request(provider, req);
    let client = reqwest::Client::builder().timeout(timeout).build().map_err(|e| LlmError::Http(e.to_string()))?;
    let mut builder = client.post(&spec.url);
    for (name, value) in &spec.headers {
        builder = builder.header(name, value);
    }
    let response = builder.json(&spec.body).send().await.map_err(|e| LlmError::Http(chain(&e)))?;
    let status = response.status();
    let text = response.text().await.map_err(|e| LlmError::Http(chain(&e)))?;
    if !status.is_success() {
        return Err(LlmError::Status(status.as_u16(), text.chars().take(300).collect()));
    }
    let body: Value = serde_json::from_str(&text).map_err(|e| LlmError::Shape(e.to_string()))?;
    extract_reply(provider, &body)
}

pub async fn complete(provider: &Provider, req: &ChatRequest, timeout: Duration) -> Result<String, LlmError> {
    complete_reply(provider, req, timeout).await.map(|r| r.text)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req() -> ChatRequest {
        ChatRequest {
            model: "m".into(),
            messages: vec![Message::system("sys"), Message::user("u1"), Message::assistant("a1"), Message::user("u2")],
            max_tokens: 100,
            tools: vec![],
        }
    }

    fn tool() -> ToolSpec {
        ToolSpec { name: "http".into(), description: "send a request".into(), schema: json!({"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]}) }
    }

    #[test]
    fn ollama_keeps_every_turn_in_order() {
        let spec = build_request(&Provider::Ollama { base_url: "http://127.0.0.1:11434/".into() }, &req());
        assert_eq!(spec.url, "http://127.0.0.1:11434/api/chat");
        assert_eq!(spec.body["messages"][2]["role"], "assistant");
        assert_eq!(spec.body["messages"][3]["content"], "u2");
        assert_eq!(spec.body["format"], "json");
    }

    #[test]
    fn anthropic_moves_system_out_of_the_turns() {
        let spec = build_request(&Provider::Anthropic { base_url: "https://api.anthropic.com".into(), api_key: "k".into() }, &req());
        assert_eq!(spec.body["system"], "sys");
        assert_eq!(spec.body["messages"].as_array().map(Vec::len), Some(3));
    }

    #[test]
    fn openai_carries_bearer_and_json_mode() {
        let spec = build_request(&Provider::OpenAi { base_url: "https://x".into(), api_key: "k2".into() }, &req());
        assert!(spec.headers.contains(&("authorization".into(), "Bearer k2".into())));
        assert_eq!(spec.body["response_format"]["type"], "json_object");
    }

    #[test]
    fn usage_is_read_from_each_provider_reply() {
        let o = Provider::OpenAi { base_url: String::new(), api_key: String::new() };
        let r = extract_reply(&o, &json!({"choices": [{"message": {"content": "x"}, "finish_reason": "stop"}], "usage": {"prompt_tokens": 120, "completion_tokens": 30}})).unwrap();
        assert_eq!(r.usage, Usage { input_tokens: 120, output_tokens: 30 });
        let a = Provider::Anthropic { base_url: String::new(), api_key: String::new() };
        let r = extract_reply(&a, &json!({"content": [{"type": "text", "text": "y"}], "usage": {"input_tokens": 7, "output_tokens": 9}})).unwrap();
        assert_eq!(r.usage, Usage { input_tokens: 7, output_tokens: 9 });
        let ol = Provider::Ollama { base_url: String::new() };
        let r = extract_reply(&ol, &json!({"message": {"content": "z"}, "prompt_eval_count": 11, "eval_count": 13})).unwrap();
        assert_eq!(r.usage, Usage { input_tokens: 11, output_tokens: 13 });
        let r = extract_reply(&o, &json!({"choices": [{"message": {"content": "x"}}]})).unwrap();
        assert_eq!(r.usage, Usage::default(), "a reply with no usage counts as zero");
    }

    #[test]
    fn usage_adds_up_and_price_turns_tokens_into_dollars() {
        let mut total = Usage::default();
        total.add(Usage { input_tokens: 1_000_000, output_tokens: 40 });
        total.add(Usage { input_tokens: 0, output_tokens: 60 });
        assert_eq!(total, Usage { input_tokens: 1_000_000, output_tokens: 100 });
        let p = Price { input_per_mtok: 3.0, output_per_mtok: 15.0 };
        let cost = p.cost(Usage { input_tokens: 1_000_000, output_tokens: 100_000 });
        assert!((cost - 4.5).abs() < 1e-9, "{cost}");
    }

    #[test]
    fn extraction_reads_each_provider_shape() {
        let o = Provider::Ollama { base_url: String::new() };
        assert_eq!(extract_text(&o, &json!({"message": {"content": "a"}})).unwrap(), "a");
        let a = Provider::Anthropic { base_url: String::new(), api_key: String::new() };
        assert_eq!(extract_text(&a, &json!({"content": [{"type": "text", "text": "c"}]})).unwrap(), "c");
        assert!(extract_text(&a, &json!({})).is_err());
    }

    #[test]
    fn json_is_pulled_out_of_chatty_replies_and_braces_in_strings_are_safe() {
        assert_eq!(extract_json_object("Sure: {\"tool\":\"x\"} done").unwrap(), "{\"tool\":\"x\"}");
        let tricky = r#"{"thought":"a } and { here","tool":"finish"}"#;
        assert_eq!(extract_json_object(tricky).unwrap(), tricky);
        assert_eq!(extract_json_object("no json"), Err(LlmError::NoJson));
    }

    #[test]
    fn tools_are_sent_in_each_providers_shape() {
        let mut r = req();
        r.tools = vec![tool()];
        let openai = build_request(&Provider::OpenAi { base_url: "https://x".into(), api_key: "k".into() }, &r);
        assert_eq!(openai.body["tools"][0]["function"]["name"], "http");
        assert!(openai.body.get("response_format").is_none());
        let anthropic = build_request(&Provider::Anthropic { base_url: "https://x".into(), api_key: "k".into() }, &r);
        assert_eq!(anthropic.body["tools"][0]["input_schema"]["required"][0], "url");
        let ollama = build_request(&Provider::Ollama { base_url: "http://x".into() }, &r);
        assert!(ollama.body.get("tools").is_none());
    }

    #[test]
    fn a_tool_call_is_read_from_each_provider_reply() {
        let o = Provider::OpenAi { base_url: String::new(), api_key: String::new() };
        let body = json!({"choices": [{"message": {"content": null, "tool_calls": [{"function": {"name": "http", "arguments": "{\"url\":\"/x\"}"}}]}, "finish_reason": "tool_calls"}]});
        let reply = extract_reply(&o, &body).unwrap();
        assert_eq!(reply.call, Some(ToolCall { name: "http".into(), arguments: json!({"url": "/x"}) }));
        let a = Provider::Anthropic { base_url: String::new(), api_key: String::new() };
        let body = json!({"content": [{"type": "text", "text": "looking"}, {"type": "tool_use", "name": "finish", "input": {"summary": "done"}}]});
        let reply = extract_reply(&a, &body).unwrap();
        assert_eq!(reply.text, "looking");
        assert_eq!(reply.call.unwrap().name, "finish");
        assert!(extract_reply(&a, &json!({"content": []})).is_err());
    }

    #[test]
    fn debug_never_shows_keys() {
        let p = Provider::OpenAi { base_url: "https://x".into(), api_key: "secret-value".into() };
        assert!(!format!("{p:?}").contains("secret-value"));
    }
}
