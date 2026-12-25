use dc_llm::{ChatRequest, Message, Provider, Reply, ToolSpec};
use std::collections::VecDeque;
use std::future::Future;
use std::sync::Mutex;
use std::time::Duration;

pub trait Model: Send + Sync + 'static {
    fn reply(&self, messages: &[Message], tools: &[ToolSpec]) -> impl Future<Output = Result<Reply, String>> + Send;
}

pub struct LlmModel {
    pub provider: Provider,
    pub model: String,
    pub timeout: Duration,
    pub max_tokens: u32,
}

impl Model for LlmModel {
    async fn reply(&self, messages: &[Message], tools: &[ToolSpec]) -> Result<Reply, String> {
        let req = ChatRequest { model: self.model.clone(), messages: messages.to_vec(), max_tokens: self.max_tokens, tools: tools.to_vec() };
        let mut last = String::new();
        for attempt in 1..=3 {
            match dc_llm::complete_reply(&self.provider, &req, self.timeout).await {
                Ok(reply) => return Ok(reply),
                Err(e) => {
                    let text = e.to_string();
                    let retryable = text.contains("timed out") || text.contains("request failed") || text.contains("returned 5") || text.contains("returned 429");
                    last = text;
                    if !retryable || attempt == 3 {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_secs(5 * attempt as u64)).await;
                }
            }
        }
        Err(last)
    }
}

pub struct ScriptedModel {
    replies: Mutex<VecDeque<String>>,
}

impl ScriptedModel {
    pub fn new(replies: &[&str]) -> ScriptedModel {
        ScriptedModel { replies: Mutex::new(replies.iter().map(|r| r.to_string()).collect()) }
    }
}

impl Model for ScriptedModel {
    async fn reply(&self, _messages: &[Message], _tools: &[ToolSpec]) -> Result<Reply, String> {
        let text = self.replies.lock().unwrap_or_else(|e| e.into_inner()).pop_front().ok_or_else(|| "script exhausted".to_string())?;
        Ok(Reply { text, call: None })
    }
}
