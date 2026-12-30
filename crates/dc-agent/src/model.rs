use dc_llm::{ChatRequest, Message, Price, Provider, Reply, ToolSpec, Usage};
use std::collections::VecDeque;
use std::future::Future;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

pub trait Model: Send + Sync + 'static {
    fn reply(&self, messages: &[Message], tools: &[ToolSpec]) -> impl Future<Output = Result<Reply, String>> + Send;

    /// Why the model must not be called again, such as a spent cost budget.
    fn exhausted(&self) -> Option<String> {
        None
    }

    /// A warning to show once, when most of the cost budget is used.
    fn budget_note(&self) -> Option<String> {
        None
    }

    /// Tokens used so far by every call made through this model.
    fn usage(&self) -> Usage {
        Usage::default()
    }
}

/// Counts the tokens every model call uses and refuses further calls once the cost cap is reached.
///
/// A cap needs a price. Without one the run stops at its first call, rather than running unpriced.
pub struct Budgeted<M: Model> {
    inner: M,
    price: Option<Price>,
    cap_usd: Option<f64>,
    used: Mutex<Usage>,
    warned: AtomicBool,
}

impl<M: Model> Budgeted<M> {
    pub fn new(inner: M, price: Option<Price>, cap_usd: Option<f64>) -> Budgeted<M> {
        Budgeted { inner, price, cap_usd, used: Mutex::new(Usage::default()), warned: AtomicBool::new(false) }
    }

    fn tokens(&self) -> Usage {
        *self.used.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn spent(&self) -> f64 {
        self.price.map(|p| p.cost(self.tokens())).unwrap_or(0.0)
    }
}

impl<M: Model> Model for Budgeted<M> {
    async fn reply(&self, messages: &[Message], tools: &[ToolSpec]) -> Result<Reply, String> {
        if let Some(why) = self.exhausted() {
            return Err(why);
        }
        let reply = self.inner.reply(messages, tools).await?;
        self.used.lock().unwrap_or_else(|e| e.into_inner()).add(reply.usage);
        Ok(reply)
    }

    fn exhausted(&self) -> Option<String> {
        let cap = self.cap_usd?;
        if self.price.is_none() {
            return Some("the cost cap needs a price per million tokens (--price-input and --price-output)".into());
        }
        let spent = self.spent();
        (spent >= cap).then(|| format!("cost budget reached: ${spent:.4} of ${cap:.2}"))
    }

    fn budget_note(&self) -> Option<String> {
        let cap = self.cap_usd?;
        let spent = self.spent();
        if spent >= cap * 0.8 && !self.warned.swap(true, Ordering::SeqCst) {
            return Some(format!("80% of the cost budget used: ${spent:.4} of ${cap:.2}"));
        }
        None
    }

    fn usage(&self) -> Usage {
        self.tokens()
    }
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
        Ok(Reply { text, call: None, usage: Usage::default() })
    }
}
