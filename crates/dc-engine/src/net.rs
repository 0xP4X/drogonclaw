use crate::auth::Session;
use dc_scope::Scope;
use reqwest::{Client, Method, Url, redirect::Policy};
use regex::Regex;
use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::sync::{Mutex as AsyncMutex, Semaphore};

pub const MAX_BODY: usize = 512 * 1024;
const USER_AGENT: &str = "drogonclaw/0.2 (authorized security assessment)";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetError {
    OutOfScope(String),
    BudgetExhausted,
    Transport(String),
}

impl fmt::Display for NetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NetError::OutOfScope(host) => write!(f, "out of scope: {host}"),
            NetError::BudgetExhausted => write!(f, "request budget exhausted"),
            NetError::Transport(e) => write!(f, "transport: {e}"),
        }
    }
}

impl std::error::Error for NetError {}

#[derive(Debug, Clone)]
pub struct Resp {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
    pub request: String,
    pub url: Url,
}

impl Resp {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    pub fn header_all(&self, name: &str) -> Vec<&str> {
        self.headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str()).collect()
    }

    pub fn content_type(&self) -> String {
        self.header("content-type").unwrap_or("").to_ascii_lowercase()
    }
}

struct Shared {
    client: Client,
    scope: Scope,
    remaining: AtomicU64,
    per_host: usize,
    hosts: AsyncMutex<HashMap<String, Arc<Semaphore>>>,
}

#[derive(Clone)]
pub struct Web {
    shared: Arc<Shared>,
    used: Arc<AtomicU64>,
    session: Arc<Mutex<Session>>,
}

fn lock(session: &Mutex<Session>) -> std::sync::MutexGuard<'_, Session> {
    session.lock().unwrap_or_else(|e| e.into_inner())
}

impl Web {
    pub fn new(scope: Scope, max_requests: u64, per_host: usize, timeout: Duration) -> Result<Web, String> {
        let client = Client::builder()
            .redirect(Policy::none())
            .timeout(timeout)
            .connect_timeout(Duration::from_secs(5))
            .user_agent(USER_AGENT)
            .pool_max_idle_per_host(per_host.max(1))
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Web {
            shared: Arc::new(Shared {
                client,
                scope,
                remaining: AtomicU64::new(max_requests),
                per_host: per_host.max(1),
                hosts: AsyncMutex::new(HashMap::new()),
            }),
            used: Arc::new(AtomicU64::new(0)),
            session: Arc::new(Mutex::new(Session::default())),
        })
    }

    pub fn agent_view(&self) -> Web {
        Web { shared: Arc::clone(&self.shared), used: Arc::new(AtomicU64::new(0)), session: Arc::clone(&self.session) }
    }

    pub fn anonymous_view(&self) -> Web {
        Web {
            shared: Arc::clone(&self.shared),
            used: Arc::new(AtomicU64::new(0)),
            session: Arc::new(Mutex::new(Session::default())),
        }
    }

    pub fn session(&self) -> Arc<Mutex<Session>> {
        Arc::clone(&self.session)
    }

    pub fn session_description(&self) -> String {
        lock(&self.session).describe()
    }

    pub fn budget_left(&self) -> u64 {
        self.shared.remaining.load(Ordering::SeqCst)
    }

    pub fn used(&self) -> u64 {
        self.used.load(Ordering::SeqCst)
    }

    pub fn scope(&self) -> &Scope {
        &self.shared.scope
    }

    pub async fn get(&self, url: &Url) -> Result<Resp, NetError> {
        self.send("GET", url, None).await
    }

    pub async fn send(&self, method: &str, url: &Url, body: Option<(&str, &str)>) -> Result<Resp, NetError> {
        self.request(method, url, &[], body).await
    }

    pub async fn request(&self, method: &str, url: &Url, headers: &[(&str, &str)], body: Option<(&str, &str)>) -> Result<Resp, NetError> {
        let host = url.host_str().unwrap_or("").to_string();
        if host.is_empty() || !self.shared.scope.allows(&host) {
            return Err(NetError::OutOfScope(host));
        }
        self.shared
            .remaining
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .map_err(|_| NetError::BudgetExhausted)?;
        self.used.fetch_add(1, Ordering::SeqCst);
        let semaphore = self.host_semaphore(&host).await;
        let _permit = semaphore.acquire().await.map_err(|e| NetError::Transport(e.to_string()))?;
        let parsed = Method::from_bytes(method.as_bytes()).map_err(|e| NetError::Transport(e.to_string()))?;
        let query = url.query().map(|q| format!("?{q}")).unwrap_or_default();
        let mut line = format!("{} {}{} HTTP/1.1", method, url.path(), query);
        let mut request = self.shared.client.request(parsed, url.clone());
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        for (name, value) in lock(&self.session).headers_for_request() {
            request = request.header(name, value);
        }
        if let Some((content_type, text)) = body {
            request = request.header("content-type", content_type).body(text.to_string());
            line.push_str(&format!("  body={}", preview(text)));
        }
        let response = request.send().await.map_err(|e| NetError::Transport(e.to_string()))?;
        let status = response.status().as_u16();
        let headers: Vec<(String, String)> = response
            .headers()
            .iter()
            .map(|(k, v)| (k.as_str().to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned()))
            .collect();
        {
            let mut session = lock(&self.session);
            for (k, v) in &headers {
                if k.eq_ignore_ascii_case("set-cookie") {
                    session.absorb_set_cookie(v);
                }
            }
        }
        let mut response = response;
        let mut collected: Vec<u8> = Vec::new();
        let mut truncated = false;
        loop {
            match response.chunk().await {
                Ok(Some(chunk)) => {
                    let room = MAX_BODY.saturating_sub(collected.len());
                    if chunk.len() > room {
                        collected.extend_from_slice(&chunk[..room]);
                        truncated = true;
                        break;
                    }
                    collected.extend_from_slice(&chunk);
                }
                Ok(None) => break,
                Err(e) => {
                    if collected.is_empty() {
                        return Err(NetError::Transport(e.to_string()));
                    }
                    truncated = true;
                    break;
                }
            }
        }
        let request_line = if truncated { format!("{line}  [body truncated by server or limit]") } else { line };
        Ok(Resp {
            status,
            headers,
            body: String::from_utf8_lossy(&collected).into_owned(),
            request: request_line,
            url: url.clone(),
        })
    }

    async fn host_semaphore(&self, host: &str) -> Arc<Semaphore> {
        let mut map = self.shared.hosts.lock().await;
        Arc::clone(map.entry(host.to_string()).or_insert_with(|| Arc::new(Semaphore::new(self.shared.per_host))))
    }
}

fn secret_json_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)"(password|passwd|pwd|token|secret)"\s*:\s*"[^"]*""#).expect("secret json regex"))
}

fn secret_form_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\b(password|passwd|pwd|token|secret)=[^&\s]*").expect("secret form regex"))
}

pub fn redact(text: &str) -> String {
    let json = secret_json_re().replace_all(text, "\"$1\":\"<redacted>\"");
    secret_form_re().replace_all(&json, "$1=<redacted>").into_owned()
}

fn preview(text: &str) -> String {
    redact(text).chars().take(120).collect()
}

#[cfg(test)]
mod tests {
    use super::redact;

    #[test]
    fn credentials_are_redacted_from_request_previews() {
        let json = redact(r#"{"email":"a@b.test","password":"hunter2hunter2"}"#);
        assert!(!json.contains("hunter2"), "{json}");
        assert!(json.contains("\"password\":\"<redacted>\""));
        let form = redact("username=alice&password=hunter2&next=/");
        assert!(!form.contains("hunter2"), "{form}");
        assert!(form.contains("username=alice"));
    }
}
