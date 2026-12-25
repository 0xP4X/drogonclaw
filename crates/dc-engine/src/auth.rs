use crate::net::Web;
use reqwest::Url;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Default)]
pub struct Session {
    pub headers: Vec<(String, String)>,
    pub cookies: BTreeMap<String, String>,
}

impl Session {
    pub fn is_empty(&self) -> bool {
        self.headers.is_empty() && self.cookies.is_empty()
    }

    pub fn headers_for_request(&self) -> Vec<(String, String)> {
        let mut out = self.headers.clone();
        if !self.cookies.is_empty() {
            let joined = self.cookies.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("; ");
            out.push(("Cookie".into(), joined));
        }
        out
    }

    pub fn absorb_set_cookie(&mut self, value: &str) {
        let pair = value.split(';').next().unwrap_or("");
        if let Some((name, val)) = pair.split_once('=') {
            let name = name.trim();
            if !name.is_empty() {
                self.cookies.insert(name.to_string(), val.trim().to_string());
            }
        }
    }

    pub fn describe(&self) -> String {
        let mut parts = Vec::new();
        if self.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("authorization")) {
            parts.push("bearer token".to_string());
        }
        let other = self.headers.iter().filter(|(k, _)| !k.eq_ignore_ascii_case("authorization")).count();
        if other > 0 {
            parts.push(format!("{other} header(s)"));
        }
        if !self.cookies.is_empty() {
            parts.push(format!("{} cookie(s)", self.cookies.len()));
        }
        if parts.is_empty() { "no credentials".into() } else { parts.join(", ") }
    }
}

#[derive(Debug, Clone)]
pub struct LoginConfig {
    pub url: Url,
    pub json: bool,
    pub user_field: String,
    pub pass_field: String,
    pub username: String,
    pub password: String,
    pub token_pointer: String,
}

#[derive(Debug, Clone, Default)]
pub struct AuthSetup {
    pub login: Option<LoginConfig>,
    pub headers: Vec<(String, String)>,
    pub cookies: Vec<(String, String)>,
}

impl AuthSetup {
    pub fn is_configured(&self) -> bool {
        self.login.is_some() || !self.headers.is_empty() || !self.cookies.is_empty()
    }
}

pub fn form_encode(pairs: &[(&str, &str)]) -> String {
    let mut u = Url::parse("http://localhost/").expect("static url");
    {
        let mut q = u.query_pairs_mut();
        for (k, v) in pairs {
            q.append_pair(k, v);
        }
    }
    u.query().unwrap_or("").to_string()
}

pub fn apply_manual(web: &Web, setup: &AuthSetup) {
    let session = web.session();
    let mut s = session.lock().unwrap_or_else(|e| e.into_inner());
    s.headers.extend(setup.headers.iter().cloned());
    for (name, value) in &setup.cookies {
        s.cookies.insert(name.clone(), value.clone());
    }
}

pub async fn login(web: &Web, cfg: &LoginConfig) -> Result<String, String> {
    let (content_type, body) = if cfg.json {
        let mut map = serde_json::Map::new();
        map.insert(cfg.user_field.clone(), serde_json::Value::String(cfg.username.clone()));
        map.insert(cfg.pass_field.clone(), serde_json::Value::String(cfg.password.clone()));
        ("application/json", serde_json::Value::Object(map).to_string())
    } else {
        ("application/x-www-form-urlencoded", form_encode(&[(&cfg.user_field, &cfg.username), (&cfg.pass_field, &cfg.password)]))
    };
    let resp = web
        .send("POST", &cfg.url, Some((content_type, &body)))
        .await
        .map_err(|e| format!("login request failed: {e}"))?;
    if !(200..300).contains(&resp.status) {
        return Err(format!("login failed: HTTP {}", resp.status));
    }
    let token = serde_json::from_str::<serde_json::Value>(&resp.body)
        .ok()
        .and_then(|v| v.pointer(&cfg.token_pointer).and_then(|t| t.as_str()).map(str::to_string));
    let session = web.session();
    let mut s = session.lock().unwrap_or_else(|e| e.into_inner());
    match token {
        Some(t) => {
            s.headers.retain(|(k, _)| !k.eq_ignore_ascii_case("authorization"));
            s.headers.push(("Authorization".into(), format!("Bearer {t}")));
        }
        None if s.cookies.is_empty() => {
            return Err(format!("login returned neither a token at {} nor a session cookie", cfg.token_pointer));
        }
        None => {}
    }
    Ok(s.describe())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_cookie_values_are_captured_without_attributes() {
        let mut s = Session::default();
        s.absorb_set_cookie("sid=abc123; Path=/; HttpOnly");
        s.absorb_set_cookie("theme=dark");
        assert_eq!(s.cookies.get("sid").map(String::as_str), Some("abc123"));
        let headers = s.headers_for_request();
        assert_eq!(headers.len(), 1);
        assert_eq!(headers[0].0, "Cookie");
        assert!(headers[0].1.contains("sid=abc123") && headers[0].1.contains("theme=dark"));
    }

    #[test]
    fn description_never_contains_values() {
        let mut s = Session::default();
        s.headers.push(("Authorization".into(), "Bearer secret-value".into()));
        s.absorb_set_cookie("sid=hidden-value; Path=/");
        let d = s.describe();
        assert!(!d.contains("secret-value") && !d.contains("hidden-value"), "{d}");
        assert!(d.contains("bearer token"));
    }

    #[test]
    fn form_encoding_escapes_values() {
        assert_eq!(form_encode(&[("a", "x y"), ("b", "1&2")]), "a=x+y&b=1%262");
    }
}
