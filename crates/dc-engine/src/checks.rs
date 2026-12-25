use crate::model::Severity;
use regex::Regex;
use std::sync::OnceLock;

pub const REDIRECT_PARAMS: &[&str] = &[
    "redirect", "redirect_url", "redirecturl", "url", "next", "to", "return", "returnurl", "return_url", "goto", "dest", "destination", "continue", "target", "out", "forward", "callback",
];

pub const FILE_PARAMS: &[&str] = &[
    "file", "path", "doc", "document", "page", "template", "include", "name", "load", "read", "dir", "folder", "filename", "img", "image", "view", "lang", "locale",
];

pub const CANARY_HOST: &str = "dc-canary.example.org";

pub const OPEN_REDIRECT_PAYLOADS: &[&str] = &[
    "//dc-canary.example.org/x",
    "https://dc-canary.example.org/x",
    "https://github.com.dc-canary.example.org/x",
];

pub fn redirect_payloads(hints: &[String]) -> Vec<String> {
    let mut out: Vec<String> = OPEN_REDIRECT_PAYLOADS.iter().map(|p| p.to_string()).collect();
    for hint in hints.iter().take(8) {
        out.push(format!("https://{CANARY_HOST}/?{hint}"));
    }
    out
}

pub fn redirects_to_canary(request_url: &reqwest::Url, location: &str) -> bool {
    request_url
        .join(location)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .is_some_and(|host| host == CANARY_HOST || host.ends_with(&format!(".{CANARY_HOST}")))
}

pub const TRAVERSAL_PAYLOADS: &[&str] = &["../../../../../../../../etc/passwd", "....//....//....//....//etc/passwd"];

pub const PASSWD_MARKER: &str = "root:x:0:0:";

pub const TEMPLATE_PAYLOADS: &[(&str, &str)] = &[("dc{{7*7}}ab", "dc49ab"), ("dc${7*7}ab", "dc49ab")];

const TRACE_SIGNATURES: &[&str] = &[
    "    at ",
    "Traceback (most recent call last)",
    "java.lang.",
    "Stack trace:",
    "panic at ",
    "node_modules/",
    "System.Web.HttpException",
    "Exception in thread",
];

pub fn stack_trace(body: &str) -> Option<(usize, usize)> {
    TRACE_SIGNATURES.iter().find_map(|sig| body.find(sig).map(|pos| (pos, pos + sig.len())))
}

pub fn mask_emails(text: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}").expect("email regex"));
    re.replace_all(text, "<email>").into_owned()
}

pub fn is_redirect_param(name: &str) -> bool {
    REDIRECT_PARAMS.contains(&name.to_ascii_lowercase().as_str())
}

pub fn is_file_param(name: &str) -> bool {
    FILE_PARAMS.contains(&name.to_ascii_lowercase().as_str())
}

pub fn sourcemap_ref(body: &str) -> Option<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r#"sourceMappingURL=([^\s'"*]+)"#).expect("sourcemap regex"));
    re.captures(body).and_then(|c| c.get(1)).map(|m| m.as_str().to_string())
}

pub fn sourcemap_is_real(body: &str) -> bool {
    body.contains("\"mappings\"") && body.contains("\"sources\"")
}

pub struct SecretHit {
    pub check: &'static str,
    pub title: &'static str,
    pub severity: Severity,
    pub excerpt: String,
}

fn keep_prefix(value: &str, keep: usize) -> String {
    let prefix: String = value.chars().take(keep).collect();
    format!("{prefix}…({} chars, masked)", value.chars().count())
}

pub fn secrets(body: &str) -> Vec<SecretHit> {
    struct Pattern {
        check: &'static str,
        title: &'static str,
        severity: Severity,
        re: Regex,
        keep: usize,
    }
    static PATTERNS: OnceLock<Vec<Pattern>> = OnceLock::new();
    let patterns = PATTERNS.get_or_init(|| {
        let p = |check, title, severity, re: &str, keep| Pattern {
            check,
            title,
            severity,
            re: Regex::new(re).expect("secret regex"),
            keep,
        };
        vec![
            p("secret-aws-key", "AWS access key ID in client-side code", Severity::High, r"AKIA[0-9A-Z]{16}", 4),
            p("secret-google-key", "Google API key in client-side code", Severity::High, r"AIza[0-9A-Za-z_\-]{35}", 4),
            p("secret-private-key", "Private key block in client-side code", Severity::High, r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----", 0),
            p("secret-slack-token", "Slack token in client-side code", Severity::High, r"xox[baprs]-[0-9A-Za-z\-]{10,}", 5),
            p(
                "secret-generic",
                "Credential-like assignment in client-side code",
                Severity::Medium,
                r#"(?i)(?:api[_-]?key|client[_-]?secret|secret[_-]?key|access[_-]?token)["']?\s*[:=]\s*["']([A-Za-z0-9_\-]{16,})["']"#,
                4,
            ),
        ]
    });
    let mut out = Vec::new();
    for pat in patterns {
        for m in pat.re.find_iter(body) {
            let matched = m.as_str();
            let excerpt = if pat.check == "secret-generic" {
                let value = matched.rsplit(['"', '\'']).nth(1).unwrap_or("");
                matched.replace(value, &keep_prefix(value, pat.keep))
            } else if pat.keep == 0 {
                matched.to_string()
            } else {
                keep_prefix(matched, pat.keep)
            };
            out.push(SecretHit { check: pat.check, title: pat.title, severity: pat.severity, excerpt });
            if out.len() >= 20 {
                return out;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_are_masked_and_typed() {
        let body = r#"const a = "AKIAABCDEFGHIJKLMNOP"; const cfg = { api_key: "abcd1234efgh5678ijkl" };"#;
        let hits = secrets(body);
        assert!(hits.iter().any(|h| h.check == "secret-aws-key" && h.severity == Severity::High));
        assert!(hits.iter().any(|h| h.check == "secret-generic"));
        for h in &hits {
            assert!(!h.excerpt.contains("IJKLMNOP") && !h.excerpt.contains("efgh5678"), "secret leaked: {}", h.excerpt);
        }
    }

    #[test]
    fn short_or_placeholder_values_are_not_flagged() {
        assert!(secrets(r#"api_key: "short""#).is_empty());
        assert!(secrets("nothing to see here").is_empty());
    }

    #[test]
    fn sourcemap_reference_is_found() {
        assert_eq!(sourcemap_ref("x;\n//# sourceMappingURL=main.js.map\n").as_deref(), Some("main.js.map"));
        assert!(sourcemap_is_real(r#"{"version":3,"sources":["a.ts"],"mappings":"AAAA"}"#));
        assert!(!sourcemap_is_real("<html>not a map</html>"));
    }

    #[test]
    fn stack_traces_are_recognised() {
        assert!(stack_trace("Error: boom\n    at Object.handler (/app/server.js:10:5)").is_some());
        assert!(stack_trace("plain page").is_none());
    }

    #[test]
    fn redirects_are_judged_by_host_not_prefix() {
        let base = reqwest::Url::parse("http://lab.test/redirect?to=x").unwrap();
        assert!(redirects_to_canary(&base, "//dc-canary.example.org/x"));
        assert!(redirects_to_canary(&base, "https://github.com.dc-canary.example.org/x"));
        assert!(redirects_to_canary(&base, "https://dc-canary.example.org/?https://github.com/a"));
        assert!(!redirects_to_canary(&base, "https://github.com/juice-shop"));
        assert!(!redirects_to_canary(&base, "https://dc-canary.example.org.evil.test/"));
    }

    #[test]
    fn parameter_names_are_classified() {
        assert!(is_redirect_param("next") && is_redirect_param("RETURNURL") && !is_redirect_param("q"));
        assert!(is_file_param("file"));
        assert!(!is_file_param("q"));
    }
}
