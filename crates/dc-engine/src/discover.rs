use crate::model::{Endpoint, Evidence, Finding, Severity};
use crate::net::{NetError, Resp, Web};
use crate::{nonce, same_origin};
use futures_util::StreamExt;
use regex::Regex;
use reqwest::Url;
use std::collections::BTreeSet;
use std::sync::OnceLock;

pub const WORDLIST: &[&str] = &[
    "/robots.txt",
    "/sitemap.xml",
    "/.well-known/security.txt",
    "/.git/config",
    "/.env",
    "/.DS_Store",
    "/.htaccess",
    "/web.config",
    "/config.json",
    "/package.json",
    "/phpinfo.php",
    "/server-status",
    "/actuator/env",
    "/actuator/health",
    "/metrics",
    "/health",
    "/version",
    "/swagger.json",
    "/openapi.json",
    "/api-docs",
    "/graphql",
    "/admin",
    "/login",
    "/register",
    "/rest/admin",
    "/ftp/",
    "/encryptionkeys/",
    "/support/logs/",
    "/assets/",
    "/uploads/",
    "/backup/",
    "/static/",
    "/build/",
];

const LIVE_STATUSES: &[u16] = &[200, 201, 204, 301, 302, 307, 401, 403];

pub struct Discovery {
    pub findings: Vec<Finding>,
    pub seeds: Vec<Url>,
    pub endpoints: Vec<Endpoint>,
    pub stopped: Option<String>,
    pub errors: usize,
    pub error_notes: Vec<String>,
}

fn env_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?m)^[A-Z][A-Z0-9_]{2,}=").expect("env regex"))
}

fn sitemap_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"<loc>\s*([^<\s]+)\s*</loc>").expect("sitemap regex"))
}

fn signature(path: &str, resp: &Resp) -> Option<(&'static str, &'static str, Severity)> {
    if resp.status != 200 {
        return None;
    }
    let body = resp.body.as_str();
    match path {
        "/.git/config" if body.contains("[core]") => Some(("git-config-exposed", "Git repository configuration is exposed", Severity::High)),
        "/.env" if !body.contains("<html") && env_re().is_match(body) => Some(("env-file-exposed", "Environment file with variables is exposed", Severity::High)),
        "/actuator/env" if body.contains("propertySources") => Some(("actuator-env-exposed", "Spring actuator environment is exposed", Severity::High)),
        "/phpinfo.php" if body.contains("phpinfo()") || body.contains("PHP Version") => Some(("phpinfo-exposed", "phpinfo page is exposed", Severity::High)),
        "/server-status" if body.contains("Apache Server Status") => Some(("server-status-exposed", "Apache server-status is exposed", Severity::Medium)),
        "/metrics" if body.contains("# HELP") => Some(("metrics-exposed", "Metrics endpoint is exposed", Severity::Low)),
        "/swagger.json" | "/openapi.json" | "/api-docs" if body.contains("swagger") || body.contains("openapi") => {
            Some(("api-spec-exposed", "API specification is publicly readable", Severity::Low))
        }
        p if p.ends_with('/') && (body.contains("listing directory") || body.contains("Index of /")) => {
            Some(("directory-listing", "Directory listing is enabled", Severity::Medium))
        }
        _ => None,
    }
}

fn soft_404(resp: &Resp, baseline: Option<&Resp>) -> bool {
    match baseline {
        Some(b) if b.status == resp.status => {
            let diff = b.body.len().abs_diff(resp.body.len());
            diff * 20 <= b.body.len().max(1)
        }
        _ => false,
    }
}

fn excerpt_head(body: &str) -> String {
    body.chars().take(160).collect::<String>().replace(['\n', '\r'], " ")
}

fn robots_paths(body: &str, base: &Url) -> Vec<Url> {
    body.lines()
        .filter_map(|line| {
            let (key, value) = line.split_once(':')?;
            if !key.trim().eq_ignore_ascii_case("disallow") {
                return None;
            }
            let path = value.trim();
            if path.is_empty() || path == "/" || !path.starts_with('/') {
                return None;
            }
            base.join(path).ok()
        })
        .filter(|u| same_origin(base, u))
        .take(50)
        .collect()
}

fn sitemap_urls(body: &str, base: &Url) -> Vec<Url> {
    sitemap_re()
        .captures_iter(body)
        .filter_map(|c| Url::parse(c.get(1)?.as_str()).ok())
        .filter(|u| same_origin(base, u))
        .take(100)
        .collect()
}

pub async fn run(web: &Web, base: &Url, concurrency: usize) -> Discovery {
    let web = web.clone();
    let base = base.clone();
    let mut d = Discovery { findings: Vec::new(), seeds: Vec::new(), endpoints: Vec::new(), stopped: None, errors: 0, error_notes: Vec::new() };
    let probe_url = match base.join(&format!("/dc-probe-{}", nonce())) {
        Ok(u) => u,
        Err(_) => return d,
    };
    let baseline = match web.get(&probe_url).await {
        Ok(r) => Some(r),
        Err(NetError::BudgetExhausted) => {
            d.stopped = Some(NetError::BudgetExhausted.to_string());
            return d;
        }
        Err(_) => {
            d.errors += 1;
            None
        }
    };
    let jobs: Vec<(usize, Url)> = WORDLIST
        .iter()
        .enumerate()
        .filter_map(|(i, path)| base.join(path).ok().map(|u| (i, u)))
        .collect();
    let mut fetched: Vec<(usize, Url, Result<Resp, NetError>)> = Vec::with_capacity(jobs.len());
    let mut pending = futures_util::stream::iter(jobs)
        .map(|(i, url)| {
            let w = web.clone();
            async move {
                let result = w.get(&url).await;
                (i, url, result)
            }
        })
        .buffer_unordered(concurrency.max(1));
    while let Some(item) = pending.next().await {
        fetched.push(item);
    }
    fetched.sort_by_key(|(i, _, _)| *i);
    let mut seen_seeds: BTreeSet<String> = BTreeSet::new();
    for (i, url, result) in fetched {
        let path = WORDLIST[i];
        let resp = match result {
            Ok(r) => r,
            Err(NetError::BudgetExhausted) => {
                d.stopped = Some(NetError::BudgetExhausted.to_string());
                continue;
            }
            Err(e) => {
                d.errors += 1;
                if d.error_notes.len() < 5 {
                    d.error_notes.push(format!("{path}: {e}"));
                }
                continue;
            }
        };
        if let Some((check, title, severity)) = signature(path, &resp) {
            d.findings.push(Finding {
                check: check.into(),
                title: title.into(),
                severity,
                agent: "discover".into(),
                url: url.to_string(),
                param: None,
                evidence: Evidence { request: resp.request.clone(), status: resp.status, excerpt: excerpt_head(&resp.body) },
            });
        }
        if path == "/robots.txt" && resp.status == 200 {
            for u in robots_paths(&resp.body, &base) {
                if seen_seeds.insert(u.to_string()) {
                    d.seeds.push(u);
                }
            }
        }
        if path == "/sitemap.xml" && resp.status == 200 {
            for u in sitemap_urls(&resp.body, &base) {
                if seen_seeds.insert(u.to_string()) {
                    d.seeds.push(u);
                }
            }
        }
        if LIVE_STATUSES.contains(&resp.status) && !soft_404(&resp, baseline.as_ref()) {
            let mut bare = url.clone();
            bare.set_query(None);
            d.endpoints.push(Endpoint { method: "GET".into(), url: bare.to_string(), params: BTreeSet::new(), source: "wordlist".into() });
            if resp.status == 200 && resp.content_type().contains("html") && seen_seeds.insert(url.to_string()) {
                d.seeds.push(url.clone());
            }
        }
    }
    d
}
