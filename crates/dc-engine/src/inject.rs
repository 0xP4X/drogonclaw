use crate::checks;
use crate::model::{Endpoint, Evidence, Finding, Severity, around};
use crate::net::{NetError, Resp, Web};
use crate::nonce;
use futures_util::StreamExt;
use regex::Regex;
use reqwest::Url;
use std::collections::BTreeMap;
use std::sync::OnceLock;

const SQL_SIGNATURES: &[&str] = &[
    "SQLITE_ERROR",
    "SQLITE_CONSTRAINT",
    "SQLSTATE[",
    "You have an error in your SQL syntax",
    "SQL syntax",
    "SequelizeDatabaseError",
    "Unterminated quoted string",
    "unrecognized token",
    "near \"",
    "ORA-00933",
    "PG::SyntaxError",
    "syntax error at or near",
    "mysql_fetch",
];

const SQL_PAYLOADS: &[&str] = &["'", "\"", "1' AND '1'='2", "1)'"];

pub struct Injection {
    pub findings: Vec<Finding>,
    pub stopped: Option<String>,
}

fn token_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r##""token"\s*:\s*"[^"]+""##).expect("token regex"))
}

fn sql_error(body: &str) -> Option<(usize, usize)> {
    SQL_SIGNATURES.iter().find_map(|sig| body.find(sig).map(|pos| (pos, pos + sig.len())))
}

fn mask_tokens(text: &str) -> String {
    token_re().replace_all(text, "\"token\":\"<redacted>\"").into_owned()
}

fn form_body(values: &BTreeMap<String, String>) -> String {
    let mut u = Url::parse("http://localhost/").expect("static url");
    {
        let mut pairs = u.query_pairs_mut();
        for (k, v) in values {
            pairs.append_pair(k, v);
        }
    }
    u.query().unwrap_or("").to_string()
}

fn with_query(endpoint: &Url, values: &BTreeMap<String, String>) -> Url {
    let mut u = endpoint.clone();
    u.set_query(None);
    if !values.is_empty() {
        let mut pairs = u.query_pairs_mut();
        for (k, v) in values {
            pairs.append_pair(k, v);
        }
    }
    u
}

fn parse_endpoint(ep: &Endpoint) -> Result<Url, NetError> {
    Url::parse(&ep.url).map_err(|e| NetError::Transport(e.to_string()))
}

async fn send_with(web: &Web, ep: &Endpoint, values: &BTreeMap<String, String>) -> Result<Resp, NetError> {
    let url = parse_endpoint(ep)?;
    if ep.method == "POST" {
        let body = form_body(values);
        web.send("POST", &url, Some(("application/x-www-form-urlencoded", &body))).await
    } else {
        web.get(&with_query(&url, values)).await
    }
}

fn finding(agent: &str, url: &str, param: Option<&str>, check: &str, title: &str, severity: Severity, resp: &Resp, excerpt: String) -> Finding {
    Finding {
        check: check.into(),
        title: title.into(),
        severity,
        agent: agent.into(),
        url: url.into(),
        param: param.map(str::to_string),
        evidence: Evidence { request: resp.request.clone(), status: resp.status, excerpt },
    }
}

async fn test_param(web: &Web, agent: &str, ep: &Endpoint, param: &str, hints: &[String], out: &mut Vec<Finding>) -> Result<(), NetError> {
    let nonce = nonce();
    let mut values: BTreeMap<String, String> = ep.params.iter().map(|p| (p.clone(), "1".to_string())).collect();
    let baseline = send_with(web, ep, &values).await?;

    let marker = format!("dc{nonce}");
    let reflected = format!("{marker}\"<q>");
    values.insert(param.to_string(), reflected.clone());
    let echoed = send_with(web, ep, &values).await?;
    if let Some(pos) = echoed.body.find(&reflected) {
        if !baseline.body.contains(&marker) {
            out.push(finding(
                agent,
                &ep.url,
                Some(param),
                "reflected-unencoded",
                "Input is reflected without HTML encoding",
                Severity::Medium,
                &echoed,
                around(&echoed.body, pos, pos + reflected.len(), 80),
            ));
        }
    }

    let mut traced = false;
    for payload in SQL_PAYLOADS {
        values.insert(param.to_string(), (*payload).to_string());
        let resp = send_with(web, ep, &values).await?;
        if resp.status >= 500 && !traced {
            if let Some((start, end)) = checks::stack_trace(&resp.body) {
                if checks::stack_trace(&baseline.body).is_none() {
                    traced = true;
                    out.push(finding(
                        agent,
                        &ep.url,
                        Some(param),
                        "stack-trace-exposed",
                        "Error response exposes a stack trace",
                        Severity::Medium,
                        &resp,
                        around(&resp.body, start, end, 80),
                    ));
                }
            }
        }
        if let Some((start, end)) = sql_error(&resp.body) {
            if sql_error(&baseline.body).is_none() {
                out.push(finding(
                    agent,
                    &ep.url,
                    Some(param),
                    "sql-error",
                    "Malformed input causes a database error",
                    Severity::High,
                    &resp,
                    around(&resp.body, start, end, 80),
                ));
                break;
            }
        }
    }
    if checks::is_redirect_param(param) {
        for payload in checks::redirect_payloads(hints) {
            values.insert(param.to_string(), payload);
            let resp = send_with(web, ep, &values).await?;
            let location = resp.header("location").unwrap_or("").to_string();
            if (300..400).contains(&resp.status) && checks::redirects_to_canary(&resp.url, &location) {
                out.push(finding(
                    agent,
                    &ep.url,
                    Some(param),
                    "open-redirect",
                    "Redirect target is taken from user input",
                    Severity::Medium,
                    &resp,
                    format!("Location: {location}"),
                ));
                break;
            }
        }
    }

    if checks::is_file_param(param) {
        for payload in checks::TRAVERSAL_PAYLOADS {
            values.insert(param.to_string(), (*payload).to_string());
            let resp = send_with(web, ep, &values).await?;
            if let Some(pos) = resp.body.find(checks::PASSWD_MARKER) {
                if !baseline.body.contains(checks::PASSWD_MARKER) {
                    out.push(finding(
                        agent,
                        &ep.url,
                        Some(param),
                        "path-traversal",
                        "File path from user input reads a system file",
                        Severity::High,
                        &resp,
                        around(&resp.body, pos, pos + checks::PASSWD_MARKER.len(), 80),
                    ));
                    break;
                }
            }
        }
    }

    for (payload, expected) in checks::TEMPLATE_PAYLOADS {
        values.insert(param.to_string(), (*payload).to_string());
        let resp = send_with(web, ep, &values).await?;
        if let Some(pos) = resp.body.find(expected) {
            if !baseline.body.contains(expected) && !resp.body.contains(payload) {
                out.push(finding(
                    agent,
                    &ep.url,
                    Some(param),
                    "template-injection",
                    "Template expression in user input is evaluated on the server",
                    Severity::High,
                    &resp,
                    around(&resp.body, pos, pos + expected.len(), 80),
                ));
                break;
            }
        }
    }

    const BOOLEAN_FAMILIES: &[(&str, &str)] = &[
        ("1' OR '1'='1", "1' AND '1'='2"),
        ("' OR 'x'='x", "' AND 'x'='y"),
        ("1 OR 1=1", "1 AND 1=2"),
    ];
    for (true_payload, false_payload) in BOOLEAN_FAMILIES {
        values.insert(param.to_string(), (*true_payload).to_string());
        let truthy = send_with(web, ep, &values).await?;
        values.insert(param.to_string(), (*false_payload).to_string());
        let falsy = send_with(web, ep, &values).await?;
        let both_clean = sql_error(&truthy.body).is_none() && sql_error(&falsy.body).is_none();
        if both_clean && truthy.status == falsy.status && truthy.status == 200 && truthy.body.len() > falsy.body.len() + 64 && truthy.body != falsy.body {
            out.push(finding(
                agent,
                &ep.url,
                Some(param),
                "boolean-sqli",
                "Response changes with an always-true SQL condition (blind SQL injection)",
                Severity::High,
                &truthy,
                format!(
                    "always-true condition ({true_payload}) returned {} bytes; always-false ({false_payload}) returned {} bytes; false request: {}",
                    truthy.body.len(),
                    falsy.body.len(),
                    falsy.request
                ),
            ));
            break;
        }
    }
    Ok(())
}

async fn test_login(web: &Web, agent: &str, url: &Url, out: &mut Vec<Finding>) -> Result<(), NetError> {
    let error_probe = serde_json::json!({"email": "'", "password": "x"}).to_string();
    let errored = web.send("POST", url, Some(("application/json", &error_probe))).await?;
    if let Some((start, end)) = sql_error(&errored.body) {
        out.push(finding(
            agent,
            url.as_str(),
            Some("email"),
            "sql-error",
            "Malformed login input causes a database error",
            Severity::High,
            &errored,
            around(&errored.body, start, end, 80),
        ));
    }

    let control = serde_json::json!({"email": "nobody-dc@invalid.example", "password": "x"}).to_string();
    let control_resp = web.send("POST", url, Some(("application/json", &control))).await?;
    let issues_token = |r: &Resp| r.status == 200 && r.body.contains("\"authentication\"") && r.body.contains("\"token\"");

    let bypass = serde_json::json!({"email": "' OR 1=1--", "password": "x"}).to_string();
    let bypass_resp = web.send("POST", url, Some(("application/json", &bypass))).await?;
    if issues_token(&bypass_resp) && !issues_token(&control_resp) {
        let masked = mask_tokens(&bypass_resp.body);
        let head: String = masked.chars().take(220).collect();
        out.push(finding(
            agent,
            url.as_str(),
            Some("email"),
            "auth-bypass-sqli",
            "Login succeeded through SQL injection in the email field",
            Severity::High,
            &bypass_resp,
            checks::mask_emails(&head.replace(['\n', '\r'], " ")),
        ));
    }
    Ok(())
}

pub async fn test_endpoint(web: &Web, agent: &str, ep: &Endpoint, hints: &[String]) -> (Vec<Finding>, Option<String>) {
    let mut out = Vec::new();
    let result = async {
        for param in &ep.params {
            test_param(web, agent, ep, param, hints, &mut out).await?;
        }
        let url = parse_endpoint(ep)?;
        if url.path().to_ascii_lowercase().contains("login") {
            test_login(web, agent, &url, &mut out).await?;
        }
        Ok::<(), NetError>(())
    }
    .await;
    match result {
        Ok(()) => (out, None),
        Err(e) => (out, Some(e.to_string())),
    }
}

pub async fn run(web: &Web, agent: &str, endpoints: Vec<Endpoint>, concurrency: usize, hints: Vec<String>) -> Injection {
    let hints = std::sync::Arc::new(hints);
    let results: Vec<(Vec<Finding>, Option<String>)> = futures_util::stream::iter(endpoints)
        .map(|ep| {
            let w = web.clone();
            let name = agent.to_string();
            let h = std::sync::Arc::clone(&hints);
            async move { test_endpoint(&w, &name, &ep, &h).await }
        })
        .buffer_unordered(concurrency.max(1))
        .collect()
        .await;
    let mut findings = Vec::new();
    let mut stopped = None;
    for (f, s) in results {
        findings.extend(f);
        if s.is_some() {
            stopped = s;
        }
    }
    Injection { findings, stopped }
}
