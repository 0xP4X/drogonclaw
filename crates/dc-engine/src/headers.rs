use crate::model::{Evidence, Finding, Severity};
use crate::net::{NetError, Resp, Web};
use regex::Regex;
use reqwest::Url;
use std::sync::OnceLock;

fn version_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\d+\.\d+").expect("version regex"))
}

fn finding(check: &str, title: &str, severity: Severity, url: &Url, resp: &Resp, excerpt: String) -> Finding {
    Finding {
        check: check.into(),
        title: title.into(),
        severity,
        agent: "headers".into(),
        url: url.to_string(),
        param: None,
        evidence: Evidence { request: resp.request.clone(), status: resp.status, excerpt },
    }
}

pub fn audit(base: &Url, resp: &Resp) -> Vec<Finding> {
    let mut out = Vec::new();
    let csp = resp.header("content-security-policy");
    if base.scheme() == "https" && resp.header("strict-transport-security").is_none() {
        out.push(finding("hsts-missing", "Strict-Transport-Security header is missing", Severity::Medium, base, resp, "no strict-transport-security header".into()));
    }
    if csp.is_none() {
        out.push(finding("csp-missing", "Content-Security-Policy header is missing", Severity::Medium, base, resp, "no content-security-policy header".into()));
    }
    let frame_protected = resp.header("x-frame-options").is_some() || csp.is_some_and(|c| c.contains("frame-ancestors"));
    if !frame_protected {
        out.push(finding("clickjacking-protection-missing", "No frame protection (X-Frame-Options or CSP frame-ancestors)", Severity::Low, base, resp, "no x-frame-options and no frame-ancestors".into()));
    }
    if resp.header("x-content-type-options").map(|v| v.trim().to_ascii_lowercase()) != Some("nosniff".into()) {
        out.push(finding("nosniff-missing", "X-Content-Type-Options: nosniff is missing", Severity::Low, base, resp, "x-content-type-options is not nosniff".into()));
    }
    if let Some(server) = resp.header("server") {
        if version_re().is_match(server) {
            out.push(finding("server-version-disclosed", "Server header discloses a version", Severity::Info, base, resp, format!("Server: {server}")));
        }
    }
    if let Some(powered) = resp.header("x-powered-by") {
        out.push(finding("x-powered-by-disclosed", "X-Powered-By header discloses the framework", Severity::Info, base, resp, format!("X-Powered-By: {powered}")));
    }
    for cookie in resp.header_all("set-cookie") {
        let lower = cookie.to_ascii_lowercase();
        let name = cookie.split('=').next().unwrap_or("").trim().to_string();
        if !lower.contains("httponly") {
            out.push(finding("cookie-httponly-missing", "Cookie is readable from JavaScript (no HttpOnly)", Severity::Medium, base, resp, format!("cookie {name}")));
        }
        if !lower.contains("samesite") {
            out.push(finding("cookie-samesite-missing", "Cookie has no SameSite attribute", Severity::Low, base, resp, format!("cookie {name}")));
        }
        if base.scheme() == "https" && !lower.contains("secure") {
            out.push(finding("cookie-secure-missing", "Cookie is sent over HTTPS without the Secure flag", Severity::Low, base, resp, format!("cookie {name}")));
        }
    }
    out
}

pub const CANARY_ORIGIN: &str = "https://dc-canary.example.org";

pub async fn cors(web: &Web, base: &Url) -> Result<Vec<Finding>, NetError> {
    let resp = web.request("GET", base, &[("Origin", CANARY_ORIGIN)], None).await?;
    let acao = resp.header("access-control-allow-origin").map(str::to_string);
    let credentials = resp.header("access-control-allow-credentials").is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let excerpt = format!(
        "Origin: {CANARY_ORIGIN} -> Access-Control-Allow-Origin: {}, Access-Control-Allow-Credentials: {}",
        acao.as_deref().unwrap_or("(absent)"),
        if credentials { "true" } else { "absent" }
    );
    let mut out = Vec::new();
    match acao.as_deref() {
        Some(v) if v == CANARY_ORIGIN && credentials => out.push(finding(
            "cors-reflects-origin-with-credentials",
            "CORS reflects any origin and allows credentials",
            Severity::High,
            base,
            &resp,
            excerpt,
        )),
        Some(v) if v == CANARY_ORIGIN => out.push(finding("cors-reflects-origin", "CORS reflects any origin", Severity::Medium, base, &resp, excerpt)),
        Some("*") => out.push(finding("cors-wildcard", "CORS allows every origin (wildcard)", Severity::Low, base, &resp, excerpt)),
        _ => {}
    }
    Ok(out)
}

pub async fn trace(web: &Web, base: &Url) -> Result<Vec<Finding>, NetError> {
    let resp = web.request("TRACE", base, &[("X-Dc-Trace", "dc-trace-marker")], None).await?;
    if resp.status == 200 && resp.body.to_ascii_lowercase().contains("x-dc-trace") {
        return Ok(vec![finding("http-trace-enabled", "HTTP TRACE is enabled and echoes request headers", Severity::Medium, base, &resp, "TRACE echoed X-Dc-Trace".into())]);
    }
    Ok(Vec::new())
}

pub async fn check(web: &Web, base: &Url) -> Result<Vec<Finding>, NetError> {
    let resp = web.get(base).await?;
    let mut out = audit(base, &resp);
    out.extend(cors(web, base).await?);
    out.extend(trace(web, base).await?);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resp(headers: &[(&str, &str)]) -> Resp {
        Resp {
            status: 200,
            headers: headers.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
            body: String::new(),
            request: "GET / HTTP/1.1".into(),
            url: Url::parse("http://lab.test/").unwrap(),
        }
    }

    fn checks(findings: &[Finding]) -> Vec<String> {
        findings.iter().map(|f| f.check.clone()).collect()
    }

    #[test]
    fn bare_response_reports_missing_protections() {
        let base = Url::parse("http://lab.test/").unwrap();
        let found = checks(&audit(&base, &resp(&[])));
        assert!(found.contains(&"csp-missing".to_string()));
        assert!(found.contains(&"clickjacking-protection-missing".to_string()));
        assert!(found.contains(&"nosniff-missing".to_string()));
        assert!(!found.contains(&"hsts-missing".to_string()), "HSTS is only expected on https");
    }

    #[test]
    fn hardened_response_reports_nothing_about_protections() {
        let base = Url::parse("https://lab.test/").unwrap();
        let r = resp(&[
            ("Strict-Transport-Security", "max-age=31536000"),
            ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
            ("X-Content-Type-Options", "nosniff"),
            ("Set-Cookie", "sid=1; HttpOnly; SameSite=Lax; Secure"),
        ]);
        assert!(audit(&base, &r).is_empty());
    }

    #[test]
    fn cookies_without_flags_and_version_banners_are_reported() {
        let base = Url::parse("http://lab.test/").unwrap();
        let r = resp(&[("Server", "nginx/1.24.0"), ("X-Powered-By", "Express"), ("Set-Cookie", "session=abc; Path=/")]);
        let found = checks(&audit(&base, &r));
        assert!(found.contains(&"server-version-disclosed".to_string()));
        assert!(found.contains(&"x-powered-by-disclosed".to_string()));
        assert!(found.contains(&"cookie-httponly-missing".to_string()));
        assert!(found.contains(&"cookie-samesite-missing".to_string()));
    }
}
