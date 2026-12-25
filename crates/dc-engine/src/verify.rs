use crate::net::Web;
use reqwest::Url;
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim {
    pub check: String,
    pub request: String,
    pub status: u16,
    pub excerpt: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Reproduced,
    Changed { status: u16 },
    NotFound,
    Unverifiable(String),
    Error(String),
}

const HEADER_CHECKS: &[&str] = &["csp", "hsts", "clickjacking", "nosniff", "cors", "version", "cookie"];

fn normalize(text: &str) -> String {
    text.replace(['\n', '\r'], " ")
}

fn header_evidence_present(resp: &crate::net::Resp, excerpt: &str) -> bool {
    let Some((name, value)) = excerpt.split_once(": ") else {
        return false;
    };
    if name.contains(' ') {
        return false;
    }
    resp.headers.iter().any(|(k, v)| k.eq_ignore_ascii_case(name) && v.contains(value))
}

fn header_absent(resp: &crate::net::Resp, names: &[&str]) -> bool {
    names.iter().all(|n| resp.header(n).is_none())
}

async fn replay_header(web: &Web, base: &Url, claim: &Claim) -> Option<Verdict> {
    let target = claim.request.split_whitespace().nth(1).unwrap_or("/");
    let url = base.join(target).ok()?;
    let holds = |resp: &crate::net::Resp| match claim.check.as_str() {
        "csp-missing" => header_absent(resp, &["content-security-policy"]),
        "hsts-missing" => header_absent(resp, &["strict-transport-security"]),
        "nosniff-missing" => header_absent(resp, &["x-content-type-options"]),
        "clickjacking-protection-missing" => header_absent(resp, &["x-frame-options", "content-security-policy"]),
        "cors-wildcard" => resp.header("access-control-allow-origin") == Some("*"),
        _ => false,
    };
    const SUPPORTED: &[&str] = &["csp-missing", "hsts-missing", "nosniff-missing", "clickjacking-protection-missing", "cors-wildcard"];
    if !SUPPORTED.contains(&claim.check.as_str()) {
        return None;
    }
    Some(match web.get(&url).await {
        Err(e) => Verdict::Error(e.to_string()),
        Ok(resp) if holds(&resp) => Verdict::Reproduced,
        Ok(_) => Verdict::NotFound,
    })
}

async fn replay_port(web: &Web, claim: &Claim) -> Option<Verdict> {
    let target = claim.request.strip_prefix("TCP connect ")?.trim();
    let (host, port) = target.rsplit_once(':')?;
    let port: u16 = port.parse().ok()?;
    if !web.scope().allows(host) {
        return Some(Verdict::Unverifiable(format!("{host} is out of scope")));
    }
    let open = tokio::time::timeout(Duration::from_secs(3), tokio::net::TcpStream::connect((host, port))).await;
    Some(if matches!(open, Ok(Ok(_))) { Verdict::Reproduced } else { Verdict::NotFound })
}

pub async fn replay(web: &Web, base: &Url, claim: &Claim) -> Verdict {
    if let Some(v) = replay_port(web, claim).await {
        return v;
    }
    if HEADER_CHECKS.contains(&crate::dedup::family(&claim.check)) {
        return match replay_header(web, base, claim).await {
            Some(v) => v,
            None => Verdict::Unverifiable("this header finding is not re-checked yet; rerun the headers check".into()),
        };
    }
    if claim.check == "boolean-sqli" {
        return Verdict::Unverifiable("the evidence compares two requests, so one replay cannot show it; rerun the inject check".into());
    }
    if claim.excerpt.contains("<email>") || claim.excerpt.contains("masked)") || claim.excerpt.contains('…') {
        return Verdict::Unverifiable("the excerpt is masked (email or secret), so its text cannot be matched".into());
    }
    let mut parts = claim.request.split_whitespace();
    let (Some(method), Some(target)) = (parts.next(), parts.next()) else {
        return Verdict::Unverifiable("the stored request line cannot be read".into());
    };
    if !method.eq_ignore_ascii_case("GET") {
        return Verdict::Unverifiable(format!("{method} bodies are not stored, so the request cannot be sent again"));
    }
    let url = match base.join(target) {
        Ok(u) => u,
        Err(e) => return Verdict::Error(format!("bad stored path {target:?}: {e}")),
    };
    match web.get(&url).await {
        Err(e) => Verdict::Error(e.to_string()),
        Ok(resp) if resp.status != claim.status => Verdict::Changed { status: resp.status },
        Ok(resp) if header_evidence_present(&resp, &claim.excerpt) => Verdict::Reproduced,
        Ok(resp) if normalize(&resp.body).contains(&claim.excerpt) => Verdict::Reproduced,
        Ok(_) => Verdict::NotFound,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::Web;
    use dc_scope::Scope;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn server(body: &'static str, status: &'static str) -> Url {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else { return };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    let reply = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                    let _ = stream.write_all(reply.as_bytes()).await;
                });
            }
        });
        Url::parse(&format!("http://127.0.0.1:{port}/")).unwrap()
    }

    fn web() -> Web {
        Web::new(Scope::parse(&["127.0.0.1"]), 50, 4, Duration::from_secs(5)).unwrap()
    }

    #[tokio::test]
    async fn a_header_excerpt_is_checked_against_the_response_headers() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else { return };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    let _ = stream.write_all(b"HTTP/1.1 302 Found\r\nLocation: https://dc-canary.example.org/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                });
            }
        });
        let base = Url::parse(&format!("http://127.0.0.1:{port}/")).unwrap();
        let mut c = claim("GET /redirect?to=x HTTP/1.1", 302, "Location: https://dc-canary.example.org/");
        c.check = "open-redirect".into();
        assert_eq!(replay(&web(), &base, &c).await, Verdict::Reproduced);
    }

    #[tokio::test]
    async fn boolean_checks_compare_two_requests_and_are_not_replayed_as_one() {
        let base = server("ok", "200 OK").await;
        let mut c = claim("GET /rest/products/search?q=%27+OR+%27x%27%3D%27x HTTP/1.1", 200, "always-true condition returned 16563 bytes");
        c.check = "boolean-sqli".into();
        assert!(matches!(replay(&web(), &base, &c).await, Verdict::Unverifiable(_)));
    }

    #[tokio::test]
    async fn same_status_without_the_evidence_text_is_not_found() {
        let base = server("all good", "200 OK").await;
        assert_eq!(replay(&web(), &base, &claim("GET /x HTTP/1.1", 200, "SQLITE_ERROR")).await, Verdict::NotFound);
    }

    fn claim(request: &str, status: u16, excerpt: &str) -> Claim {
        Claim { check: "sql-error".into(), request: request.into(), status, excerpt: excerpt.into() }
    }

    #[tokio::test]
    async fn a_finding_that_still_appears_is_reproduced() {
        let base = server("x SQLITE_ERROR near the query y", "500 Internal Server Error").await;
        let v = replay(&web(), &base, &claim("GET /rest/search?q=%27 HTTP/1.1", 500, "SQLITE_ERROR near the query")).await;
        assert_eq!(v, Verdict::Reproduced);
    }

    #[tokio::test]
    async fn a_finding_whose_evidence_has_gone_is_reported_as_changed() {
        let base = server("all good", "200 OK").await;
        let v = replay(&web(), &base, &claim("GET /rest/search?q=%27 HTTP/1.1", 500, "SQLITE_ERROR")).await;
        assert_eq!(v, Verdict::Changed { status: 200 });
    }

    #[tokio::test]
    async fn posts_masked_excerpts_and_header_checks_are_not_guessed() {
        let base = server("ok", "200 OK").await;
        assert!(matches!(replay(&web(), &base, &claim("POST /login HTTP/1.1", 200, "token")).await, Verdict::Unverifiable(_)));
        assert!(matches!(replay(&web(), &base, &claim("GET / HTTP/1.1", 200, "contact <email> here")).await, Verdict::Unverifiable(_)));
        let mut header = claim("GET / HTTP/1.1", 200, "Content-Security-Policy");
        header.check = "x-powered-by".into();
        assert!(matches!(replay(&web(), &base, &header).await, Verdict::Unverifiable(_)));
        header.check = "csp-missing".into();
        assert_eq!(replay(&web(), &base, &header).await, Verdict::Reproduced, "the server sends no CSP header, so the gap is still there");
    }
}
