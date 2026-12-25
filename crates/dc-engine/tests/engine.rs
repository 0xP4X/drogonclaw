use dc_engine::{AuthSetup, Config, LoginConfig, RunReport, Severity, run};
use dc_scope::Scope;
use reqwest::Url;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const INDEX: &str = "<!doctype html><html><head><script src=\"/main.js\"></script><script src=\"/app.js\"></script><script src=\"/lib.js\"></script></head><body>\
<a href=\"/search?q=apple\">search</a>\
<a href=\"/redirect?to=/home\">go</a><a href=\"https://github.com/dc-allowlisted\">project</a>\
<a href=\"/file?name=readme.txt\">read</a>\
<a href=\"/tpl?name=guest\">hello</a>\
<a href=\"/api/err?x=1\">api</a>\
<form method=\"post\" action=\"/feedback\"><input name=\"comment\"></form></body></html>";

const MAIN_JS: &str = "fetch(\"/rest/products/search?q=\" + term); axios.post(\"/rest/user/login\", body); fetch(\"/api/profile\"); fetch(\"/api/users\"); fetch(\"/api/catalog\"); axios.post(\"/api/login\", body);";

const APP_JS: &str = "const cfg = { awsKey: \"AKIAABCDEFGHIJKLMNOP\", api_key: \"abcd1234efgh5678ijkl\" };\n//# sourceMappingURL=app.js.map";

const APP_MAP: &str = "{\"version\":3,\"sources\":[\"app.ts\"],\"mappings\":\"AAAA\"}";

fn pct_decode(input: &str) -> String {
    let bytes = input.replace('+', " ").into_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(v) = u8::from_str_radix(std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("zz"), 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn param(query: &str, key: &str) -> String {
    query
        .split('&')
        .find_map(|kv| kv.strip_prefix(&format!("{key}=")).map(str::to_string))
        .map(|v| pct_decode(&v))
        .unwrap_or_default()
}

fn respond(status: u16, reason: &str, headers: &[(&str, &str)], body: &str) -> String {
    let mut out = format!("HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n", body.len());
    for (k, v) in headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str("\r\n");
    out.push_str(body);
    out
}

fn route(method: &str, target: &str, body: &str, head: &str) -> String {
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target, ""),
    };
    let q = param(query, "q");
    let origin = head
        .lines()
        .find_map(|l| l.strip_prefix("Origin: ").or_else(|| l.strip_prefix("origin: ")))
        .map(str::to_string);
    match (method, path) {
        ("TRACE", _) => respond(200, "OK", &[("Content-Type", "message/http")], head),
        ("GET", "/") => {
            let mut headers = vec![("Content-Type", "text/html"), ("Server", "TestServer/1.0"), ("Set-Cookie", "session=abc123; Path=/")];
            let acao;
            if let Some(o) = origin.as_ref() {
                acao = o.clone();
                headers.push(("Access-Control-Allow-Origin", acao.as_str()));
                headers.push(("Access-Control-Allow-Credentials", "true"));
            }
            respond(200, "OK", &headers, INDEX)
        }
        ("GET", "/main.js") => respond(200, "OK", &[("Content-Type", "application/javascript")], MAIN_JS),
        ("GET", "/app.js") => respond(200, "OK", &[("Content-Type", "application/javascript")], APP_JS),
        ("POST", "/api/login") => {
            if body.contains("\"password\":\"correct-horse\"") && body.contains("\"username\":\"alice\"") {
                respond(200, "OK", &[("Content-Type", "application/json"), ("Set-Cookie", "sid=sess-9; Path=/; HttpOnly")], "{\"token\":\"tok-123\"}")
            } else {
                respond(401, "Unauthorized", &[("Content-Type", "application/json")], "{\"error\":\"bad credentials\"}")
            }
        }
        ("GET", "/api/profile") => {
            if head.contains("Bearer tok-123") || head.contains("sid=sess-9") {
                respond(200, "OK", &[("Content-Type", "application/json")], "{\"user\":\"alice\",\"email\":\"alice@lab.test\",\"role\":\"customer\"}")
            } else {
                respond(401, "Unauthorized", &[("Content-Type", "application/json")], "{\"error\":\"login required\"}")
            }
        }
        ("GET", "/api/users") => respond(200, "OK", &[("Content-Type", "application/json")], "[{\"id\":1,\"email\":\"alice@lab.test\"},{\"id\":2,\"email\":\"bob@lab.test\"}]"),
        ("GET", "/api/catalog") => respond(200, "OK", &[("Content-Type", "application/json")], "[{\"id\":1,\"name\":\"Apple Juice\"},{\"id\":2,\"name\":\"Orange Juice\"}]"),
        ("GET", "/lib.js") => respond(200, "OK", &[("Content-Type", "application/javascript")], "var lib = 1;"),
        ("GET", "/lib.js.map") => respond(200, "OK", &[("Content-Type", "application/json")], APP_MAP),
        ("GET", "/app.js.map") => respond(200, "OK", &[("Content-Type", "application/json")], APP_MAP),
        ("GET", "/search") => {
            if q.contains('\'') {
                respond(500, "Internal Server Error", &[("Content-Type", "text/plain")], "SQLITE_ERROR: near \"'\": syntax error")
            } else {
                respond(200, "OK", &[("Content-Type", "text/html")], &format!("<html><p>Results for {q}</p></html>"))
            }
        }
        ("GET", "/rest/products/search") => {
            if q.contains("OR '1'='1") {
                respond(200, "OK", &[("Content-Type", "application/json")], "{\"status\":\"success\",\"data\":[{\"id\":1,\"name\":\"Apple Juice\"},{\"id\":2,\"name\":\"Orange Juice\"},{\"id\":3,\"name\":\"Eggfruit Juice\"}]}")
            } else if q.contains("AND '1'='2") {
                respond(200, "OK", &[("Content-Type", "application/json")], "{\"status\":\"success\",\"data\":[]}")
            } else if q.contains('\'') {
                respond(500, "Internal Server Error", &[("Content-Type", "application/json")], "{\"error\":{\"message\":\"SQLITE_ERROR: near \\\"'\\\": syntax error\"}}")
            } else {
                respond(200, "OK", &[("Content-Type", "application/json")], "{\"status\":\"success\",\"data\":[]}")
            }
        }
        ("POST", "/rest/user/login") => {
            if body.contains("OR 1=1") {
                respond(200, "OK", &[("Content-Type", "application/json")], &format!("{{\"authentication\":{{\"token\":\"eyJSECRET{}\",\"bid\":1}}}}", "x".repeat(400)))
            } else if body.contains('\'') {
                respond(500, "Internal Server Error", &[("Content-Type", "application/json")], "{\"error\":\"SQLITE_ERROR near ''': syntax error\"}")
            } else {
                respond(401, "Unauthorized", &[("Content-Type", "application/json")], "{\"error\":\"Invalid email or password.\"}")
            }
        }
        ("GET", "/redirect") => {
            let to = param(query, "to");
            if to.contains("https://github.com/dc-allowlisted") {
                respond(302, "Found", &[("Location", to.as_str())], "")
            } else if to.starts_with("//") || to.starts_with("http") {
                respond(406, "Not Acceptable", &[("Content-Type", "text/plain")], "Unrecognized target URL")
            } else {
                respond(200, "OK", &[("Content-Type", "text/html")], "<html>home</html>")
            }
        }
        ("GET", "/file") => {
            let name = param(query, "name");
            if name.contains("etc/passwd") {
                respond(200, "OK", &[("Content-Type", "text/plain")], "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n")
            } else {
                respond(200, "OK", &[("Content-Type", "text/plain")], "no such file")
            }
        }
        ("GET", "/tpl") => {
            let name = param(query, "name").replace("{{7*7}}", "49").replace("${7*7}", "49");
            respond(200, "OK", &[("Content-Type", "text/html")], &format!("<html><p>Hello {name}</p></html>"))
        }
        ("GET", "/api/err") => {
            if param(query, "x").contains('\'') {
                respond(500, "Internal Server Error", &[("Content-Type", "text/plain")], "Error: boom\n    at Object.handler (/app/server.js:10:5)\n    at Layer.handle [as handle_request]")
            } else {
                respond(200, "OK", &[("Content-Type", "text/plain")], "ok")
            }
        }
        ("GET", "/.git/config") => respond(200, "OK", &[("Content-Type", "text/plain")], "[core]\n\trepositoryformatversion = 0\n"),
        ("GET", "/ftp/") => respond(200, "OK", &[("Content-Type", "text/html")], "<html><title>listing directory /ftp</title><ul><li>package.json.bak</li></ul></html>"),
        _ => respond(200, "OK", &[("Content-Type", "text/html")], INDEX),
    }
}

async fn serve(listener: TcpListener) {
    loop {
        let Ok((mut socket, _)) = listener.accept().await else {
            return;
        };
        tokio::spawn(async move {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            let header_end = loop {
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                match socket.read(&mut chunk).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                }
            };
            let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
            let mut lines = head.lines();
            let request_line = lines.next().unwrap_or("").to_string();
            let mut parts = request_line.split_whitespace();
            let method = parts.next().unwrap_or("GET").to_string();
            let target = parts.next().unwrap_or("/").to_string();
            let content_length: usize = head
                .lines()
                .filter_map(|l| l.split_once(':'))
                .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                .and_then(|(_, v)| v.trim().parse().ok())
                .unwrap_or(0);
            while buf.len() < header_end + content_length {
                match socket.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                }
            }
            let body = String::from_utf8_lossy(&buf[header_end..(header_end + content_length).min(buf.len())]).to_string();
            let reply = route(&method, &target, &body, &head);
            let _ = socket.write_all(reply.as_bytes()).await;
            let _ = socket.shutdown().await;
        });
    }
}

async fn fixture() -> (Url, u16) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind fixture");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(serve(listener));
    (Url::parse(&format!("http://127.0.0.1:{port}/")).expect("url"), port)
}

fn config(target: Url, port: u16, max_requests: u64) -> Config {
    Config {
        target,
        scope: Scope::parse(&["127.0.0.1"]),
        scope_summary: "127.0.0.1".into(),
        ports: vec![port],
        max_requests,
        concurrency: 8,
        per_host: 4,
        timeout: Duration::from_secs(5),
        max_pages: 50,
        max_depth: 3,
        inject_agents: 2,
        auth: AuthSetup::default(),
    }
}

fn login(port: u16, password: &str) -> LoginConfig {
    LoginConfig {
        url: Url::parse(&format!("http://127.0.0.1:{port}/api/login")).expect("login url"),
        json: true,
        user_field: "username".into(),
        pass_field: "password".into(),
        username: "alice".into(),
        password: password.into(),
        token_pointer: "/token".into(),
    }
}

fn access_confirmed(report: &RunReport) -> usize {
    let status = report.agents.iter().find(|a| a.name == "access").map(|a| a.status.clone()).unwrap_or_default();
    status
        .split_whitespace()
        .collect::<Vec<_>>()
        .windows(2)
        .find(|w| w[1] == "authenticated-only")
        .and_then(|w| w[0].parse().ok())
        .unwrap_or(0)
}

fn has(report: &RunReport, check: &str) -> bool {
    report.findings.iter().any(|f| f.check == check)
}

#[tokio::test]
async fn full_run_finds_verified_issues_and_only_those() {
    let (target, port) = fixture().await;
    let report = run(config(target, port, 3000), None).await.expect("run");

    assert!(has(&report, "open-port"));
    assert!(has(&report, "git-config-exposed"));
    assert!(has(&report, "directory-listing"));
    assert!(has(&report, "csp-missing"));
    assert!(has(&report, "cookie-httponly-missing"));
    assert!(has(&report, "server-version-disclosed"));
    assert!(has(&report, "sql-error"));
    assert!(has(&report, "boolean-sqli"));
    assert!(has(&report, "auth-bypass-sqli"));
    assert!(has(&report, "reflected-unencoded"));
    assert!(report.findings.iter().any(|f| f.check == "open-redirect" && f.url.ends_with("/redirect")), "allowlist bypass found from the app's own destination");
    assert!(has(&report, "path-traversal"), "file param reads /etc/passwd");
    assert!(has(&report, "template-injection"), "name param evaluates {{7*7}}");
    assert!(has(&report, "stack-trace-exposed"));
    assert!(has(&report, "secret-aws-key"));
    assert!(has(&report, "secret-generic"));
    assert!(has(&report, "sourcemap-exposed"));
    assert!(report.findings.iter().any(|f| f.check == "sourcemap-exposed" && f.url.ends_with("/lib.js.map")), "conventional .map path must be probed");
    assert!(has(&report, "cors-reflects-origin-with-credentials"));
    assert!(has(&report, "http-trace-enabled"));

    let bypass = report.findings.iter().find(|f| f.check == "auth-bypass-sqli").expect("bypass");
    assert_eq!(bypass.severity, Severity::High);
    assert!(!bypass.evidence.excerpt.contains("eyJSECRET"), "token must be masked");

    let aws = report.findings.iter().find(|f| f.check == "secret-aws-key").expect("aws");
    assert!(!aws.evidence.excerpt.contains("IJKLMNOP"), "secret must be masked: {}", aws.evidence.excerpt);

    assert!(!has(&report, "env-file-exposed"), "no .env in the fixture");
    assert!(!report.endpoints.iter().any(|e| e.url.ends_with("/admin")), "soft-404 fallback must not create endpoints");
    assert!(report.endpoints.iter().any(|e| e.url.ends_with("/rest/user/login")));
    assert!(report.endpoints.iter().any(|e| e.url.ends_with("/search") && e.params.contains("q")));

    let names: Vec<&str> = report.agents.iter().map(|a| a.name.as_str()).collect();
    for expected in ["ports", "headers", "discover", "crawl"] {
        assert!(names.contains(&expected), "missing agent {expected}: {names:?}");
    }
    assert!(names.iter().any(|n| n.starts_with("inject-")));
    assert!(report.requests > 0 && report.requests <= 3000);
    assert_eq!(report.open_ports, vec![port]);
}

#[tokio::test]
async fn out_of_scope_target_is_refused_before_any_request() {
    let target = Url::parse("http://192.0.2.10:8080/").unwrap();
    let cfg = Config { scope: Scope::parse(&["lab.test"]), scope_summary: "lab.test".into(), ..config(target, 8080, 10) };
    let err = run(cfg, None).await.unwrap_err();
    assert!(err.contains("out of scope"), "{err}");
}

#[tokio::test]
async fn request_budget_is_a_hard_cap() {
    let (target, port) = fixture().await;
    let report = run(config(target, port, 5), None).await.expect("run");
    assert!(report.requests <= 5, "requests {} exceeded budget", report.requests);
    assert!(report.agents.iter().any(|a| a.status.contains("stopped") || a.status.contains("budget")), "{:?}", report.agents);
}

#[tokio::test]
async fn events_stream_reports_phases_agents_and_findings() {
    let (target, port) = fixture().await;
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let handle = tokio::spawn(async move { run(config(target, port, 3000), Some(tx)).await });
    let mut phases = Vec::new();
    let mut started = 0;
    let mut finished = 0;
    let mut findings = 0;
    while let Some(event) = rx.recv().await {
        match event {
            dc_engine::Event::Phase { name } => phases.push(name),
            dc_engine::Event::AgentStarted { .. } => started += 1,
            dc_engine::Event::AgentFinished { .. } => finished += 1,
            dc_engine::Event::Finding { .. } => findings += 1,
        }
    }
    handle.await.unwrap().expect("run");
    assert_eq!(phases, vec!["recon", "crawl", "inject"]);
    assert_eq!(started, finished);
    assert!(findings > 0);
}

#[tokio::test]
async fn authenticated_scan_logs_in_and_finds_broken_access_control() {
    let (target, port) = fixture().await;
    let mut cfg = config(target, port, 3000);
    cfg.auth = AuthSetup { login: Some(login(port, "correct-horse")), headers: vec![], cookies: vec![] };
    let report = run(cfg, None).await.expect("authenticated run");

    let auth_agent = report.agents.iter().find(|a| a.name == "auth").expect("auth agent");
    assert!(auth_agent.status.starts_with("ok: "), "{}", auth_agent.status);
    assert!(report.auth.contains("bearer token"), "{}", report.auth);
    assert!(report.auth.contains("cookie"), "{}", report.auth);
    assert!(access_confirmed(&report) >= 1, "profile must be confirmed authenticated-only");

    let users = report.findings.iter().find(|f| f.check == "anonymous-access" && f.url.ends_with("/api/users")).expect("users exposed without auth");
    assert_eq!(users.severity, Severity::Medium);
    assert!(!users.evidence.excerpt.contains("alice@lab.test"), "emails must be masked: {}", users.evidence.excerpt);
    assert!(report.findings.iter().any(|f| f.check == "anonymous-access" && f.url.ends_with("/api/catalog") && f.severity == Severity::Info));
    assert!(!report.findings.iter().any(|f| f.url.ends_with("/api/profile") && f.check == "anonymous-access"), "profile needs auth");

    let serialized = serde_json::to_string(&report).expect("serialize");
    for secret in ["correct-horse", "tok-123", "sess-9", "alice@lab.test", "bob@lab.test"] {
        assert!(!serialized.contains(secret), "{secret} leaked into the report");
    }
}

#[tokio::test]
async fn failed_login_stops_the_run_before_any_scanning() {
    let (target, port) = fixture().await;
    let mut cfg = config(target, port, 3000);
    cfg.auth = AuthSetup { login: Some(login(port, "wrong-password")), headers: vec![], cookies: vec![] };
    let err = run(cfg, None).await.unwrap_err();
    assert!(err.contains("login failed: HTTP 401"), "{err}");
}

#[tokio::test]
async fn manual_session_cookie_is_used_for_every_request() {
    let (target, port) = fixture().await;
    let mut cfg = config(target, port, 3000);
    cfg.auth = AuthSetup { login: None, headers: vec![], cookies: vec![("sid".into(), "sess-9".into())] };
    let report = run(cfg, None).await.expect("cookie run");
    assert!(report.auth.contains("cookie"), "{}", report.auth);
    assert!(access_confirmed(&report) >= 1);
    assert!(report.findings.iter().any(|f| f.check == "anonymous-access" && f.url.ends_with("/api/users")));
}

#[tokio::test]
async fn unauthenticated_run_reports_no_credentials() {
    let (target, port) = fixture().await;
    let report = run(config(target, port, 3000), None).await.expect("run");
    assert_eq!(report.auth, "no credentials");
    assert!(!report.agents.iter().any(|a| a.name == "access" || a.name == "auth"));
}
