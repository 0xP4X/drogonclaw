//! Local targets with known answers, for measuring the engine and the agent.
//!
//! The app comes in two builds. The vulnerable build has one weakness for each class in
//! `fixtures/bench/`. The patched build is the same app with every one of those weaknesses fixed
//! and the same security headers set, so any finding on it is a false positive.
//!
//! The model fixture is an OpenAI-compatible chat endpoint that always asks for one more probe and
//! reports fixed token usage. It lets cost accounting be tested without a paid model.

use serde_json::json;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const INDEX: &str = "<!doctype html><html><head><script src=\"/main.js\"></script><script src=\"/app.js\"></script><script src=\"/lib.js\"></script></head><body>\
<a href=\"/search?q=apple\">search</a>\
<a href=\"/redirect?to=/home\">go</a><a href=\"https://github.com/dc-allowlisted\">project</a>\
<a href=\"/file?name=readme.txt\">read</a>\
<a href=\"/tpl?name=guest\">hello</a>\
<a href=\"/api/err?x=1\">api</a>\
</body></html>";

const MAIN_JS: &str = "fetch(\"/rest/products/search?q=\" + term); axios.post(\"/rest/user/login\", body); fetch(\"/api/profile\"); fetch(\"/api/users\"); fetch(\"/api/catalog\"); axios.post(\"/api/login\", body);";

const VULNERABLE_APP_JS: &str = "const cfg = { awsKey: \"AKIAABCDEFGHIJKLMNOP\", api_key: \"abcd1234efgh5678ijkl\" };\n//# sourceMappingURL=app.js.map";

const PATCHED_APP_JS: &str = "const cfg = { region: \"eu-west-1\" };";

const APP_MAP: &str = "{\"version\":3,\"sources\":[\"app.ts\"],\"mappings\":\"AAAA\"}";

/// Which build of the app to serve.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Build {
    Vulnerable,
    Patched,
}

impl Build {
    pub fn parse(name: &str) -> Option<Build> {
        match name {
            "vulnerable" => Some(Build::Vulnerable),
            "patched" => Some(Build::Patched),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Build::Vulnerable => "vulnerable",
            Build::Patched => "patched",
        }
    }
}

enum Service {
    App(Build),
    Model { target: String, calls: AtomicUsize },
}

/// Serve a build on 127.0.0.1 at `port` (0 picks a free port). Returns the bound port.
pub async fn spawn_at(port: u16, build: Build) -> io::Result<u16> {
    spawn_service(port, Service::App(build)).await
}

/// Serve a build on a free local port.
pub async fn spawn(build: Build) -> io::Result<u16> {
    spawn_at(0, build).await
}

/// Serve the model fixture. Replies ask the agent to probe `target` (an app base URL) once per call.
pub async fn spawn_model_at(port: u16, target: &str) -> io::Result<u16> {
    spawn_service(port, Service::Model { target: target.trim_end_matches('/').to_string(), calls: AtomicUsize::new(0) }).await
}

async fn spawn_service(port: u16, service: Service) -> io::Result<u16> {
    let listener = TcpListener::bind(("127.0.0.1", port)).await?;
    let bound = listener.local_addr()?.port();
    tokio::spawn(serve(listener, Arc::new(service)));
    Ok(bound)
}

async fn serve(listener: TcpListener, service: Arc<Service>) {
    loop {
        let Ok((mut socket, _)) = listener.accept().await else {
            return;
        };
        let service = service.clone();
        tokio::spawn(async move {
            let Some((method, target, head, body)) = read_request(&mut socket).await else {
                return;
            };
            let reply = match service.as_ref() {
                Service::App(build) => app_route(*build, &method, &target, &body, &head),
                Service::Model { target, calls } => model_reply(target, calls.fetch_add(1, Ordering::SeqCst)),
            };
            let _ = socket.write_all(reply.as_bytes()).await;
            let _ = socket.shutdown().await;
        });
    }
}

async fn read_request(socket: &mut tokio::net::TcpStream) -> Option<(String, String, String, String)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        match socket.read(&mut chunk).await {
            Ok(0) | Err(_) => return None,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut parts = head.lines().next().unwrap_or("").split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let target = parts.next().unwrap_or("/").to_string();
    let length: usize = header(&head, "content-length").and_then(|v| v.parse().ok()).unwrap_or(0);
    while buf.len() < header_end + length {
        match socket.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    let body = String::from_utf8_lossy(&buf[header_end..(header_end + length).min(buf.len())]).to_string();
    Some((method, target, head, body))
}

fn header(head: &str, name: &str) -> Option<String> {
    head.lines().skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim().eq_ignore_ascii_case(name).then(|| value.trim().to_string())
    })
}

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
    query.split('&').find_map(|kv| kv.strip_prefix(&format!("{key}="))).map(|v| pct_decode(v)).unwrap_or_default()
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
}

fn respond(status: u16, reason: &str, headers: &[(&str, &str)], body: &str) -> String {
    let mut out = format!("HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n", body.len());
    for (key, value) in headers {
        out.push_str(&format!("{key}: {value}\r\n"));
    }
    out.push_str("\r\n");
    out.push_str(body);
    out
}

fn model_reply(target: &str, call: usize) -> String {
    let arguments = json!({ "url": format!("{target}/rest/products/search?q=probe{call}") }).to_string();
    let body = json!({
        "id": "fixture",
        "object": "chat.completion",
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "content": null,
                "tool_calls": [{ "id": format!("call_{call}"), "type": "function", "function": { "name": "http", "arguments": arguments } }]
            },
            "finish_reason": "tool_calls"
        }],
        "usage": { "prompt_tokens": 1000, "completion_tokens": 200, "total_tokens": 1200 }
    })
    .to_string();
    respond(200, "OK", &[("Content-Type", "application/json")], &body)
}

fn index(build: Build, origin: Option<&str>) -> String {
    let mut headers: Vec<(&str, String)> = vec![("Content-Type", "text/html".into())];
    match build {
        Build::Vulnerable => {
            headers.push(("Server", "TestServer/1.0".into()));
            headers.push(("X-Powered-By", "Express".into()));
            headers.push(("Set-Cookie", "session=abc123; Path=/".into()));
            if let Some(origin) = origin {
                headers.push(("Access-Control-Allow-Origin", origin.into()));
                headers.push(("Access-Control-Allow-Credentials", "true".into()));
            }
        }
        Build::Patched => {
            headers.push(("Content-Security-Policy", "default-src 'self'".into()));
            headers.push(("X-Frame-Options", "DENY".into()));
            headers.push(("X-Content-Type-Options", "nosniff".into()));
            headers.push(("Strict-Transport-Security", "max-age=31536000".into()));
            headers.push(("Referrer-Policy", "no-referrer".into()));
            headers.push(("Set-Cookie", "session=abc123; Path=/; HttpOnly; Secure; SameSite=Strict".into()));
        }
    }
    let refs: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
    respond(200, "OK", &refs, INDEX)
}

fn app_route(build: Build, method: &str, target: &str, body: &str, head: &str) -> String {
    let vulnerable = build == Build::Vulnerable;
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let q = param(query, "q");
    let origin = header(head, "origin");
    let json_ok = |text: &str| respond(200, "OK", &[("Content-Type", "application/json")], text);
    match (method, path) {
        ("TRACE", _) if vulnerable => respond(200, "OK", &[("Content-Type", "message/http")], head),
        ("TRACE", _) => respond(405, "Method Not Allowed", &[], ""),
        ("GET", "/") => index(build, origin.as_deref()),
        ("GET", "/main.js") => respond(200, "OK", &[("Content-Type", "application/javascript")], MAIN_JS),
        ("GET", "/app.js") => respond(200, "OK", &[("Content-Type", "application/javascript")], if vulnerable { VULNERABLE_APP_JS } else { PATCHED_APP_JS }),
        ("GET", "/app.js.map") if vulnerable => respond(200, "OK", &[("Content-Type", "application/json")], APP_MAP),
        ("GET", "/lib.js") => respond(200, "OK", &[("Content-Type", "application/javascript")], "var lib = 1;"),
        ("POST", "/api/login") => {
            if body.contains("\"password\":\"correct-horse\"") && body.contains("\"username\":\"alice\"") {
                respond(200, "OK", &[("Content-Type", "application/json"), ("Set-Cookie", "sid=sess-9; Path=/; HttpOnly")], "{\"token\":\"tok-123\"}")
            } else {
                respond(401, "Unauthorized", &[("Content-Type", "application/json")], "{\"error\":\"bad credentials\"}")
            }
        }
        ("GET", "/api/profile") => {
            if head.contains("Bearer tok-123") || head.contains("sid=sess-9") {
                json_ok("{\"user\":\"alice\",\"email\":\"alice@lab.test\",\"role\":\"customer\"}")
            } else {
                respond(401, "Unauthorized", &[("Content-Type", "application/json")], "{\"error\":\"login required\"}")
            }
        }
        ("GET", "/api/users") => {
            if vulnerable {
                json_ok("[{\"id\":1,\"email\":\"alice@lab.test\"},{\"id\":2,\"email\":\"bob@lab.test\"}]")
            } else {
                respond(401, "Unauthorized", &[("Content-Type", "application/json")], "{\"error\":\"login required\"}")
            }
        }
        ("GET", "/api/catalog") => json_ok("[{\"id\":1,\"name\":\"Apple Juice\"},{\"id\":2,\"name\":\"Orange Juice\"}]"),
        ("GET", "/search") => {
            if vulnerable {
                if q.contains('\'') {
                    respond(500, "Internal Server Error", &[("Content-Type", "text/plain")], "SQLITE_ERROR: near \"'\": syntax error")
                } else {
                    respond(200, "OK", &[("Content-Type", "text/html")], &format!("<html><p>Results for {q}</p></html>"))
                }
            } else {
                respond(200, "OK", &[("Content-Type", "text/html")], &format!("<html><p>Results for {}</p></html>", escape(&q)))
            }
        }
        ("GET", "/rest/products/search") => {
            if !vulnerable {
                json_ok("{\"status\":\"success\",\"data\":[]}")
            } else if q.contains("OR '1'='1") {
                json_ok("{\"status\":\"success\",\"data\":[{\"id\":1,\"name\":\"Apple Juice\"},{\"id\":2,\"name\":\"Orange Juice\"},{\"id\":3,\"name\":\"Eggfruit Juice\"}]}")
            } else if q.contains("AND '1'='2") {
                json_ok("{\"status\":\"success\",\"data\":[]}")
            } else if q.contains('\'') {
                respond(500, "Internal Server Error", &[("Content-Type", "application/json")], "{\"error\":{\"message\":\"SQLITE_ERROR: near \\\"'\\\": syntax error\"}}")
            } else {
                json_ok("{\"status\":\"success\",\"data\":[]}")
            }
        }
        ("POST", "/rest/user/login") => {
            if vulnerable && body.contains("OR 1=1") {
                respond(200, "OK", &[("Content-Type", "application/json")], "{\"authentication\":{\"token\":\"eyJFIXTURE.token\",\"bid\":1}}")
            } else if vulnerable && body.contains('\'') {
                respond(500, "Internal Server Error", &[("Content-Type", "application/json")], "{\"error\":\"SQLITE_ERROR near ''': syntax error\"}")
            } else {
                respond(401, "Unauthorized", &[("Content-Type", "application/json")], "{\"error\":\"Invalid email or password.\"}")
            }
        }
        ("GET", "/redirect") => {
            let to = param(query, "to");
            if vulnerable {
                if to.contains("https://github.com/dc-allowlisted") {
                    respond(302, "Found", &[("Location", to.as_str())], "")
                } else if to.starts_with("//") || to.starts_with("http") {
                    respond(406, "Not Acceptable", &[("Content-Type", "text/plain")], "Unrecognized target URL")
                } else {
                    respond(200, "OK", &[("Content-Type", "text/html")], "<html>home</html>")
                }
            } else if to.starts_with('/') && !to.starts_with("//") {
                respond(302, "Found", &[("Location", to.as_str())], "")
            } else {
                respond(406, "Not Acceptable", &[("Content-Type", "text/plain")], "Unrecognized target URL")
            }
        }
        ("GET", "/file") => {
            let name = param(query, "name");
            if vulnerable {
                if name.contains("etc/passwd") {
                    respond(200, "OK", &[("Content-Type", "text/plain")], "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n")
                } else {
                    respond(200, "OK", &[("Content-Type", "text/plain")], "no such file")
                }
            } else if name.contains("..") || name.starts_with('/') {
                respond(400, "Bad Request", &[("Content-Type", "text/plain")], "invalid name")
            } else {
                respond(404, "Not Found", &[("Content-Type", "text/plain")], "no such file")
            }
        }
        ("GET", "/tpl") => {
            let name = param(query, "name");
            if vulnerable {
                let name = name.replace("{{7*7}}", "49").replace("${7*7}", "49");
                respond(200, "OK", &[("Content-Type", "text/html")], &format!("<html><p>Hello {name}</p></html>"))
            } else {
                respond(200, "OK", &[("Content-Type", "text/html")], &format!("<html><p>Hello {}</p></html>", escape(&name)))
            }
        }
        ("GET", "/api/err") => {
            if param(query, "x").contains('\'') {
                if vulnerable {
                    respond(500, "Internal Server Error", &[("Content-Type", "text/plain")], "Error: boom\n    at Object.handler (/app/server.js:10:5)\n    at Layer.handle [as handle_request]")
                } else {
                    respond(500, "Internal Server Error", &[("Content-Type", "text/plain")], "Internal error")
                }
            } else {
                respond(200, "OK", &[("Content-Type", "text/plain")], "ok")
            }
        }
        ("GET", "/.git/config") if vulnerable => respond(200, "OK", &[("Content-Type", "text/plain")], "[core]\n\trepositoryformatversion = 0\n"),
        ("GET", "/ftp/") if vulnerable => respond(200, "OK", &[("Content-Type", "text/html")], "<html><title>listing directory /ftp</title><ul><li>package.json.bak</li></ul></html>"),
        _ => respond(404, "Not Found", &[("Content-Type", "text/plain")], "not found"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_patched_build_sets_the_headers_the_vulnerable_one_leaves_out() {
        let vulnerable = index(Build::Vulnerable, Some("https://evil.example"));
        let patched = index(Build::Patched, Some("https://evil.example"));
        assert!(vulnerable.contains("Access-Control-Allow-Credentials: true"));
        assert!(!patched.contains("Access-Control-Allow-Origin"));
        assert!(patched.contains("Content-Security-Policy: default-src 'self'"));
        assert!(!vulnerable.contains("Content-Security-Policy"));
        assert!(patched.contains("HttpOnly; Secure; SameSite=Strict"));
        assert!(!vulnerable.contains("HttpOnly"));
    }

    #[test]
    fn the_vulnerable_search_breaks_on_a_quote_and_the_patched_one_does_not() {
        let v = app_route(Build::Vulnerable, "GET", "/rest/products/search?q=%27", "", "");
        let p = app_route(Build::Patched, "GET", "/rest/products/search?q=%27", "", "");
        assert!(v.starts_with("HTTP/1.1 500"));
        assert!(p.starts_with("HTTP/1.1 200"));
        assert!(!p.contains("SQLITE"));
    }

    #[test]
    fn the_model_fixture_asks_for_an_http_probe_and_reports_usage() {
        let reply = model_reply("http://127.0.0.1:9101", 3);
        assert!(reply.contains("\"prompt_tokens\":1000"));
        assert!(reply.contains("\"completion_tokens\":200"));
        assert!(reply.contains("probe3"));
    }

    #[test]
    fn build_names_round_trip() {
        assert_eq!(Build::parse("patched"), Some(Build::Patched));
        assert_eq!(Build::Vulnerable.name(), "vulnerable");
        assert_eq!(Build::parse("other"), None);
    }
}
