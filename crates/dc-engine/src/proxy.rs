use crate::net::Web;
use serde::Serialize;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

pub const MAX_RECORD: usize = 64 * 1024;
const MAX_BODY: usize = 512 * 1024;
const MAX_HEADERS: usize = 200;
const DROP_FORWARD: &[&str] = &["host", "connection", "proxy-connection", "keep-alive", "te", "trailer", "upgrade", "proxy-authorization", "proxy-authenticate", "transfer-encoding", "content-length", "accept-encoding"];
const REDACT: &[&str] = &["authorization", "cookie", "set-cookie", "proxy-authorization"];

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Exchange {
    pub id: usize,
    pub method: String,
    pub url: String,
    pub status: u16,
    pub note: String,
    pub request_headers: Vec<(String, String)>,
    pub request_body: String,
    pub response_headers: Vec<(String, String)>,
    pub response_body: String,
}

#[derive(Clone, Default)]
pub struct Recorder {
    entries: Arc<Mutex<Vec<Exchange>>>,
}

impl Recorder {
    pub fn all(&self) -> Vec<Exchange> {
        self.entries.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn get(&self, id: usize) -> Option<Exchange> {
        self.entries.lock().unwrap_or_else(|e| e.into_inner()).iter().find(|e| e.id == id).cloned()
    }

    fn push(&self, mut exchange: Exchange) {
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        exchange.id = entries.len() + 1;
        entries.push(exchange);
    }
}

fn cap(text: &str) -> String {
    text.chars().take(MAX_RECORD).collect()
}

fn redact(headers: &[(String, String)]) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(k, v)| if REDACT.contains(&k.to_ascii_lowercase().as_str()) { (k.clone(), "<redacted>".to_string()) } else { (k.clone(), v.clone()) })
        .collect()
}

fn record(recorder: &Recorder, method: &str, url: &str, status: u16, note: &str, request_headers: &[(String, String)], request_body: &str, response_headers: &[(String, String)], response_body: &str) {
    recorder.push(Exchange {
        id: 0,
        method: method.to_string(),
        url: url.to_string(),
        status,
        note: note.to_string(),
        request_headers: redact(request_headers),
        request_body: cap(request_body),
        response_headers: redact(response_headers),
        response_body: cap(response_body),
    });
}

pub async fn start(web: Web, recorder: Recorder) -> std::io::Result<(SocketAddr, JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else { return };
            let web = web.clone();
            let recorder = recorder.clone();
            tokio::spawn(async move {
                let _ = handle(stream, web, recorder).await;
            });
        }
    });
    Ok((addr, task))
}

async fn read_headers(reader: &mut BufReader<OwnedReadHalf>) -> std::io::Result<Vec<(String, String)>> {
    let mut headers = Vec::new();
    for _ in 0..MAX_HEADERS {
        let mut line = String::new();
        if reader.read_line(&mut line).await? == 0 {
            break;
        }
        let line = line.trim_end_matches(['\r', '\n']);
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    Ok(headers)
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
}

async fn respond(writer: &mut OwnedWriteHalf, status: u16, headers: &[(String, String)], body: &str) -> std::io::Result<()> {
    let reason = reqwest::StatusCode::from_u16(status).ok().and_then(|s| s.canonical_reason()).unwrap_or("");
    let mut out = format!("HTTP/1.1 {status} {reason}\r\n");
    for (k, v) in headers {
        if DROP_FORWARD.contains(&k.to_ascii_lowercase().as_str()) {
            continue;
        }
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str(&format!("Content-Length: {}\r\nConnection: close\r\n\r\n", body.len()));
    writer.write_all(out.as_bytes()).await?;
    writer.write_all(body.as_bytes()).await?;
    writer.shutdown().await
}

async fn handle(stream: TcpStream, web: Web, recorder: Recorder) -> std::io::Result<()> {
    let (read_half, mut writer) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).await? == 0 {
        return Ok(());
    }
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_ascii_uppercase();
    let target = parts.next().unwrap_or("").to_string();
    let headers = read_headers(&mut reader).await?;

    if method == "CONNECT" {
        return tunnel(reader, writer, &target, &web, &recorder).await;
    }

    let Ok(url) = reqwest::Url::parse(&target) else {
        record(&recorder, &method, &target, 400, "bad request: not an absolute URL", &headers, "", &[], "");
        return respond(&mut writer, 400, &[], "the proxy needs an absolute http:// URL").await;
    };
    let host = url.host_str().unwrap_or("").to_string();
    if url.scheme() != "http" {
        record(&recorder, &method, url.as_str(), 400, "refused: only http:// is forwarded; https goes through CONNECT", &headers, "", &[], "");
        return respond(&mut writer, 400, &[], "only http:// URLs are forwarded; https uses CONNECT").await;
    }
    if !web.scope().allows(&host) {
        record(&recorder, &method, url.as_str(), 403, "blocked: out of scope", &headers, "", &[], "");
        return respond(&mut writer, 403, &[], &format!("{host} is out of scope")).await;
    }

    let length = header(&headers, "content-length").and_then(|v| v.parse::<usize>().ok()).unwrap_or(0);
    if header(&headers, "transfer-encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked")) {
        record(&recorder, &method, url.as_str(), 501, "refused: chunked request bodies", &headers, "", &[], "");
        return respond(&mut writer, 501, &[], "chunked request bodies are not supported by this proxy").await;
    }
    if length > MAX_BODY {
        record(&recorder, &method, url.as_str(), 413, "refused: body too large", &headers, "", &[], "");
        return respond(&mut writer, 413, &[], "request body too large").await;
    }
    let mut body = vec![0u8; length];
    reader.read_exact(&mut body).await?;
    let body = String::from_utf8_lossy(&body).into_owned();

    let forward: Vec<(String, String)> = headers.iter().filter(|(k, _)| !DROP_FORWARD.contains(&k.to_ascii_lowercase().as_str())).cloned().collect();
    let mut header_refs: Vec<(&str, &str)> = forward.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    header_refs.push(("accept-encoding", "identity"));
    let content_type = header(&headers, "content-type").unwrap_or("application/octet-stream").to_string();
    let body_pair = if body.is_empty() { None } else { Some((content_type.as_str(), body.as_str())) };

    match web.request(&method, &url, &header_refs, body_pair).await {
        Ok(resp) => {
            record(&recorder, &method, url.as_str(), resp.status, "forwarded", &headers, &body, &resp.headers, &resp.body);
            respond(&mut writer, resp.status, &resp.headers, &resp.body).await
        }
        Err(e) => {
            let message = format!("upstream error: {e}");
            record(&recorder, &method, url.as_str(), 502, &message, &headers, &body, &[], "");
            respond(&mut writer, 502, &[], &message).await
        }
    }
}

async fn tunnel(reader: BufReader<OwnedReadHalf>, mut writer: OwnedWriteHalf, target: &str, web: &Web, recorder: &Recorder) -> std::io::Result<()> {
    let host = target.rsplit_once(':').map(|(h, _)| h.trim_matches(['[', ']'])).unwrap_or(target).to_string();
    if !web.scope().allows(&host) {
        record(recorder, "CONNECT", target, 403, "blocked: out of scope", &[], "", &[], "");
        return respond(&mut writer, 403, &[], &format!("{host} is out of scope")).await;
    }
    let upstream = match tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(target)).await {
        Ok(Ok(stream)) => stream,
        _ => {
            record(recorder, "CONNECT", target, 502, "tunnel: could not connect", &[], "", &[], "");
            return respond(&mut writer, 502, &[], "could not connect to the target").await;
        }
    };
    writer.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await?;
    record(recorder, "CONNECT", target, 200, "tunnel: contents are encrypted and not recorded", &[], "", &[], "");
    let leftover = reader.buffer().to_vec();
    let read_half = reader.into_inner();
    let mut client = read_half.reunite(writer).map_err(std::io::Error::other)?;
    let mut upstream = upstream;
    if !leftover.is_empty() {
        upstream.write_all(&leftover).await?;
    }
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use dc_scope::Scope;
    use std::time::Duration;

    async fn fixture() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else { return };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let request = String::from_utf8_lossy(&buf[..n]).to_string();
                    let body = if request.starts_with("POST") { "posted" } else { "hello from upstream" };
                    let reply = format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nSet-Cookie: session=abc\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                    let _ = stream.write_all(reply.as_bytes()).await;
                });
            }
        });
        addr
    }

    async fn send(proxy: SocketAddr, raw: &str) -> String {
        let mut stream = TcpStream::connect(proxy).await.unwrap();
        stream.write_all(raw.as_bytes()).await.unwrap();
        let mut out = String::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_string(&mut out)).await;
        out
    }

    #[tokio::test]
    async fn forwards_in_scope_requests_and_records_them_with_secrets_redacted() {
        let upstream = fixture().await;
        let web = Web::new(Scope::parse(&["127.0.0.1"]), 100, 4, Duration::from_secs(5)).unwrap();
        let recorder = Recorder::default();
        let (proxy, task) = start(web, recorder.clone()).await.unwrap();
        let reply = send(proxy, &format!("GET http://{upstream}/page HTTP/1.1\r\nHost: {upstream}\r\nAuthorization: Bearer secret-token\r\n\r\n")).await;
        assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
        assert!(reply.contains("hello from upstream"));
        let all = recorder.all();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].status, 200);
        assert_eq!(all[0].note, "forwarded");
        assert!(all[0].request_headers.iter().any(|(k, v)| k.eq_ignore_ascii_case("authorization") && v == "<redacted>"));
        assert!(all[0].response_headers.iter().any(|(k, v)| k.eq_ignore_ascii_case("set-cookie") && v == "<redacted>"));
        task.abort();
    }

    #[tokio::test]
    async fn out_of_scope_requests_are_refused_and_recorded() {
        let web = Web::new(Scope::parse(&["127.0.0.1"]), 100, 4, Duration::from_secs(5)).unwrap();
        let recorder = Recorder::default();
        let (proxy, task) = start(web, recorder.clone()).await.unwrap();
        let reply = send(proxy, "GET http://example.org/ HTTP/1.1\r\nHost: example.org\r\n\r\n").await;
        assert!(reply.starts_with("HTTP/1.1 403"), "{reply}");
        assert_eq!(recorder.all()[0].note, "blocked: out of scope");
        task.abort();
    }

    #[tokio::test]
    async fn connect_tunnels_are_recorded_without_contents() {
        let upstream = fixture().await;
        let web = Web::new(Scope::parse(&["127.0.0.1"]), 100, 4, Duration::from_secs(5)).unwrap();
        let recorder = Recorder::default();
        let (proxy, task) = start(web, recorder.clone()).await.unwrap();
        let mut stream = TcpStream::connect(proxy).await.unwrap();
        stream.write_all(format!("CONNECT {upstream} HTTP/1.1\r\nHost: {upstream}\r\n\r\n").as_bytes()).await.unwrap();
        let mut head = vec![0u8; 64];
        let n = stream.read(&mut head).await.unwrap();
        assert!(String::from_utf8_lossy(&head[..n]).starts_with("HTTP/1.1 200"));
        stream.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").await.unwrap();
        let mut rest = String::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_string(&mut rest)).await;
        assert!(rest.contains("hello from upstream"), "{rest}");
        assert!(recorder.all()[0].note.starts_with("tunnel"));
        task.abort();
    }
}
