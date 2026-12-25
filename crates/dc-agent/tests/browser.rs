use dc_agent::{AgentConfig, AgentEvent, ApproveAll, ScriptedModel, run};
use dc_scope::Scope;
use dc_engine::net::Web;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const PAGE: &str = "<html><head><title>JS page</title></head><body><div id=\"out\">static</div><script>document.getElementById('out').innerHTML += '<b>rendered-by-js</b>';</script></body></html>";

async fn fixture() -> reqwest::Url {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else { return };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let reply = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{PAGE}", PAGE.len());
                let _ = stream.write_all(reply.as_bytes()).await;
            });
        }
    });
    reqwest::Url::parse(&format!("http://127.0.0.1:{port}/")).unwrap()
}

fn chromium_available() -> bool {
    dc_agent::browser::binary_available("chromium")
}

fn config(target: reqwest::Url) -> AgentConfig {
    AgentConfig {
        objective: "render the page".into(),
        target,
        scope_summary: "127.0.0.1".into(),
        max_steps: 5,
        observation_chars: 4000,
        stop_on_flag: false,
        workspace: None,
        policy: dc_agent::Policy::default(),
        skills_dir: None,
        sandbox: None,
        proxy: false,
        browser: Some("chromium".into()),
        search_url: None,
        judge: false,
    }
}

async fn drive(cfg: &AgentConfig, script: &[&str]) -> (dc_agent::AgentOutcome, Vec<AgentEvent>) {
    let model = ScriptedModel::new(script);
    let web = Web::new(Scope::parse(&["127.0.0.1"]), 200, 4, Duration::from_secs(10)).unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let out = run(cfg, &model, web, Some(tx), &ApproveAll).await;
    let mut events = Vec::new();
    while let Ok(e) = rx.try_recv() {
        events.push(e);
    }
    (out, events)
}

#[tokio::test]
async fn a_browser_page_outside_the_scope_is_refused_without_a_render() {
    let target = fixture().await;
    let cfg = config(target);
    let (_, events) = drive(&cfg, &[r#"{"tool":"browser","args":{"url":"http://example.org/"}}"#, r#"{"tool":"finish","args":{"summary":"ok"}}"#]).await;
    let seen: Vec<String> = events.iter().filter_map(|e| if let AgentEvent::Observation(o) = e { Some(o.clone()) } else { None }).collect();
    assert!(seen.iter().any(|t| t.contains("browser not run") && t.contains("out of scope")), "{seen:?}");
}

#[tokio::test]
async fn javascript_runs_in_the_browser_and_its_output_is_evidence() {
    if !chromium_available() {
        eprintln!("skipped: no chromium on this machine");
        return;
    }
    let target = fixture().await;
    let base = target.to_string();
    let cfg = config(target);
    let page = format!(r#"{{"tool":"browser","args":{{"url":"{base}","marker":"rendered-by-js"}}}}"#);
    let (out, events) = drive(&cfg, &[&page, r#"{"tool":"finding","args":{"evidence":"E1","quote":"rendered-by-js","check":"dom-output","title":"JavaScript output in the rendered page","severity":"info","counterevidence":"the text may come from the static page rather than from the script","confidence":"medium"}}"#, r#"{"tool":"finish","args":{"summary":"rendered"}}"#]).await;
    let seen: Vec<String> = events.iter().filter_map(|e| if let AgentEvent::Observation(o) = e { Some(o.clone()) } else { None }).collect();
    assert!(seen.iter().any(|t| t.contains("marker")), "{seen:?}");
    assert!(out.findings.iter().any(|f| f.check == "dom-output"), "{:?} {seen:?}", out.findings);
    assert!(out.proxy_log.iter().any(|e| e.url.starts_with(&base)), "the page must be fetched through the proxy: {:?}", out.proxy_log);
}
