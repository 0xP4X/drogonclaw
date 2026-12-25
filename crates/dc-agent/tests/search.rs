use dc_agent::{AgentConfig, AgentEvent, ApproveAll, ScriptedModel, run};
use dc_engine::net::Web;
use dc_scope::Scope;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const JSON: &str = r#"{"results":[{"title":"SQL injection cheat sheet","url":"https://example.test/sqli","content":"error based payloads"}]}"#;

async fn search_service() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else { return };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let reply = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{JSON}", JSON.len());
                let _ = stream.write_all(reply.as_bytes()).await;
            });
        }
    });
    format!("http://127.0.0.1:{port}/search")
}

fn config(search_url: Option<String>) -> AgentConfig {
    AgentConfig {
        objective: "look up a technique".into(),
        target: reqwest::Url::parse("http://127.0.0.1:1/").unwrap(),
        scope_summary: "127.0.0.1".into(),
        max_steps: 14,
        observation_chars: 4000,
        stop_on_flag: false,
        workspace: None,
        policy: dc_agent::Policy::default(),
        skills_dir: None,
        sandbox: None,
        proxy: false,
        browser: None,
        search_url,
        judge: false,
    }
}

async fn observations_of(cfg: &AgentConfig, script: &[&str]) -> Vec<String> {
    let model = ScriptedModel::new(script);
    let web = Web::new(Scope::parse(&["127.0.0.1"]), 50, 4, Duration::from_secs(5)).unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let _ = run(cfg, &model, web, Some(tx), &ApproveAll).await;
    let mut seen = Vec::new();
    while let Ok(e) = rx.try_recv() {
        if let AgentEvent::Observation(o) = e {
            seen.push(o);
        }
    }
    seen
}

#[tokio::test]
async fn search_results_come_back_as_observations() {
    let endpoint = search_service().await;
    let seen = observations_of(&config(Some(endpoint)), &[r#"{"tool":"web_search","args":{"query":"sql injection error based"}}"#, r#"{"tool":"finish","args":{"summary":"ok"}}"#]).await;
    assert!(seen.iter().any(|t| t.contains("1. SQL injection cheat sheet") && t.contains("https://example.test/sqli")), "{seen:?}");
}

#[tokio::test]
async fn a_query_that_names_the_target_is_refused() {
    let endpoint = search_service().await;
    let seen = observations_of(&config(Some(endpoint)), &[r#"{"tool":"web_search","args":{"query":"exploit 127.0.0.1 login"}}"#, r#"{"tool":"finish","args":{"summary":"ok"}}"#]).await;
    assert!(seen.iter().any(|t| t.contains("REFUSED") && t.contains("names the target")), "{seen:?}");
}

#[tokio::test]
async fn search_is_limited_per_run() {
    let endpoint = search_service().await;
    let mut script: Vec<String> = (0..11).map(|i| format!(r#"{{"tool":"web_search","args":{{"query":"technique {i}"}}}}"#)).collect();
    script.push(r#"{"tool":"finish","args":{"summary":"ok"}}"#.into());
    let refs: Vec<&str> = script.iter().map(String::as_str).collect();
    let seen = observations_of(&config(Some(endpoint)), &refs).await;
    assert!(seen.iter().any(|t| t.contains("REFUSED") && t.contains("10 searches")), "{seen:?}");
}

#[tokio::test]
async fn search_without_a_configured_service_says_so() {
    let seen = observations_of(&config(None), &[r#"{"tool":"web_search","args":{"query":"x"}}"#, r#"{"tool":"finish","args":{"summary":"ok"}}"#]).await;
    assert!(seen.iter().any(|t| t.contains("--search-url")), "{seen:?}");
}
