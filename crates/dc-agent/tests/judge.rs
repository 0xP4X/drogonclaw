use dc_agent::{AgentConfig, AgentEvent, DenyAll, ScriptedModel, run};
use dc_engine::net::Web;
use dc_scope::Scope;
use std::time::Duration;

fn scratch(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("dc-judge-{name}-{}", dc_engine::model::now_ms()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("notes.txt"), "judge-note\n").unwrap();
    dir
}

fn config(dir: std::path::PathBuf) -> AgentConfig {
    AgentConfig {
        objective: "read the notes".into(),
        target: reqwest::Url::parse("http://127.0.0.1:1/").unwrap(),
        scope_summary: "127.0.0.1".into(),
        max_steps: 6,
        observation_chars: 4000,
        stop_on_flag: false,
        workspace: Some(dir),
        policy: dc_agent::Policy::default(),
        skills_dir: None,
        sandbox: None,
        proxy: false,
        browser: None,
        search_url: None,
        judge: true,
    }
}

async fn observations_with(cfg: &AgentConfig, script: &[&str]) -> Vec<String> {
    let model = ScriptedModel::new(script);
    let web = Web::new(Scope::parse(&["127.0.0.1"]), 50, 4, Duration::from_secs(5)).unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let _ = run(cfg, &model, web, Some(tx), &DenyAll).await;
    let mut seen = Vec::new();
    while let Ok(e) = rx.try_recv() {
        if let AgentEvent::Observation(o) = e {
            seen.push(o);
        }
    }
    seen
}

#[tokio::test]
async fn a_command_the_judge_calls_safe_runs_without_asking() {
    let dir = scratch("safe");
    let seen = observations_with(
        &config(dir.clone()),
        &[
            r#"{"tool":"shell","args":{"command":"cat notes.txt"}}"#,
            r#"{"risky":false,"category":"safe","reason":"reads a file"}"#,
            r#"{"tool":"finish","args":{"summary":"ok"}}"#,
        ],
    )
    .await;
    assert!(seen.iter().any(|t| t.starts_with("[auto-approved by the judge: reads a file]") && t.contains("judge-note")), "{seen:?}");
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn a_command_the_judge_calls_risky_still_goes_to_the_operator() {
    let dir = scratch("risky");
    let seen = observations_with(
        &config(dir.clone()),
        &[
            r#"{"tool":"shell","args":{"command":"echo hi"}}"#,
            r#"{"risky":true,"category":"other","reason":"unclear"}"#,
            r#"{"tool":"finish","args":{"summary":"ok"}}"#,
        ],
    )
    .await;
    assert!(seen.iter().any(|t| t.starts_with("DENIED by the operator")), "{seen:?}");
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn rule_classified_changes_never_reach_the_judge() {
    let dir = scratch("rules");
    let seen = observations_with(
        &config(dir.clone()),
        &[
            r#"{"tool":"shell","args":{"command":"chmod +x notes.txt"}}"#,
            r#"{"tool":"finish","args":{"summary":"ok"}}"#,
        ],
    )
    .await;
    assert!(seen.iter().any(|t| t.starts_with("DENIED by the operator") && t.contains("[changes_target]")), "{seen:?}");
    let _ = std::fs::remove_dir_all(dir);
}
