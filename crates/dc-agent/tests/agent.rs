use dc_agent::{AgentConfig, AgentEvent, ScriptedModel, run};
use dc_engine::net::Web;
use dc_scope::Scope;
use reqwest::Url;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn respond(status: u16, reason: &str, body: &str) -> String {
    format!("HTTP/1.1 {status} {reason}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
}

fn route(target: &str) -> String {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    if path == "/hidden/flag" {
        return respond(200, "OK", "<html><!-- staff note: flag{test_flag_42} --><body>Nothing to see here.</body></html>");
    }
    if path == "/rest/products/search" {
        if query.contains("%27") || query.contains('\'') {
            return respond(500, "Internal Server Error", "{\"error\":\"SQLITE_ERROR: near \\\"'\\\": syntax error\"}");
        }
        return respond(200, "OK", "{\"status\":\"success\",\"data\":[]}");
    }
    respond(200, "OK", "<html><body>index</body></html>")
}

async fn fixture() -> Url {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else { return };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).to_string();
                let target = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                let _ = socket.write_all(route(&target).as_bytes()).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    Url::parse(&format!("http://127.0.0.1:{port}/")).expect("url")
}

fn config(target: Url, max_steps: usize) -> AgentConfig {
    AgentConfig {
        objective: "check the product search for weaknesses".into(),
        target,
        scope_summary: "127.0.0.1".into(),
        max_steps,
        observation_chars: 2000,
        stop_on_flag: true,
        workspace: None,
        policy: dc_agent::Policy::default(),
        skills_dir: None,
        sandbox: None,
        proxy: false,
        browser: None,
        search_url: None,
        judge: false,
    }
}

fn web() -> Web {
    Web::new(Scope::parse(&["127.0.0.1"]), 500, 4, Duration::from_secs(5)).expect("web")
}

async fn drive(script: &[&str], max_steps: usize) -> (dc_agent::AgentOutcome, Vec<AgentEvent>) {
    let target = fixture().await;
    let model = ScriptedModel::new(script);
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let outcome = run(&config(target, max_steps), &model, web(), Some(tx), &dc_agent::DenyAll).await;
    let mut events = Vec::new();
    while let Ok(e) = rx.try_recv() {
        events.push(e);
    }
    (outcome, events)
}

#[tokio::test]
async fn evidence_backed_finding_is_recorded_and_the_run_finishes() {
    let (out, events) = drive(
        &[
            r#"{"thought":"probe the search with a quote","tool":"http","args":{"url":"/rest/products/search?q=%27"}}"#,
            r#"{"thought":"the error text is evidence","tool":"finding","args":{"evidence":"E1","quote":"SQLITE_ERROR","check":"sql-error","title":"SQL error on product search","severity":"high","counterevidence":"no WAF or custom error page is in front of this route","confidence":"high"}}"#,
            r#"{"tool":"finish","args":{"summary":"one confirmed weakness"}}"#,
        ],
        6,
    )
    .await;
    assert_eq!(out.stop, "finished");
    assert_eq!(out.steps, 3);
    assert_eq!(out.findings.len(), 1, "{:?}", out.findings);
    let f = &out.findings[0];
    assert_eq!(f.check, "sql-error");
    assert!(f.url.ends_with("/rest/products/search"));
    assert_eq!(f.evidence.status, 500);
    assert!(events.iter().any(|e| matches!(e, AgentEvent::Finding(_))));
    assert!(events.iter().any(|e| matches!(e, AgentEvent::Done(s) if s == "one confirmed weakness")));
}

#[tokio::test]
async fn a_quote_missing_from_the_evidence_is_rejected() {
    let (out, events) = drive(
        &[
            r#"{"tool":"http","args":{"url":"/"}}"#,
            r#"{"tool":"finding","args":{"evidence":"E1","quote":"THIS-TEXT-IS-NOT-THERE","check":"made-up","title":"invented","severity":"high","counterevidence":"nothing in the evidence supports this claim"}}"#,
            r#"{"tool":"finish","args":{"summary":"nothing verified"}}"#,
        ],
        6,
    )
    .await;
    assert!(out.findings.is_empty(), "an unverifiable claim must not become a finding");
    assert!(events.iter().any(|e| matches!(e, AgentEvent::Observation(t) if t.contains("REJECTED"))));
}

#[tokio::test]
async fn a_finding_citing_missing_evidence_is_rejected() {
    let (out, events) = drive(
        &[
            r#"{"tool":"finding","args":{"evidence":"E9","quote":"anything here","check":"x","title":"y","severity":"low","counterevidence":"the evidence id does not exist at all"}}"#,
            r#"{"tool":"finish","args":{"summary":"done"}}"#,
        ],
        4,
    )
    .await;
    assert!(out.findings.is_empty());
    assert!(events.iter().any(|e| matches!(e, AgentEvent::Observation(t) if t.contains("no evidence"))));
}

#[tokio::test]
async fn requests_outside_the_scope_are_refused_without_being_sent() {
    let (out, events) = drive(
        &[
            r#"{"tool":"http","args":{"url":"http://192.0.2.10:80/"}}"#,
            r#"{"tool":"finish","args":{"summary":"refused"}}"#,
        ],
        4,
    )
    .await;
    assert_eq!(out.requests, 0, "nothing may be sent outside the scope");
    assert!(events.iter().any(|e| matches!(e, AgentEvent::Observation(t) if t.contains("out of scope"))));
}

#[tokio::test]
async fn the_engine_test_tool_gives_verified_results() {
    let (out, _) = drive(
        &[
            r#"{"thought":"test the search parameter","tool":"test","args":{"url":"/rest/products/search","params":["q"]}}"#,
            r#"{"tool":"finish","args":{"summary":"tested"}}"#,
        ],
        4,
    )
    .await;
    assert!(out.findings.iter().any(|f| f.check == "sql-error" && f.param.as_deref() == Some("q")), "{:?}", out.findings);
}

#[tokio::test]
async fn a_reply_that_is_not_an_action_is_reported_and_the_run_continues() {
    let (out, events) = drive(
        &[
            "I think we should look at the search next.",
            r#"{"tool":"finish","args":{"summary":"recovered"}}"#,
        ],
        4,
    )
    .await;
    assert_eq!(out.stop, "finished");
    assert!(events.iter().any(|e| matches!(e, AgentEvent::Note(_))));
}

#[tokio::test]
async fn the_step_budget_is_a_hard_stop() {
    let (out, _) = drive(
        &[
            r#"{"tool":"headers","args":{}}"#,
            r#"{"tool":"headers","args":{}}"#,
            r#"{"tool":"headers","args":{}}"#,
        ],
        2,
    )
    .await;
    assert_eq!(out.stop, "step budget reached");
    assert_eq!(out.steps, 2);
}

#[tokio::test]
async fn a_model_failure_ends_the_run_cleanly() {
    let (out, _) = drive(&[], 4).await;
    assert!(out.stop.starts_with("model error"), "{}", out.stop);
    assert!(out.findings.is_empty());
}

#[tokio::test]
async fn repeated_identical_calls_are_not_sent_again() {
    let same = r#"{"tool":"headers","args":{}}"#;
    let (out, events) = drive(&[same, same, same, same], 10).await;
    assert_eq!(out.stop, "stuck: the same call was repeated");
    assert_eq!(out.steps, 4);
    assert_eq!(out.requests, 3, "headers is sent once: GET, CORS probe and TRACE, then never again");
    assert!(events.iter().any(|e| matches!(e, AgentEvent::Note(t) if t.contains("repeated"))));
}

#[tokio::test]
async fn test_uses_parameters_the_crawl_found_and_ignores_malformed_names() {
    let (out, _) = drive(
        &[
            r#"{"tool":"crawl","args":{}}"#,
            r#"{"tool":"test","args":{"url":"/rest/products/search","params":["","q=x' OR 1=1"]}}"#,
            r#"{"tool":"finish","args":{"summary":"tested"}}"#,
        ],
        5,
    )
    .await;
    assert!(out.findings.iter().any(|f| f.check == "sql-error" && f.param.as_deref() == Some("q")), "{:?}", out.findings);
}

#[tokio::test]
async fn a_flag_in_a_response_is_captured_with_evidence_and_the_run_stops() {
    let (out, events) = drive(
        &[
            r#"{"thought":"check the hidden page","tool":"http","args":{"url":"/hidden/flag"}}"#,
            r#"{"tool":"finish","args":{"summary":"should not be reached"}}"#,
        ],
        6,
    )
    .await;
    assert_eq!(out.stop, "flag captured");
    assert_eq!(out.steps, 1, "the run must stop as soon as the flag is seen");
    assert_eq!(out.flags.len(), 1);
    assert_eq!(out.flags[0].value, "flag{test_flag_42}");
    assert_eq!(out.flags[0].evidence, "E1");
    assert!(out.flags[0].url.contains("/hidden/flag"));
    assert!(events.iter().any(|e| matches!(e, AgentEvent::Flag(f) if f.value == "flag{test_flag_42}")));
    assert_eq!(out.step_log.len(), 1);
}

#[tokio::test]
async fn the_report_names_the_flag_and_the_path_taken() {
    let (out, _) = drive(
        &[r#"{"thought":"check the hidden page","tool":"http","args":{"url":"/hidden/flag"}}"#],
        3,
    )
    .await;
    let input = dc_agent::report::ReportInput {
        objective: "solve the challenge",
        target: "http://127.0.0.1/",
        scope: "127.0.0.1",
        outcome: &out,
        elapsed_ms: 1000,
        generated_at: "test",
    };
    let md = dc_agent::report::markdown(&input);
    assert!(md.contains("`flag{test_flag_42}`"), "{md}");
    assert!(md.contains("### Step 1: `http`"), "{md}");
    assert!(md.contains("Flags"));
}

async fn drive_with<A: dc_agent::Approver>(script: &[&str], max_steps: usize, workspace: Option<std::path::PathBuf>, approver: &A) -> (dc_agent::AgentOutcome, Vec<AgentEvent>) {
    let target = fixture().await;
    let model = ScriptedModel::new(script);
    let mut cfg = config(target, max_steps);
    cfg.workspace = workspace;
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let outcome = run(&cfg, &model, web(), Some(tx), approver).await;
    let mut events = Vec::new();
    while let Ok(e) = rx.try_recv() {
        events.push(e);
    }
    (outcome, events)
}

fn scratch_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("dc-agent-{name}-{}", dc_engine::model::now_ms()));
    std::fs::create_dir_all(&dir).expect("scratch");
    dir
}

fn observations(events: &[AgentEvent]) -> Vec<String> {
    events.iter().filter_map(|e| if let AgentEvent::Observation(t) = e { Some(t.clone()) } else { None }).collect()
}

#[tokio::test]
async fn a_denied_shell_command_is_not_run() {
    let dir = scratch_dir("deny");
    let (out, events) = drive_with(
        &[r#"{"tool":"shell","args":{"command":"touch denied.txt"}}"#, r#"{"tool":"finish","args":{"summary":"ok"}}"#],
        4,
        Some(dir.clone()),
        &dc_agent::DenyAll,
    )
    .await;
    assert_eq!(out.stop, "finished");
    assert!(observations(&events).iter().any(|t| t.contains("DENIED")), "{:?}", observations(&events));
    assert!(!dir.join("denied.txt").exists(), "a denied command must not run");
}

#[tokio::test]
async fn an_approved_shell_command_runs_in_the_workspace() {
    let dir = scratch_dir("approve");
    let (_, events) = drive_with(
        &[r#"{"tool":"shell","args":{"command":"echo hello-from-shell > out.txt && cat out.txt"}}"#, r#"{"tool":"finish","args":{"summary":"ok"}}"#],
        4,
        Some(dir.clone()),
        &dc_agent::ApproveAll,
    )
    .await;
    assert!(observations(&events).iter().any(|t| t.contains("hello-from-shell")));
    assert!(dir.join("out.txt").exists());
}

#[tokio::test]
async fn a_shell_command_naming_an_out_of_scope_host_is_refused_before_anyone_is_asked() {
    struct Counting(std::sync::atomic::AtomicUsize);
    impl dc_agent::Approver for Counting {
        async fn approve(&self, _r: &dc_agent::Request) -> bool {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            true
        }
        async fn ask(&self, _q: &str) -> Option<String> {
            None
        }
    }
    let dir = scratch_dir("scope");
    let counting = Counting(std::sync::atomic::AtomicUsize::new(0));
    let (_, events) = drive_with(
        &[r#"{"tool":"shell","args":{"command":"curl http://192.0.2.10/x"}}"#, r#"{"tool":"finish","args":{"summary":"ok"}}"#],
        4,
        Some(dir),
        &counting,
    )
    .await;
    assert!(observations(&events).iter().any(|t| t.contains("REFUSED")));
    assert_eq!(counting.0.load(std::sync::atomic::Ordering::SeqCst), 0, "the operator must not be asked about a refused command");
}

#[tokio::test]
async fn writing_a_file_needs_approval() {
    let dir = scratch_dir("write");
    let (_, events) = drive_with(
        &[r#"{"tool":"write_file","args":{"path":"note.txt","content":"hi"}}"#, r#"{"tool":"finish","args":{"summary":"ok"}}"#],
        4,
        Some(dir.clone()),
        &dc_agent::DenyAll,
    )
    .await;
    assert!(observations(&events).iter().any(|t| t.contains("DENIED")));
    assert!(!dir.join("note.txt").exists());
}

#[tokio::test]
async fn ask_user_returns_the_operators_answer() {
    let (_, events) = drive_with(
        &[r#"{"tool":"ask_user","args":{"question":"Which account should I use?"}}"#, r#"{"tool":"finish","args":{"summary":"ok"}}"#],
        4,
        None,
        &dc_agent::ApproveAll,
    )
    .await;
    assert!(observations(&events).iter().any(|t| t.contains("ANSWER: yes")));
}

#[tokio::test]
async fn file_and_shell_tools_are_unavailable_without_a_workspace() {
    let (_, events) = drive_with(
        &[r#"{"tool":"shell","args":{"command":"echo x"}}"#, r#"{"tool":"finish","args":{"summary":"ok"}}"#],
        4,
        None,
        &dc_agent::ApproveAll,
    )
    .await;
    assert!(observations(&events).iter().any(|t| t.contains("not available")));
}

#[tokio::test]
async fn finish_is_refused_while_a_question_is_open() {
    let (out, events) = drive(
        &[
            r#"{"tool":"unknown","args":{"question":"Is the admin area in scope?"}}"#,
            r#"{"tool":"finish","args":{"summary":"done"}}"#,
            r#"{"tool":"resolve","args":{"id":"Q1","answer":"no"}}"#,
            r#"{"tool":"finish","args":{"summary":"done after resolving"}}"#,
        ],
        8,
    )
    .await;
    assert!(observations(&events).iter().any(|t| t.contains("REFUSED")), "{:?}", observations(&events));
    assert_eq!(out.stop, "finished");
    assert_eq!(out.summary, "done after resolving");
    assert!(out.unknowns.iter().all(|u| u.resolved));
}

#[tokio::test]
async fn finish_can_accept_open_questions_explicitly() {
    let (out, _) = drive(
        &[
            r#"{"tool":"unknown","args":{"question":"Which account?"}}"#,
            r#"{"tool":"finish","args":{"summary":"stopping with a known gap","accept_open":true}}"#,
        ],
        6,
    )
    .await;
    assert_eq!(out.stop, "finished");
    assert_eq!(out.unknowns.len(), 1);
    assert!(!out.unknowns[0].resolved);
}

#[tokio::test]
async fn four_idle_steps_stop_the_run() {
    let (out, _) = drive(
        &[
            r#"{"tool":"skill","args":{"name":"missing-one"}}"#,
            r#"{"tool":"skill","args":{"name":"missing-two"}}"#,
            r#"{"tool":"skill","args":{"name":"missing-three"}}"#,
            r#"{"tool":"skill","args":{"name":"missing-four"}}"#,
            r#"{"tool":"skill","args":{"name":"missing-five"}}"#,
        ],
        10,
    )
    .await;
    assert!(out.stop.starts_with("no progress"), "{}", out.stop);
    assert_eq!(out.steps, 4);
}

#[tokio::test]
async fn skills_are_loaded_from_the_skills_folder() {
    let dir = scratch_dir("skills");
    std::fs::write(dir.join("demo-flow.md"), "# Demo\n\nStep one: look.\n").unwrap();
    let target = fixture().await;
    let model = ScriptedModel::new(&[r#"{"tool":"skill","args":{"name":"demo-flow"}}"#, r#"{"tool":"finish","args":{"summary":"ok"}}"#]);
    let mut cfg = config(target, 4);
    cfg.skills_dir = Some(dir);
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let _ = run(&cfg, &model, web(), Some(tx), &dc_agent::DenyAll).await;
    let mut events = Vec::new();
    while let Ok(e) = rx.try_recv() {
        events.push(e);
    }
    assert!(observations(&events).iter().any(|t| t.contains("Step one: look.")));
}

#[test]
fn html_is_reduced_to_visible_text_for_the_model() {
    let html = "<html><head><script>var secret=1;</script><style>p{}</style></head><body><p>Hello   <b>world</b></p></body></html>";
    let text = dc_agent::tools::compact_body(html);
    assert_eq!(text, "Hello world");
    assert_eq!(dc_agent::tools::compact_body("{\"a\":1}"), "{\"a\":1}");
}

#[tokio::test]
async fn a_finding_without_counterevidence_is_rejected() {
    let (out, events) = drive(
        &[
            r#"{"tool":"http","args":{"url":"/rest/products/search?q=%27"}}"#,
            r#"{"tool":"finding","args":{"evidence":"E1","quote":"SQLITE_ERROR","check":"sql-error","title":"SQL error","severity":"high"}}"#,
            r#"{"tool":"finish","args":{"summary":"done"}}"#,
        ],
        6,
    )
    .await;
    assert!(out.findings.is_empty(), "{:?}", out.findings);
    assert!(observations(&events).iter().any(|t| t.contains("counterevidence")));
}

#[tokio::test]
async fn finish_is_refused_while_a_candidate_is_open_and_closing_needs_a_reason() {
    let (out, events) = drive(
        &[
            r#"{"tool":"candidate","args":{"title":"SQL injection in search","state":"open"}}"#,
            r#"{"tool":"finish","args":{"summary":"done too early"}}"#,
            r#"{"tool":"candidate","args":{"title":"SQL injection in search","state":"ruled_out"}}"#,
            r#"{"tool":"candidate","args":{"title":"SQL injection in search","state":"ruled_out","reason":"the quote never reproduced"}}"#,
            r#"{"tool":"finish","args":{"summary":"candidate closed"}}"#,
        ],
        8,
    )
    .await;
    assert_eq!(out.stop, "finished");
    let seen = observations(&events);
    assert!(seen.iter().any(|t| t.contains("REFUSED") && t.contains("candidate")), "{seen:?}");
    assert!(seen.iter().any(|t| t.contains("needs a \"reason\"")), "{seen:?}");
    assert_eq!(out.candidates.len(), 1);
    assert_eq!(out.candidates[0].state, dc_agent::CandidateState::RuledOut);
    assert_eq!(out.candidates[0].reason, "the quote never reproduced");
}

#[tokio::test]
async fn threat_model_and_coverage_are_recorded_for_the_report() {
    let (out, _events) = drive(
        &[
            r#"{"tool":"threat_model","args":{"text":"anonymous visitor; the product search is untrusted input"}}"#,
            r#"{"tool":"http","args":{"url":"/rest/products/search?q=apple"}}"#,
            r#"{"tool":"finish","args":{"summary":"mapped the search"}}"#,
        ],
        6,
    )
    .await;
    assert!(out.threat_model.contains("anonymous visitor"));
    assert!(out.coverage.iter().any(|c| c.check == "http" && c.outcome.starts_with("HTTP 200")), "{:?}", out.coverage);
}

struct NativeModel {
    replies: std::sync::Mutex<std::collections::VecDeque<dc_llm::Reply>>,
    tools_seen: std::sync::Mutex<usize>,
}

impl dc_agent::Model for NativeModel {
    async fn reply(&self, _messages: &[dc_llm::Message], tools: &[dc_llm::ToolSpec]) -> Result<dc_llm::Reply, String> {
        *self.tools_seen.lock().unwrap() = tools.len();
        self.replies.lock().unwrap().pop_front().ok_or_else(|| "script exhausted".to_string())
    }
}

#[tokio::test]
async fn a_structured_tool_call_runs_like_a_text_action() {
    let target = fixture().await;
    let model = NativeModel {
        replies: std::sync::Mutex::new(std::collections::VecDeque::from(vec![
            dc_llm::Reply { text: "map the search".into(), call: Some(dc_llm::ToolCall { name: "http".into(), arguments: serde_json::json!({"url": "/rest/products/search?q=apple"}) }), usage: Default::default() },
            dc_llm::Reply { text: "done".into(), call: Some(dc_llm::ToolCall { name: "finish".into(), arguments: serde_json::json!({"summary": "mapped"}) }), usage: Default::default() },
        ])),
        tools_seen: std::sync::Mutex::new(0),
    };
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
    let out = run(&config(target, 4), &model, web(), Some(tx), &dc_agent::DenyAll).await;
    assert_eq!(out.stop, "finished");
    assert_eq!(out.steps, 2);
    assert!(out.coverage.iter().any(|c| c.check == "http"));
    assert!(*model.tools_seen.lock().unwrap() > 10, "the tool list must be sent with each request");
}

#[tokio::test]
async fn invalid_arguments_are_named_back_to_the_model() {
    let (out, events) = drive(
        &[
            r#"{"tool":"http","args":{"method":"GET"}}"#,
            r#"{"tool":"finish","args":{"summary":"gave up"}}"#,
        ],
        4,
    )
    .await;
    assert_eq!(out.stop, "finished");
    assert!(observations(&events).iter().any(|t| t.contains("INVALID") || t.contains("needs \"url\"")), "{:?}", observations(&events));
}

struct KeyedModel {
    scripts: std::sync::Mutex<std::collections::HashMap<String, std::collections::VecDeque<String>>>,
}

impl dc_agent::Model for KeyedModel {
    async fn reply(&self, messages: &[dc_llm::Message], _tools: &[dc_llm::ToolSpec]) -> Result<dc_llm::Reply, String> {
        let text: String = messages.iter().map(|m| m.content.as_str()).collect::<Vec<_>>().join("\n");
        let mut scripts = self.scripts.lock().unwrap();
        let key = scripts.keys().find(|k| text.contains(&format!("Objective: {k}"))).cloned().ok_or("no script for this agent")?;
        let line = scripts.get_mut(&key).unwrap().pop_front().ok_or_else(|| format!("script for {key} exhausted"))?;
        Ok(dc_llm::Reply { text: line, call: None, usage: Default::default() })
    }
}

fn keyed(scripts: &[(&str, &[&str])]) -> KeyedModel {
    KeyedModel {
        scripts: std::sync::Mutex::new(scripts.iter().map(|(k, v)| (k.to_string(), v.iter().map(|s| s.to_string()).collect())).collect()),
    }
}

#[tokio::test]
async fn child_agents_run_in_parallel_and_their_results_merge_into_the_lead() {
    let target = fixture().await;
    let model = keyed(&[
        (
            "lead-agent",
            &[
                r#"{"tool":"parallel","args":{"tasks":[{"objective":"child-search","max_steps":4},{"objective":"child-login","max_steps":3}]}}"#,
                r#"{"tool":"finish","args":{"summary":"fanned out"}}"#,
            ],
        ),
        (
            "child-search",
            &[
                r#"{"tool":"test","args":{"url":"/rest/products/search","params":["q"]}}"#,
                r#"{"tool":"finish","args":{"summary":"searched"}}"#,
            ],
        ),
        (
            "child-login",
            &[
                r#"{"tool":"http","args":{"url":"/rest/products/search?q=apple"}}"#,
                r#"{"tool":"finish","args":{"summary":"looked"}}"#,
            ],
        ),
    ]);
    let mut cfg = config(target, 6);
    cfg.objective = "lead-agent".into();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let out = run(&cfg, &model, web(), Some(tx), &dc_agent::DenyAll).await;
    let mut events = Vec::new();
    while let Ok(e) = rx.try_recv() {
        events.push(e);
    }
    assert_eq!(out.stop, "finished", "{}", out.summary);
    assert_eq!(out.steps, 2);
    assert!(out.findings.iter().any(|f| f.check == "sql-error" && f.param.as_deref() == Some("q")), "{:?}", out.findings);
    assert!(out.coverage.iter().any(|c| c.check.starts_with("child 1:")), "{:?}", out.coverage);
    assert!(out.coverage.iter().any(|c| c.check.starts_with("child 2:")), "{:?}", out.coverage);
    assert!(events.iter().any(|e| matches!(e, AgentEvent::Note(n) if n.contains("child 1 finished"))));
}

#[tokio::test]
async fn child_agents_cannot_start_children_or_ask_the_operator() {
    let target = fixture().await;
    let model = keyed(&[
        (
            "lead-agent",
            &[r#"{"tool":"parallel","args":{"tasks":[{"objective":"child-nested"}]}}"#, r#"{"tool":"finish","args":{"summary":"done"}}"#],
        ),
        (
            "child-nested",
            &[
                r#"{"tool":"parallel","args":{"tasks":[{"objective":"grandchild"}]}}"#,
                r#"{"tool":"ask_user","args":{"question":"may I?"}}"#,
                r#"{"tool":"finish","args":{"summary":"stopped"}}"#,
            ],
        ),
    ]);
    let mut cfg = config(target, 6);
    cfg.objective = "lead-agent".into();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let _ = run(&cfg, &model, web(), Some(tx), &dc_agent::DenyAll).await;
    let mut events = Vec::new();
    while let Ok(e) = rx.try_recv() {
        events.push(e);
    }
    let seen = observations(&events);
    assert!(seen.iter().any(|t| t.contains("tools: parallel, ask_user, finish")), "{seen:?}");
    assert!(!seen.iter().any(|t| t.contains("grandchild")), "{seen:?}");
}

#[tokio::test]
async fn a_parallel_call_refuses_more_than_four_tasks() {
    let target = fixture().await;
    let model = keyed(&[(
        "lead-agent",
        &[
            r#"{"tool":"parallel","args":{"tasks":[{"objective":"a"},{"objective":"b"},{"objective":"c"},{"objective":"d"},{"objective":"e"}]}}"#,
            r#"{"tool":"finish","args":{"summary":"ok"}}"#,
        ],
    )]);
    let mut cfg = config(target, 4);
    cfg.objective = "lead-agent".into();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let _ = run(&cfg, &model, web(), Some(tx), &dc_agent::DenyAll).await;
    let mut events = Vec::new();
    while let Ok(e) = rx.try_recv() {
        events.push(e);
    }
    assert!(observations(&events).iter().any(|t| t.contains("at most 4")));
}

#[tokio::test]
async fn shell_traffic_is_recorded_by_the_proxy_and_its_response_can_be_quoted() {
    let target = fixture().await;
    let base = target.as_str().trim_end_matches('/').to_string();
    let dir = scratch_dir("proxy");
    let mut cfg = config(target, 8);
    cfg.workspace = Some(dir.clone());
    cfg.proxy = true;
    let script = [
        format!(r#"{{"tool":"shell","args":{{"command":"curl -s '{base}/rest/products/search?q=%27'"}}}}"#),
        r#"{"tool":"proxy_list","args":{"limit":5}}"#.to_string(),
        r#"{"tool":"proxy_view","args":{"id":1}}"#.to_string(),
        r#"{"tool":"finding","args":{"evidence":"E1","quote":"SQLITE_ERROR","check":"sql-error","title":"SQL error seen through the proxy","severity":"high","counterevidence":"the error text could come from a generic error page","confidence":"high"}}"#.to_string(),
        r#"{"tool":"finish","args":{"summary":"traffic recorded and quoted"}}"#.to_string(),
    ];
    let refs: Vec<&str> = script.iter().map(String::as_str).collect();
    let model = ScriptedModel::new(&refs);
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let out = run(&cfg, &model, web(), Some(tx), &dc_agent::ApproveAll).await;
    let mut events = Vec::new();
    while let Ok(e) = rx.try_recv() {
        events.push(e);
    }
    let seen = observations(&events);
    assert_eq!(out.proxy_log.len(), 1, "{:?}", out.proxy_log);
    assert_eq!(out.proxy_log[0].status, 500, "{:?}", out.proxy_log);
    assert!(seen.iter().any(|t| t.contains("P1 GET")), "{seen:?}");
    assert!(seen.iter().any(|t| t.starts_with("E1 ")), "{seen:?}");
    assert!(out.findings.iter().any(|f| f.check == "sql-error"), "{:?}", out.findings);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn three_invalid_replies_in_a_row_stop_the_run_without_using_the_steps() {
    let (out, _events) = drive(&["not json", "still not json", "nope", r#"{"tool":"finish","args":{"summary":"late"}}"#], 6).await;
    assert!(out.stop.starts_with("the model gave three replies"), "{}", out.stop);
    assert!(out.steps <= 3, "invalid replies must not count as steps beyond the limit: {}", out.steps);
}

#[tokio::test]
async fn a_finding_with_a_wrong_evidence_id_lists_the_ids_it_can_cite() {
    let (_out, events) = drive(
        &[
            r#"{"tool":"http","args":{"url":"/rest/products/search?q=%27"}}"#,
            r#"{"tool":"finding","args":{"evidence":"E9","quote":"SQLITE_ERROR","check":"sql-error","title":"x","severity":"high","counterevidence":"a generic error page could show this text","confidence":"high"}}"#,
            r#"{"tool":"finish","args":{"summary":"done"}}"#,
        ],
        6,
    )
    .await;
    let seen = observations(&events);
    assert!(seen.iter().any(|t| t.contains("Cite one of the recent observations") && t.contains("E1")), "{seen:?}");
}

/// Makes one distinct request per call and reports the same token usage for each call.
struct Spending {
    calls: std::sync::atomic::AtomicUsize,
}

impl dc_agent::Model for Spending {
    async fn reply(&self, _messages: &[dc_llm::Message], _tools: &[dc_llm::ToolSpec]) -> Result<dc_llm::Reply, String> {
        let n = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(dc_llm::Reply {
            text: String::new(),
            call: Some(dc_llm::ToolCall { name: "http".into(), arguments: serde_json::json!({ "url": format!("/rest/products/search?q=call{n}") }) }),
            usage: dc_llm::Usage { input_tokens: 1000, output_tokens: 200 },
        })
    }
}

fn spending() -> Spending {
    Spending { calls: std::sync::atomic::AtomicUsize::new(0) }
}

#[tokio::test]
async fn cost_cap_stops_the_run_and_reports_what_was_spent() {
    let target = fixture().await;
    // 1,200 tokens a call at $1 per million tokens is $0.0012 a call: the ninth call takes the total to $0.0108.
    let price = dc_llm::Price { input_per_mtok: 1.0, output_per_mtok: 1.0 };
    let model = dc_agent::Budgeted::new(spending(), Some(price), Some(0.01));
    let outcome = run(&config(target, 50), &model, web(), None, &dc_agent::DenyAll).await;
    assert!(outcome.stop.starts_with("cost budget reached"), "{}", outcome.stop);
    assert_eq!(outcome.usage, dc_llm::Usage { input_tokens: 9000, output_tokens: 1800 });
}

#[tokio::test]
async fn cost_warning_is_sent_once_at_eighty_percent() {
    let target = fixture().await;
    let price = dc_llm::Price { input_per_mtok: 1.0, output_per_mtok: 1.0 };
    let model = dc_agent::Budgeted::new(spending(), Some(price), Some(0.01));
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let _ = run(&config(target, 50), &model, web(), Some(tx), &dc_agent::DenyAll).await;
    let mut notes = Vec::new();
    while let Ok(event) = rx.try_recv() {
        if let AgentEvent::Note(text) = event {
            if text.contains("80%") {
                notes.push(text);
            }
        }
    }
    assert_eq!(notes.len(), 1, "{notes:?}");
}

#[tokio::test]
async fn a_cost_cap_without_a_price_refuses_to_run_unpriced() {
    let target = fixture().await;
    let model = dc_agent::Budgeted::new(spending(), None, Some(1.0));
    let outcome = run(&config(target, 5), &model, web(), None, &dc_agent::DenyAll).await;
    assert!(outcome.stop.starts_with("the cost cap needs a price"), "{}", outcome.stop);
    assert_eq!(outcome.requests, 0);
}
