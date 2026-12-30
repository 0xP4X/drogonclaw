use crate::actions;
use crate::evidence::Ledger;
use crate::flags;
use crate::model::Model;
use crate::tools::{self, State, TOOL_GUIDE};
use crate::workspace::WORKSPACE_GUIDE;
use dc_engine::net::Web;
use dc_engine::{Endpoint, Evidence, Finding, Severity};
use dc_llm::Message;
use reqwest::Url;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use tokio::sync::mpsc::UnboundedSender;

#[derive(Clone, Debug)]
pub struct AgentConfig {
    pub objective: String,
    pub target: Url,
    pub scope_summary: String,
    pub max_steps: usize,
    pub observation_chars: usize,
    pub stop_on_flag: bool,
    pub workspace: Option<std::path::PathBuf>,
    pub policy: crate::policy::Policy,
    pub skills_dir: Option<std::path::PathBuf>,
    pub sandbox: Option<crate::sandbox::Sandbox>,
    pub proxy: bool,
    pub browser: Option<String>,
    pub search_url: Option<String>,
    pub judge: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct Unknown {
    pub id: String,
    pub question: String,
    pub resolved: bool,
    pub answer: String,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CandidateState {
    Open,
    Confirmed,
    RuledOut,
    ProofGap,
}

impl CandidateState {
    pub fn parse(text: &str) -> Option<CandidateState> {
        match text.trim().to_ascii_lowercase().as_str() {
            "open" => Some(CandidateState::Open),
            "confirmed" => Some(CandidateState::Confirmed),
            "ruled_out" => Some(CandidateState::RuledOut),
            "proof_gap" => Some(CandidateState::ProofGap),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Candidate {
    pub id: String,
    pub title: String,
    pub state: CandidateState,
    pub reason: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct Coverage {
    pub surface: String,
    pub check: String,
    pub outcome: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct FindingNote {
    pub check: String,
    pub url: String,
    pub confidence: String,
    pub counterevidence: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct Flag {
    pub value: String,
    pub evidence: String,
    pub url: String,
    pub tool: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct StepRecord {
    pub step: usize,
    pub thought: String,
    pub tool: String,
    pub args: String,
    pub observation: String,
}

#[derive(Clone, Debug)]
pub enum AgentEvent {
    Step(usize),
    Thought(String),
    Call { tool: String, args: String },
    Observation(String),
    Finding(Finding),
    Flag(Flag),
    Note(String),
    Done(String),
}

#[derive(Clone, Debug)]
pub struct AgentOutcome {
    pub summary: String,
    pub stop: String,
    pub steps: usize,
    pub findings: Vec<Finding>,
    pub endpoints: Vec<Endpoint>,
    pub open_ports: Vec<u16>,
    pub requests: u64,
    pub flags: Vec<Flag>,
    pub step_log: Vec<StepRecord>,
    pub unknowns: Vec<Unknown>,
    pub proxy_log: Vec<dc_engine::proxy::Exchange>,
    pub threat_model: String,
    pub candidates: Vec<Candidate>,
    pub coverage: Vec<Coverage>,
    pub finding_notes: Vec<FindingNote>,
    /// Tokens used by every model call in the run, including child agents and judge calls.
    pub usage: dc_llm::Usage,
}

pub fn system_prompt(skills: &[(String, String)]) -> String {
    let skill_lines: String = if skills.is_empty() {
        "(none installed)".to_string()
    } else {
        skills.iter().map(|(n, d)| format!("- {n}: {d}")).collect::<Vec<_>>().join("\n")
    };
    format!("{}\nSkills (load one with the skill tool before using its method):\n{skill_lines}", base_prompt())
}

fn base_prompt() -> String {
    format!(
        "You are DrogonClaw, an expert security tester working on one web target that the operator is authorized to test. \
         Requests outside the scope are refused.\n\
         Reply with exactly one JSON object and nothing else:\n\
         {{\"thought\": \"one short reason\", \"tool\": \"<name>\", \"args\": {{...}}}}\n\
         Tools:\n{TOOL_GUIDE}\n{WORKSPACE_GUIDE}\n\
         ask_user {{\"question\": \"...\"}}\n        ask the operator a question and wait for the answer\n\
         Method for a challenge or a weakness hunt:\n\
         - Map the target first: crawl, the root page, robots.txt, source maps, scripts, cookies and comments.\n\
         - Form a hypothesis from what you see, then test it with the smallest request that can confirm it.\n\
         - Try the usual tricks: parameter tampering, encodings, hidden paths, backup files, authentication logic, IDs in URLs.\n\
         - A flag looks like flag{{...}} or CTF{{...}}. When a response contains one, the run stops and the flag is recorded.\n\
         - Use ask_user when a choice belongs to the operator (scope, credentials, risky actions).\n\
         - shell, write_file need operator approval; a denied call is not retried.\n\
         Rules:\n\
         - Never claim a result you have not observed. Results from test, headers and crawl are verified and recorded automatically.\n\
         - Before testing, call threat_model with the attacker, the assets and the trust boundaries you see.\n\
         - Open each hypothesis as a candidate. Close it as confirmed, ruled_out or proof_gap with a reason before you finish. A proof_gap says what could not be tested.\n\
         - Use finding only for a weakness you proved yourself with http or probe; quote the response body exactly. Each finding also needs counterevidence (the strongest case against it) and confidence high, medium or low.\n\
         - Each observation starts with OBSERVATION. Read it before the next step. A REPEATED note means that call was already made.\n\
         - Work like a careful tester: map first, form a hypothesis, prove it with the smallest request, use a control to rule out false positives, and exploit only as far as needed to show the impact.\n\
         - Do not read, change or delete data beyond what the proof needs. Stay on the target.\n\
         - Call finish with a summary in this form: Tested: what you covered. Proven: each weakness with the request that shows it. Not proven: hypotheses you could not confirm, and why.\n\
         - unknown {{\"question\": \"...\"}} records an open question; resolve {{\"id\": \"Q1\", \"answer\": \"...\"}} closes it.\n\
         - candidate {{\"title\": \"...\", \"state\": \"open|confirmed|ruled_out|proof_gap\", \"reason\": \"...\"}} opens or closes a hypothesis.\n\
         - threat_model {{\"text\": \"...\"}} records the threat model for the report.\n\
         - finish is refused while questions or candidates are open, unless you pass \"accept_open\": true.\n\
         - skill {{\"name\": \"...\"}} returns a workflow file from the skills list."
    )
}

fn brief(cfg: &AgentConfig) -> String {
    format!(
        "Objective: {}\nTarget: {}\nScope: {}\nStep budget: {} tool calls.",
        cfg.objective, cfg.target, cfg.scope_summary, cfg.max_steps
    )
}

const FOLD_AT: usize = 24;
const KEEP_RECENT: usize = 12;
const MEMORY_LINES: usize = 150;
const MEMORY_CHARS: usize = 8000;

fn fold(messages: &mut Vec<Message>, memory: &mut Vec<String>) {
    if messages.len() <= FOLD_AT {
        return;
    }
    let cut = messages.len() - KEEP_RECENT;
    for m in messages.drain(2..cut) {
        let first = m.content.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
        let label = match m.role {
            dc_llm::Role::User => "obs",
            dc_llm::Role::Assistant => "act",
            dc_llm::Role::System => "sys",
        };
        memory.push(format!("{label}: {}", clip(first, 160)));
    }
    if memory.len() > MEMORY_LINES {
        let extra = memory.len() - MEMORY_LINES;
        memory.drain(..extra);
    }
}

fn context_view(messages: &[Message], memory: &[String]) -> Vec<Message> {
    let mut view = messages[..2.min(messages.len())].to_vec();
    if !memory.is_empty() {
        let mut lines: Vec<&String> = Vec::new();
        let mut used = 0usize;
        for line in memory.iter().rev() {
            used += line.len() + 1;
            if used > MEMORY_CHARS {
                break;
            }
            lines.push(line);
        }
        lines.reverse();
        let body: Vec<&str> = lines.iter().map(|l| l.as_str()).collect();
        view.push(Message::user(format!(
            "EARLIER STEPS (folded, oldest first; evidence ids such as E3 can still be cited):\n{}",
            body.join("\n")
        )));
    }
    view.extend_from_slice(&messages[2.min(messages.len())..]);
    view
}

fn clip(text: &str, max: usize) -> String {
    let cut: String = text.chars().take(max).collect();
    if cut.chars().count() < text.chars().count() { format!("{cut}…") } else { cut }
}

fn closed_candidates(candidates: &[Candidate]) -> usize {
    candidates.iter().filter(|c| c.state != CandidateState::Open).count()
}

fn record_new_flags(ledger: &Ledger, since: usize, flags: &mut Vec<Flag>) -> Vec<Flag> {
    let mut fresh = Vec::new();
    for entry in ledger.since(since) {
        for value in flags::find(&entry.body) {
            if flags.iter().any(|f| f.value == value) {
                continue;
            }
            let flag = Flag { value, evidence: entry.id.clone(), url: entry.request.clone(), tool: entry.tool.clone() };
            flags.push(flag.clone());
            fresh.push(flag);
        }
    }
    fresh
}

const LOCAL_TOOLS: &[&str] = &["read_file", "list_dir", "write_file", "shell", "ask_user"];

#[derive(Debug, PartialEq, Eq)]
pub struct Verdict {
    pub risky: bool,
    pub category: String,
    pub reason: String,
}

pub const MAX_JUDGE_CALLS: usize = 20;

const JUDGE_SYSTEM: &str = "You review one shell command that a security testing agent wants to run on the operator's machine. \
Reply with one JSON object and nothing else: {\"risky\": true or false, \"category\": \"safe\" or \"deletes_data\" or \"changes_target\" or \"disrupts_service\" or \"other\", \"reason\": \"one short sentence\"}. \
Mark it risky if it deletes or overwrites anything, changes a system or a remote service, could stop a process, or reaches a host other than the target. \
Reading files, listing folders, and sending requests to the target are safe.";

pub async fn judge_command<M: Model>(model: &M, objective: &str, command: &str) -> Option<Verdict> {
    let prompt = format!("Objective: {objective}\nCommand: {command}");
    let reply = model.reply(&[dc_llm::Message::system(JUDGE_SYSTEM), dc_llm::Message::user(prompt)], &[]).await.ok()?;
    let object = dc_llm::extract_json_object(&reply.text).ok()?;
    let value: serde_json::Value = serde_json::from_str(object).ok()?;
    Some(Verdict {
        risky: value.get("risky")?.as_bool()?,
        category: value.get("category")?.as_str()?.to_string(),
        reason: value.get("reason").and_then(serde_json::Value::as_str).unwrap_or("").to_string(),
    })
}

async fn local_tool<M: Model, A: crate::policy::Approver>(
    cfg: &AgentConfig,
    web: &Web,
    model: &M,
    judge_calls: &mut usize,
    approver: &A,
    action: &crate::actions::Action,
    proxy_url: Option<&str>,
) -> String {
    use crate::policy::Request;
    use crate::workspace::{self, Workspace};
    let args = &action.args;
    let text = |key: &str| args.get(key).and_then(|v| v.as_str()).unwrap_or("").to_string();
    if action.tool == "ask_user" {
        let question = text("question");
        if question.trim().is_empty() {
            return "ask_user needs a \"question\"".into();
        }
        return match approver.ask(&question).await {
            Some(answer) => format!("ANSWER: {answer}"),
            None => "no answer from the operator; choose a safe default or finish".into(),
        };
    }
    let Some(root) = cfg.workspace.clone() else {
        return format!("{} is not available in this run: no workspace was given", action.tool);
    };
    let env: Vec<(String, String)> = match proxy_url {
        Some(url) => ["HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"].iter().map(|k| (k.to_string(), url.to_string())).collect(),
        None => Vec::new(),
    };
    let ws = Workspace { root, scope: web.scope().clone(), command_timeout: std::time::Duration::from_secs(60), sandbox: cfg.sandbox.clone(), env };
    match action.tool.as_str() {
        "read_file" => workspace::read_file(&ws, &text("path")).unwrap_or_else(|e| e),
        "list_dir" => workspace::list_dir(&ws, &text("path")).unwrap_or_else(|e| e),
        "write_file" => {
            let path = text("path");
            let content = text("content");
            if let Err(e) = workspace::safe_join(&ws.root, &path) {
                return e;
            }
            let request = Request::WriteFile { path: path.clone(), bytes: content.len() };
            if !approver.approve(&request).await {
                return format!("DENIED by the operator: {}", request.describe());
            }
            workspace::write_file(&ws, &path, &content).unwrap_or_else(|e| e)
        }
        "shell" => {
            let command = text("command");
            if command.trim().is_empty() {
                return "shell needs a \"command\"".into();
            }
            let violations = workspace::command_violations(&ws, &command);
            if !violations.is_empty() {
                return format!("REFUSED: the command names out-of-scope host(s): {}", violations.join(", "));
            }
            let mut auto = None;
            if !cfg.policy.allows_without_asking(&command) {
                let request = Request::Shell { command: command.clone() };
                if cfg.judge && request.category() == "review" && *judge_calls < MAX_JUDGE_CALLS {
                    *judge_calls += 1;
                    if let Some(verdict) = judge_command(model, &cfg.objective, &command).await {
                        if !verdict.risky && verdict.category == "safe" {
                            auto = Some(verdict.reason);
                        }
                    }
                }
                if auto.is_none() && !approver.approve(&request).await {
                    return format!("DENIED by the operator: {}", request.describe());
                }
            }
            let (ok, out) = workspace::shell(&ws, &command).await;
            let result = if ok { out } else { format!("FAILED {out}") };
            match auto {
                Some(reason) => format!("[auto-approved by the judge: {reason}]\n{result}"),
                None => result,
            }
        }
        _ => String::new(),
    }
}

pub async fn run<M: Model, A: crate::policy::Approver>(
    cfg: &AgentConfig,
    model: &M,
    web: Web,
    tx: Option<UnboundedSender<AgentEvent>>,
    approver: &A,
) -> AgentOutcome {
    run_inner(cfg, model, web, tx, approver, 0).await
}

const MAX_CHILDREN: usize = 4;
const CHILD_STEPS: usize = 6;
const MAX_CHILD_STEPS: usize = 15;

fn parse_tasks(args: &serde_json::Value) -> Result<Vec<(String, usize)>, String> {
    let items = args.get("tasks").and_then(|v| v.as_array()).ok_or("parallel needs \"tasks\": a list of {\"objective\": \"...\"}")?;
    if items.is_empty() {
        return Err("parallel needs at least one task".into());
    }
    if items.len() > MAX_CHILDREN {
        return Err(format!("parallel takes at most {MAX_CHILDREN} tasks per call; send the rest in a later call"));
    }
    items
        .iter()
        .map(|item| {
            let objective = item.get("objective").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
            if objective.is_empty() {
                return Err("every parallel task needs a non-empty \"objective\"".to_string());
            }
            let steps = item.get("max_steps").and_then(|v| v.as_u64()).map(|n| n as usize).unwrap_or(CHILD_STEPS).clamp(1, MAX_CHILD_STEPS);
            Ok((objective, steps))
        })
        .collect()
}

fn child_config(parent: &AgentConfig, objective: &str, steps: usize, threat_model: &str) -> AgentConfig {
    let objective = if threat_model.is_empty() { objective.to_string() } else { format!("{objective}\nThreat model from the lead agent: {threat_model}") };
    AgentConfig {
        objective,
        target: parent.target.clone(),
        scope_summary: parent.scope_summary.clone(),
        max_steps: steps,
        observation_chars: parent.observation_chars,
        stop_on_flag: parent.stop_on_flag,
        workspace: None,
        policy: parent.policy.clone(),
        skills_dir: parent.skills_dir.clone(),
        sandbox: None,
        proxy: false,
        browser: None,
        search_url: None,
        judge: false,
    }
}

fn absorb(state: &mut State, child: &AgentOutcome, label: &str, candidates: &mut Vec<Candidate>, flags_found: &mut Vec<Flag>, fresh: &mut Vec<Flag>) -> usize {
    let before = state.findings.len();
    for f in &child.findings {
        tools::add_finding(state, f.clone());
    }
    let added = state.findings.len() - before;
    for ep in &child.endpoints {
        tools::add_endpoint(state, ep.clone());
    }
    state.open_ports.extend(child.open_ports.iter().copied());
    for c in &child.coverage {
        state.coverage.push(Coverage { surface: c.surface.clone(), check: format!("{label}: {}", c.check), outcome: c.outcome.clone() });
    }
    state.finding_notes.extend(child.finding_notes.iter().cloned());
    for c in &child.candidates {
        let id = format!("C{}", candidates.len() + 1);
        candidates.push(Candidate { id, title: format!("[{label}] {}", c.title), state: c.state.clone(), reason: c.reason.clone() });
    }
    for flag in &child.flags {
        if !flags_found.iter().any(|f| f.value == flag.value) {
            flags_found.push(flag.clone());
            fresh.push(flag.clone());
        }
    }
    added
}

fn run_inner<'a, M: Model, A: crate::policy::Approver>(
    cfg: &'a AgentConfig,
    model: &'a M,
    web: Web,
    tx: Option<UnboundedSender<AgentEvent>>,
    approver: &'a A,
    depth: usize,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = AgentOutcome> + Send + 'a>> {
    Box::pin(run_loop(cfg, model, web, tx, approver, depth))
}

async fn run_loop<M: Model, A: crate::policy::Approver>(
    cfg: &AgentConfig,
    model: &M,
    web: Web,
    tx: Option<UnboundedSender<AgentEvent>>,
    approver: &A,
    depth: usize,
) -> AgentOutcome {
    let emit = |event: AgentEvent| {
        if let Some(sender) = &tx {
            let _ = sender.send(event);
        }
    };
    let mut state = State {
        web,
        base: cfg.target.clone(),
        ledger: Ledger::default(),
        findings: Vec::new(),
        endpoints: BTreeMap::new(),
        open_ports: BTreeSet::new(),
        coverage: Vec::new(),
        finding_notes: Vec::new(),
        proxy: None,
        proxy_addr: None,
        browser: cfg.browser.clone(),
        search_url: cfg.search_url.clone(),
        searches: 0,
    };
    let mut proxy_task = None;
    let proxy_url: Option<String> = if cfg.proxy || cfg.browser.is_some() {
        let recorder = dc_engine::proxy::Recorder::default();
        match dc_engine::proxy::start(state.web.clone(), recorder.clone()).await {
            Ok((addr, task)) => {
                emit(AgentEvent::Note(format!("proxy listening on {addr}; shell traffic is recorded")));
                proxy_task = Some(task);
                state.proxy = Some(recorder);
                Some(format!("http://{addr}"))
            }
            Err(e) => {
                emit(AgentEvent::Note(format!("proxy not started: {e}")));
                None
            }
        }
    } else {
        None
    };
    state.proxy_addr = proxy_url.clone();
    let mut flags_found: Vec<Flag> = Vec::new();
    let mut step_log: Vec<StepRecord> = Vec::new();
    let skill_list = cfg.skills_dir.as_deref().map(crate::skills::list).unwrap_or_default();
    let mut messages = vec![Message::system(system_prompt(&skill_list)), Message::user(brief(cfg))];
    let mut unknowns: Vec<Unknown> = Vec::new();
    let mut candidates: Vec<Candidate> = Vec::new();
    let mut memory: Vec<String> = Vec::new();
    let mut judge_calls = 0usize;
    let mut invalid_in_a_row = 0usize;
    let tool_specs: Vec<dc_llm::ToolSpec> = crate::registry::specs().into_iter().filter(|s| depth == 0 || s.name != "parallel").collect();
    let mut threat_model = String::new();
    let mut idle_steps = 0usize;
    let mut last_progress = (0usize, 0usize, 0usize, 0usize, 0usize);
    let mut seen_calls: BTreeMap<String, usize> = BTreeMap::new();
    let mut repeats_in_a_row = 0usize;
    let mut steps = 0usize;
    let mut summary = String::new();
    let mut stop = "step budget reached".to_string();
    while steps < cfg.max_steps {
        steps += 1;
        emit(AgentEvent::Step(steps));
        fold(&mut messages, &mut memory);
        if let Some(why) = model.exhausted() {
            stop = why;
            break;
        }
        let reply = match model.reply(&context_view(&messages, &memory), &tool_specs).await {
            Ok(r) => r,
            Err(e) => {
                stop = format!("model error: {e}");
                break;
            }
        };
        if let Some(note) = model.budget_note() {
            emit(AgentEvent::Note(note));
        }
        let reply_text = match &reply.call {
            Some(call) => serde_json::json!({"thought": reply.text, "tool": call.name, "args": call.arguments}).to_string(),
            None => reply.text.clone(),
        };
        messages.push(Message::assistant(reply_text.clone()));
        match actions::parse(&reply_text) {
            Err(problem) => {
                invalid_in_a_row += 1;
                if invalid_in_a_row >= 3 {
                    stop = "the model gave three replies in a row that were not a valid action".into();
                    break;
                }
                steps = steps.saturating_sub(1);
                emit(AgentEvent::Note(format!("reply not usable: {problem}")));
                step_log.push(StepRecord { step: steps, thought: String::new(), tool: "(invalid reply)".into(), args: String::new(), observation: problem.clone() });
                messages.push(Message::user(format!(
                    "OBSERVATION\nYour reply was not a single valid action ({problem}). \
                     Reply with exactly one JSON object: {{\"thought\": \"...\", \"tool\": \"...\", \"args\": {{...}}}}"
                )));
            }
            Ok(action) => {
                invalid_in_a_row = 0;
                let key = format!("{}|{}", action.tool, action.args);
                let count = seen_calls.entry(key).or_insert(0);
                *count += 1;
                if *count > 1 {
                    repeats_in_a_row += 1;
                    emit(AgentEvent::Note(format!("repeated call to {} skipped", action.tool)));
                    messages.push(Message::user(
                        "OBSERVATION\nREPEATED: this exact call was already made, so it was not sent again. \
                         Choose a different tool, endpoint or parameter, or call finish.",
                    ));
                    if repeats_in_a_row >= 3 {
                        stop = "stuck: the same call was repeated".into();
                        break;
                    }
                    continue;
                }
                repeats_in_a_row = 0;
                if let Err(problem) = crate::registry::check_args(&action.tool, &action.args) {
                    emit(AgentEvent::Note(format!("invalid arguments for {}", action.tool)));
                    emit(AgentEvent::Observation(clip(&problem, 220)));
                    step_log.push(StepRecord { step: steps, thought: action.thought.clone(), tool: action.tool.clone(), args: clip(&action.args.to_string(), 300), observation: problem.clone() });
                    messages.push(Message::user(format!("OBSERVATION\nINVALID ARGUMENTS: {problem}. Fix the arguments and reply again.")));
                    continue;
                }
                emit(AgentEvent::Thought(action.thought.clone()));
                let args_text = clip(&action.args.to_string(), 300);
                emit(AgentEvent::Call { tool: action.tool.clone(), args: clip(&args_text, 160) });
                let before = state.findings.len();
                let ledger_before = state.ledger.len();
                if matches!(action.tool.as_str(), "unknown" | "resolve" | "skill" | "finish" | "candidate" | "threat_model") {
                    let observation = match action.tool.as_str() {
                        "unknown" => {
                            let question = action.args.get("question").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
                            if question.is_empty() {
                                "unknown needs a \"question\"".to_string()
                            } else {
                                let id = format!("Q{}", unknowns.len() + 1);
                                unknowns.push(Unknown { id: id.clone(), question: question.clone(), resolved: false, answer: String::new() });
                                format!("recorded {id}: {question}")
                            }
                        }
                        "resolve" => {
                            let id = action.args.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
                            let answer = action.args.get("answer").and_then(|v| v.as_str()).unwrap_or("").to_string();
                            match unknowns.iter_mut().find(|u| u.id == id) {
                                Some(u) => {
                                    u.resolved = true;
                                    u.answer = answer;
                                    format!("resolved {id}")
                                }
                                None => format!("no question {id:?}"),
                            }
                        }
                        "skill" => {
                            let name = action.args.get("name").and_then(|v| v.as_str()).unwrap_or("");
                            match cfg.skills_dir.as_deref() {
                                Some(dir) => crate::skills::load(dir, name).unwrap_or_else(|e| e),
                                None => "no skills are installed for this run".to_string(),
                            }
                        }
                        "candidate" => {
                            let title = action.args.get("title").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
                            let reason = action.args.get("reason").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
                            let requested = action.args.get("state").and_then(|v| v.as_str()).unwrap_or("open");
                            match CandidateState::parse(requested) {
                                None => format!("candidate state must be open, confirmed, ruled_out or proof_gap, not {requested:?}"),
                                Some(_) if title.is_empty() => "candidate needs a \"title\"".to_string(),
                                Some(state) if state != CandidateState::Open && reason.is_empty() => {
                                    format!("candidate {title:?} needs a \"reason\" to be closed as {requested}")
                                }
                                Some(state) => match candidates.iter_mut().find(|c| c.title.eq_ignore_ascii_case(&title)) {
                                    Some(c) => {
                                        c.state = state.clone();
                                        c.reason = reason;
                                        format!("{} {title:?} -> {state:?}", c.id)
                                    }
                                    None => {
                                        let id = format!("C{}", candidates.len() + 1);
                                        candidates.push(Candidate { id: id.clone(), title: title.clone(), state: state.clone(), reason });
                                        format!("opened {id} {title:?} as {state:?}")
                                    }
                                },
                            }
                        }
                        "threat_model" => {
                            let text = action.args.get("text").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
                            if text.is_empty() {
                                "threat_model needs \"text\"".to_string()
                            } else {
                                threat_model = text;
                                "threat model recorded".to_string()
                            }
                        }
                        _ => {
                            let mut open: Vec<String> = unknowns.iter().filter(|u| !u.resolved).map(|u| format!("{}: {}", u.id, u.question)).collect();
                            open.extend(candidates.iter().filter(|c| c.state == CandidateState::Open).map(|c| format!("{} (candidate): {}", c.id, c.title)));
                            let accepted = action.args.get("accept_open").and_then(|v| v.as_bool()).unwrap_or(false);
                            if !open.is_empty() && !accepted {
                                format!("REFUSED: {} open question(s) or candidate(s). Resolve or close them, or finish with \"accept_open\": true.\n{}", open.len(), open.join("\n"))
                            } else {
                                let text = action.args.get("summary").and_then(|v| v.as_str()).unwrap_or("finished").to_string();
                                summary = text.clone();
                                stop = "finished".into();
                                step_log.push(StepRecord { step: steps, thought: action.thought.clone(), tool: "finish".into(), args: args_text.clone(), observation: clip(&text, 600) });
                                emit(AgentEvent::Done(text));
                                break;
                            }
                        }
                    };
                    emit(AgentEvent::Observation(clip(&observation, 220)));
                    step_log.push(StepRecord { step: steps, thought: action.thought.clone(), tool: action.tool.clone(), args: args_text.clone(), observation: clip(&observation, 600) });
                    messages.push(Message::user(format!("OBSERVATION\n{}", clip(&observation, cfg.observation_chars))));
                    let progress = (state.ledger.len(), state.findings.len(), flags_found.len(), candidates.len(), closed_candidates(&candidates) + usize::from(!threat_model.is_empty()) + state.searches);
                    if progress == last_progress {
                        idle_steps += 1;
                    } else {
                        idle_steps = 0;
                        last_progress = progress;
                    }
                    if idle_steps >= 4 {
                        stop = "no progress: four steps added no evidence, findings or flags".into();
                        break;
                    }
                    continue;
                }
                let mut extra_flags: Vec<Flag> = Vec::new();
                let outcome = if action.tool == "parallel" {
                    let observation = if depth > 0 {
                        "parallel is not available to child agents".to_string()
                    } else {
                        match parse_tasks(&action.args) {
                            Err(problem) => problem,
                            Ok(tasks) => {
                                let configs: Vec<AgentConfig> = tasks.iter().map(|(objective, steps)| child_config(cfg, objective, *steps, &threat_model)).collect();
                                let runs: Vec<_> = configs.iter().map(|c| run_inner(c, model, state.web.clone(), None, approver, depth + 1)).collect();
                                let results = futures_util::future::join_all(runs).await;
                                let mut lines = vec![format!("parallel: {} child agent(s) finished", results.len())];
                                for (idx, child) in results.iter().enumerate() {
                                    let label = format!("child {}", idx + 1);
                                    let added = absorb(&mut state, child, &label, &mut candidates, &mut flags_found, &mut extra_flags);
                                    emit(AgentEvent::Note(format!("{label} finished: {} step(s), stop: {}", child.steps, child.stop)));
                                    let tools_used: Vec<&str> = child.step_log.iter().map(|s| s.tool.as_str()).collect();
                                    lines.push(format!("{label}: {} step(s), stop: {}, tools: {}, {added} new finding(s), {} check(s) recorded\n{}", child.steps, child.stop, tools_used.join(", "), child.coverage.len(), clip(&child.summary, 300)));
                                }
                                lines.join("\n")
                            }
                        }
                    };
                    tools::Outcome { observation, finished: None }
                } else if LOCAL_TOOLS.contains(&action.tool.as_str()) {
                    let observation = if depth > 0 && action.tool == "ask_user" {
                        "ask_user is not available to child agents; choose a safe default and say so in your summary".to_string()
                    } else {
                        local_tool(cfg, &state.web, model, &mut judge_calls, approver, &action, proxy_url.as_deref()).await
                    };
                    tools::Outcome { observation, finished: None }
                } else {
                    tools::dispatch(&mut state, &action).await
                };
                if let Some(text) = outcome.finished {
                    summary = text.clone();
                    stop = "finished".into();
                    step_log.push(StepRecord { step: steps, thought: action.thought.clone(), tool: action.tool.clone(), args: args_text, observation: clip(&text, 600) });
                    emit(AgentEvent::Done(text));
                    break;
                }
                for f in state.findings[before..].iter().cloned() {
                    emit(AgentEvent::Finding(f));
                }
                let mut fresh = record_new_flags(&state.ledger, ledger_before, &mut flags_found);
                fresh.extend(extra_flags);
                for flag in &fresh {
                    emit(AgentEvent::Flag(flag.clone()));
                }
                emit(AgentEvent::Observation(clip(&outcome.observation, 220)));
                step_log.push(StepRecord {
                    step: steps,
                    thought: action.thought.clone(),
                    tool: action.tool.clone(),
                    args: args_text,
                    observation: clip(&outcome.observation, 600),
                });
                if !fresh.is_empty() && cfg.stop_on_flag {
                    summary = format!("captured {}", fresh[0].value);
                    stop = "flag captured".into();
                    break;
                }
                messages.push(Message::user(format!("OBSERVATION\n{}", clip(&outcome.observation, cfg.observation_chars))));
            }
        }
        let progress = (state.ledger.len(), state.findings.len(), flags_found.len(), candidates.len(), closed_candidates(&candidates) + usize::from(!threat_model.is_empty()) + state.searches);
        if progress == last_progress {
            idle_steps += 1;
        } else {
            idle_steps = 0;
            last_progress = progress;
        }
        if idle_steps >= 4 {
            stop = "no progress: four steps added no evidence, findings or flags".into();
            break;
        }
        if state.web.budget_left() == 0 {
            stop = "request budget reached".into();
            break;
        }
    }
    if !flags_found.is_empty() && cfg.stop_on_flag {
        messages.push(Message::user(
            "The flag is captured. Write the writeup now as plain prose, five sentences at most: the vulnerability, \
             the exact request that exploited it, and the flag. Do not reply with JSON.",
        ));
        if let Ok(reply) = model.reply(&context_view(&messages, &memory), &[]).await {
            let text = reply.text.trim();
            if !text.is_empty() && !text.starts_with('{') {
                summary = text.to_string();
            }
        }
    }
    if let Some(task) = proxy_task.take() {
        task.abort();
    }
    AgentOutcome {
        proxy_log: state.proxy.as_ref().map(|r| r.all()).unwrap_or_default(),
        summary,
        stop,
        steps,
        findings: state.findings,
        endpoints: state.endpoints.into_values().collect(),
        open_ports: state.open_ports.into_iter().collect(),
        requests: state.web.used(),
        flags: flags_found,
        step_log,
        unknowns,
        threat_model,
        candidates,
        coverage: state.coverage,
        finding_notes: state.finding_notes,
        usage: model.usage(),
    }
}

pub fn to_report(out: &AgentOutcome, target: &Url, scope: &str, started_ms: i64, ended_ms: i64, elapsed_ms: u128) -> dc_engine::RunReport {
    let mut findings = out.findings.clone();
    for flag in &out.flags {
        findings.push(Finding {
            check: "ctf-flag".into(),
            title: "Flag captured".into(),
            severity: Severity::Info,
            agent: "agent".into(),
            url: flag.url.clone(),
            param: None,
            evidence: Evidence { request: flag.url.clone(), status: 200, excerpt: flag.value.clone() },
        });
    }
    dc_engine::RunReport {
        target: target.to_string(),
        scope: scope.to_string(),
        auth: "no credentials".into(),
        started_ms,
        ended_ms,
        requests: out.requests,
        open_ports: out.open_ports.clone(),
        endpoints: out.endpoints.clone(),
        agents: vec![dc_engine::AgentReport {
            name: "agent".into(),
            status: out.stop.clone(),
            requests: out.requests,
            findings: findings.len(),
            elapsed_ms,
        }],
        findings,
    }
}
