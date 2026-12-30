use crate::commands::{self, COMMANDS};
use crate::config::{self, Prefs, SavedLogin};
use dc_engine::{AGENTS, AuthSetup, Config, Event, Finding, LoginConfig, RunReport, Severity};
use dc_scope::Scope;
use dc_store::{Store, StoredFinding};
use reqwest::Url;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use tokio::runtime::Runtime;
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};
use tokio::task::JoinHandle;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Plain,
    Dim,
    Accent,
    Title,
    User,
    Ok,
    Warn,
    Err,
    Sev(Severity),
}

#[derive(Clone, Debug)]
pub struct Row {
    pub kind: Kind,
    pub text: String,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    Normal,
    Setup,
    Password,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SetupStep {
    Target,
    Ports,
    LoginAsk,
    LoginUrl,
    LoginUser,
    LoginField,
    Theme,
}

pub struct SetupDraft {
    pub step: SetupStep,
    pub draft: Prefs,
    pub first_run: bool,
}

#[derive(Clone, Debug)]
pub enum Pending {
    None,
    Scan(String),
    Key(String),
}

#[derive(Clone, Debug, Default)]
pub struct AgentRow {
    pub status: String,
    pub done: bool,
    pub requests: u64,
    pub findings: usize,
    pub ms: u128,
}

#[derive(Clone, Debug)]
pub struct FindingView {
    pub severity: Severity,
    pub title: String,
    pub check: String,
    pub agent: String,
    pub url: String,
    pub param: Option<String>,
    pub status: u16,
    pub request: String,
    pub excerpt: String,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RunStatus {
    Running,
    Done,
    Failed,
    Stopped,
}

pub struct RunState {
    pub target: String,
    pub status: RunStatus,
    pub phase: String,
    pub started: Instant,
    pub elapsed: Option<Duration>,
    pub agents: BTreeMap<String, AgentRow>,
    pub findings: Vec<FindingView>,
    pub requests: u64,
    pub recorded: Option<i64>,
    pub rx: Option<UnboundedReceiver<Event>>,
    pub task: Option<JoinHandle<Result<RunReport, String>>>,
}

pub struct AgentRun {
    pub rx: UnboundedReceiver<dc_agent::AgentEvent>,
    pub task: JoinHandle<dc_agent::AgentOutcome>,
    pub objective: String,
    pub started: Instant,
    pub steps: usize,
    pub findings: usize,
}

pub struct App {
    pub agent: Option<AgentRun>,
    pub db: PathBuf,
    pub prefs_path: PathBuf,
    pub prefs: Prefs,
    pub rows: Vec<Row>,
    pub input: String,
    pub history: Vec<String>,
    pub recall: Option<usize>,
    pub scroll: usize,
    pub menu_sel: usize,
    pub mode: Mode,
    pub setup: Option<SetupDraft>,
    pub pending: Pending,
    pub password: Option<String>,
    pub manual: AuthSetup,
    pub run: Option<RunState>,
    pub quit: bool,
    pub frame: u64,
    pub exit_armed: Option<Instant>,
}

pub fn is_local(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "::1" | "[::1]")
}

pub fn finding_view(f: &Finding) -> FindingView {
    FindingView {
        severity: f.severity,
        title: f.title.clone(),
        check: f.check.clone(),
        agent: f.agent.clone(),
        url: f.url.clone(),
        param: f.param.clone(),
        status: f.evidence.status,
        request: f.evidence.request.clone(),
        excerpt: f.evidence.excerpt.clone(),
    }
}

fn stored_view(f: &StoredFinding) -> FindingView {
    FindingView {
        severity: match f.severity.as_str() {
            "high" => Severity::High,
            "medium" => Severity::Medium,
            "low" => Severity::Low,
            _ => Severity::Info,
        },
        title: f.title.clone(),
        check: f.check.clone(),
        agent: f.agent.clone(),
        url: f.url.clone(),
        param: f.param.clone(),
        status: f.status as u16,
        request: f.request.clone(),
        excerpt: f.excerpt.clone(),
    }
}

pub fn sev_label(s: Severity) -> &'static str {
    match s {
        Severity::High => "HIGH",
        Severity::Medium => "MEDIUM",
        Severity::Low => "LOW",
        Severity::Info => "INFO",
    }
}

pub fn truncate(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let cut: String = text.chars().take(max.saturating_sub(1)).collect();
    format!("{cut}…")
}

pub fn mask_account(account: &str) -> String {
    match account.split_once('@') {
        Some((local, domain)) => format!("{}***@{domain}", local.chars().take(2).collect::<String>()),
        None => "***".into(),
    }
}

pub fn count_sev(findings: &[FindingView]) -> (usize, usize, usize) {
    let count = |s: Severity| findings.iter().filter(|f| f.severity == s).count();
    (count(Severity::High), count(Severity::Medium), count(Severity::Low))
}

fn short_path(path: &std::path::Path) -> String {
    let file = path.file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or_default();
    match path.parent().and_then(|p| p.file_name()) {
        Some(dir) => format!(".../{}/{file}", dir.to_string_lossy()),
        None => file,
    }
}

pub fn describe_call(tool: &str, args: &str) -> String {
    let value: serde_json::Value = serde_json::from_str(args).unwrap_or(serde_json::Value::Null);
    let text = |key: &str| value.get(key).and_then(serde_json::Value::as_str).unwrap_or("").to_string();
    match tool {
        "http" => {
            let method = if text("method").is_empty() { "GET".to_string() } else { text("method").to_uppercase() };
            format!("http {method} {}", text("url"))
        }
        "test" => format!("test {} {}", text("url"), value.get("params").map(|p| p.to_string()).unwrap_or_default()),
        "probe" => format!("probe {} path(s)", value.get("paths").and_then(|p| p.as_array()).map(Vec::len).unwrap_or(0)),
        "finding" => format!("record finding: {}", text("title")),
        "candidate" => format!("hypothesis {}: {}", text("state"), text("title")),
        "threat_model" => "threat model".to_string(),
        "finish" => "finish".to_string(),
        other => format!("{other} {}", truncate(args, 100)),
    }
}

pub fn run_report_rows(outcome: &dc_agent::AgentOutcome, elapsed: u64) -> Vec<Row> {
    let mut rows = vec![Row { kind: Kind::Title, text: "── report ─────────────────────────────────────────".into() }];
    if !outcome.threat_model.is_empty() {
        rows.push(Row { kind: Kind::Dim, text: format!("Threat model: {}", truncate(&outcome.threat_model, 200)) });
    }
    rows.push(Row { kind: Kind::Plain, text: format!("Findings ({})", outcome.findings.len()) });
    if outcome.findings.is_empty() {
        rows.push(Row { kind: Kind::Dim, text: "  none verified".into() });
    }
    for f in &outcome.findings {
        rows.push(Row { kind: Kind::Sev(f.severity), text: format!("  {:<6} {} — {}", sev_label(f.severity), f.title, f.url) });
        rows.push(Row { kind: Kind::Dim, text: format!("         proof: {}", truncate(&f.evidence.excerpt.replace('\n', " "), 150)) });
    }
    rows.push(Row { kind: Kind::Plain, text: "How it was done".into() });
    for (i, step) in outcome.step_log.iter().take(20).enumerate() {
        rows.push(Row { kind: Kind::Dim, text: format!("  {:>2}. {}", i + 1, truncate(&describe_call(&step.tool, &step.args), 110)) });
    }
    if outcome.step_log.len() > 20 {
        rows.push(Row { kind: Kind::Dim, text: format!("      … {} more steps", outcome.step_log.len() - 20) });
    }
    let open: Vec<&dc_agent::Candidate> = outcome.candidates.iter().filter(|c| c.state != dc_agent::CandidateState::Confirmed).collect();
    if !open.is_empty() {
        rows.push(Row { kind: Kind::Plain, text: "Not proven or not tested".into() });
        for c in open.iter().take(10) {
            rows.push(Row { kind: Kind::Dim, text: format!("  {:?}: {} {}", c.state, c.title, truncate(&c.reason, 80)) });
        }
    }
    rows.push(Row { kind: Kind::Dim, text: format!("Ran for {elapsed}s · {} requests · {} checks recorded", outcome.requests, outcome.coverage.len()) });
    rows
}

pub fn welcome_rows(prefs: &Prefs, db: &std::path::Path, first_run: bool) -> Vec<Row> {
    let mut rows = vec![
        Row { kind: Kind::Dim, text: format!("native web assessment · agent {} / {}", prefs.agent_provider, prefs.agent_model) },
        Row { kind: Kind::Plain, text: String::new() },
        Row { kind: Kind::Plain, text: format!("  default target  {}", prefs.default_target) },
        Row { kind: Kind::Dim, text: format!("  run history     {}", short_path(db)) },
    ];
    if first_run {
        rows.push(Row { kind: Kind::Plain, text: String::new() });
    } else {
        rows.push(Row { kind: Kind::Plain, text: String::new() });
        rows.push(Row { kind: Kind::Dim, text: "  Type / to see every command. /scan starts an assessment.".into() });
    }
    rows
}

impl App {
    pub fn new(db: PathBuf, prefs_path: PathBuf) -> App {
        let loaded = config::load(&prefs_path);
        let first_run = loaded.is_none();
        let prefs = loaded.unwrap_or_default();
        let mut app = App {
            agent: None,
            db,
            prefs_path,
            prefs: prefs.clone(),
            rows: Vec::new(),
            input: String::new(),
            history: Vec::new(),
            recall: None,
            scroll: 0,
            menu_sel: 0,
            mode: Mode::Normal,
            setup: None,
            pending: Pending::None,
            password: None,
            manual: AuthSetup::default(),
            run: None,
            quit: false,
            frame: 0,
            exit_armed: None,
        };
        app.rows.extend(welcome_rows(&prefs, &app.db, first_run));
        app.rows.push(Row { kind: Kind::Plain, text: String::new() });
        if first_run {
            app.begin_setup(true);
        }
        app
    }

    pub fn push(&mut self, kind: Kind, text: impl Into<String>) {
        self.rows.push(Row { kind, text: text.into() });
        if self.rows.len() > 4000 {
            self.rows.drain(0..1000);
        }
        self.scroll = 0;
    }

    pub fn run_active(&self) -> bool {
        self.run.as_ref().is_some_and(|r| r.status == RunStatus::Running)
    }

    pub fn menu_open(&self) -> bool {
        self.mode == Mode::Normal && self.input.starts_with('/') && !self.input.contains(' ')
    }

    pub fn menu_items(&self) -> Vec<&'static commands::Command> {
        if !self.menu_open() {
            return Vec::new();
        }
        commands::suggest(&self.input).into_iter().filter(|c| commands::listed(c)).take(8).collect()
    }

    pub fn menu_prev(&mut self) {
        self.menu_sel = self.menu_sel.saturating_sub(1);
    }

    pub fn menu_next(&mut self) {
        let len = self.menu_items().len();
        if len > 0 {
            self.menu_sel = (self.menu_sel + 1).min(len - 1);
        }
    }

    pub fn complete(&mut self) {
        let items = self.menu_items();
        if let Some(cmd) = items.get(self.menu_sel.min(items.len().saturating_sub(1))) {
            self.input = format!("{} ", cmd.name);
            self.menu_sel = 0;
        }
    }

    pub fn recall_prev(&mut self) {
        if self.history.is_empty() {
            return;
        }
        let idx = match self.recall {
            None => self.history.len() - 1,
            Some(0) => 0,
            Some(i) => i - 1,
        };
        self.recall = Some(idx);
        self.input = self.history[idx].clone();
    }

    pub fn recall_next(&mut self) {
        match self.recall {
            Some(i) if i + 1 < self.history.len() => {
                self.recall = Some(i + 1);
                self.input = self.history[i + 1].clone();
            }
            _ => {
                self.recall = None;
                self.input.clear();
            }
        }
    }

    pub fn escape(&mut self) {
        match self.mode {
            Mode::Password => {
                self.mode = Mode::Normal;
                self.pending = Pending::None;
                self.input.clear();
                self.push(Kind::Dim, "password entry cancelled");
            }
            Mode::Setup => {
                self.mode = Mode::Normal;
                self.setup = None;
                self.input.clear();
                self.push(Kind::Dim, "setup closed; nothing was changed");
            }
            Mode::Normal => {
                if self.run_active() {
                    self.stop_run();
                } else if self.agent.is_some() {
                    self.stop_agent();
                } else {
                    self.input.clear();
                }
            }
        }
    }

    pub fn ctrl_c(&mut self) {
        if !self.input.is_empty() {
            self.input.clear();
            self.exit_armed = None;
            return;
        }
        match self.exit_armed {
            Some(t) if t.elapsed() < Duration::from_secs(2) => self.quit = true,
            _ => {
                self.exit_armed = Some(Instant::now());
                self.push(Kind::Dim, "press Ctrl+C again to exit");
            }
        }
    }

    pub fn ctrl_d(&mut self) {
        if self.input.is_empty() {
            self.quit = true;
        }
    }

    pub fn clear_screen(&mut self) {
        self.rows.clear();
        self.push(Kind::Dim, "screen cleared");
    }

    pub fn submit(&mut self, rt: &Runtime) {
        let text = std::mem::take(&mut self.input);
        match self.mode {
            Mode::Password => {
                self.finish_password(text, rt);
                return;
            }
            Mode::Setup => {
                self.setup_submit(text.trim().to_string());
                return;
            }
            Mode::Normal => {}
        }
        let trimmed = text.trim().to_string();
        if trimmed.is_empty() {
            return;
        }
        self.recall = None;
        self.history.push(trimmed.clone());
        self.push(Kind::User, format!("› {trimmed}"));
        match trimmed.strip_prefix('/') {
            Some(rest) => {
                let mut parts = rest.splitn(2, char::is_whitespace);
                let name = format!("/{}", parts.next().unwrap_or(""));
                let args = parts.next().unwrap_or("").trim().to_string();
                self.execute(rt, &name, &args);
            }
            None => self.start_agent(rt, &trimmed),
        }
    }

    fn execute(&mut self, rt: &Runtime, name: &str, args: &str) {
        let Some(cmd) = commands::resolve(name) else {
            match commands::nearest(name) {
                Some(c) => self.push(Kind::Err, format!("unknown command {name}. Did you mean {}?", c.name)),
                None => self.push(Kind::Err, format!("unknown command {name}. Type /help.")),
            }
            return;
        };
        match cmd.name {
            "/scan" => self.scan(rt, args),
            "/setup" => self.begin_setup(false),
            "/login" => self.login_cmd(args),
            "/auth" => self.auth_cmd(args),
            "/findings" => self.findings_cmd(args),
            "/timeline" => self.timeline_cmd(args),
            "/runs" => self.runs_cmd(args),
            "/agents" => self.agents_cmd(),
            "/config" => self.config_cmd(args),
            "/theme" => self.theme_cmd(args),
            "/models" | "/providers" => self.push(Kind::Dim, "Not applicable: the native engine calls no language model, so there are no models or providers to choose."),
            "/status" => self.status_cmd(),
            "/health" => self.health_cmd(),
            "/help" => self.help(),
            "/new" => {
                self.run = None;
                self.rows.clear();
                self.password = None;
                let rows = welcome_rows(&self.prefs, &self.db, false);
                self.rows.extend(rows);
                self.push(Kind::Dim, "fresh session. Saved defaults and runs are kept.");
            }
            "/clear" => self.clear_screen(),
            "/copy" => self.copy_cmd(),
            "/exit" => self.quit = true,
            "/model" => self.model_cmd(args),
            "/key" => self.key_cmd(args),
            other => self.push(Kind::Err, format!("{other} is not implemented")),
        }
    }

    fn help(&mut self) {
        self.push(Kind::Title, "Commands");
        for cmd in COMMANDS.iter().filter(|c| crate::commands::listed(c)) {
            let usage = if cmd.args.is_empty() { cmd.name.to_string() } else { format!("{} {}", cmd.name, cmd.args) };
            self.push(Kind::Plain, format!("  {usage:<42} {}", cmd.desc));
        }
        self.push(Kind::Title, "Keys");
        self.push(Kind::Plain, "  Enter run · Tab complete · ↑↓ menu or history · PgUp/PgDn scroll");
        self.push(Kind::Plain, "  Esc stop a running assessment, or clear the prompt");
        self.push(Kind::Plain, "  Ctrl+C clear the prompt; press twice to exit · Ctrl+D exit · Ctrl+L clear screen");
    }

    // ---- setup -------------------------------------------------------------

    pub fn begin_setup(&mut self, first_run: bool) {
        if self.run_active() {
            self.push(Kind::Warn, "stop the running assessment before changing setup");
            return;
        }
        self.setup = Some(SetupDraft { step: SetupStep::Target, draft: self.prefs.clone(), first_run });
        self.mode = Mode::Setup;
        self.input.clear();
        self.push(Kind::Title, if first_run { "Welcome. Let's set your defaults." } else { "Setup" });
        self.push(Kind::Dim, "Press Enter to keep a value shown in brackets. Esc leaves setup without saving.");
        self.prompt_setup_step();
    }

    fn setup_prompt(step: SetupStep, draft: &Prefs) -> String {
        match step {
            SetupStep::Target => format!("Default target URL [{}]", draft.default_target),
            SetupStep::Ports => format!("Default ports, e.g. 3000 or 80,443 [{}]", draft.ports.clone().unwrap_or_else(|| "target port".into())),
            SetupStep::LoginAsk => format!("Log in before scans? y/n [{}]", if draft.login.is_some() { "y" } else { "n" }),
            SetupStep::LoginUrl => format!("Login URL [{}]", draft.login.as_ref().map(|l| l.url.clone()).unwrap_or_default()),
            SetupStep::LoginUser => format!("Login user [{}]", draft.login.as_ref().map(|l| mask_account(&l.user)).unwrap_or_default()),
            SetupStep::LoginField => format!("Field name for the user in the login body [{}]", draft.login.as_ref().map(|l| l.user_field.clone()).unwrap_or_else(|| "username".into())),
            SetupStep::Theme => format!("Theme: ember, light or dracula [{}]", draft.theme),
        }
    }

    fn prompt_setup_step(&mut self) {
        if let Some(setup) = self.setup.as_ref() {
            let text = Self::setup_prompt(setup.step, &setup.draft);
            self.push(Kind::Accent, text);
        }
    }

    fn setup_submit(&mut self, answer: String) {
        let Some(mut setup) = self.setup.take() else {
            self.mode = Mode::Normal;
            return;
        };
        let mut next = match setup.step {
            SetupStep::Target => {
                if !answer.is_empty() {
                    match Url::parse(&answer) {
                        Ok(u) if matches!(u.scheme(), "http" | "https") => setup.draft.default_target = answer.clone(),
                        _ => {
                            self.push(Kind::Err, "enter a full http:// or https:// URL");
                            self.setup = Some(setup);
                            self.prompt_setup_step();
                            return;
                        }
                    }
                }
                Some(SetupStep::Ports)
            }
            SetupStep::Ports => {
                if !answer.is_empty() {
                    if let Err(e) = dc_engine::ports::parse_spec(&answer) {
                        self.push(Kind::Err, e);
                        self.setup = Some(setup);
                        self.prompt_setup_step();
                        return;
                    }
                    setup.draft.ports = Some(answer.clone());
                }
                Some(SetupStep::LoginAsk)
            }
            SetupStep::LoginAsk => {
                let yes = answer.is_empty() && setup.draft.login.is_some() || answer.eq_ignore_ascii_case("y");
                if yes {
                    if setup.draft.login.is_none() {
                        setup.draft.login = Some(SavedLogin { url: String::new(), user: String::new(), user_field: "username".into(), token_pointer: "/token".into() });
                    }
                    Some(SetupStep::LoginUrl)
                } else {
                    setup.draft.login = None;
                    Some(SetupStep::Theme)
                }
            }
            SetupStep::LoginUrl => {
                if let Some(login) = setup.draft.login.as_mut() {
                    if !answer.is_empty() {
                        if Url::parse(&answer).is_err() {
                            self.push(Kind::Err, "enter a full URL");
                            self.setup = Some(setup);
                            self.prompt_setup_step();
                            return;
                        }
                        login.url = answer.clone();
                    }
                    if login.url.is_empty() {
                        self.push(Kind::Err, "a login needs a URL");
                        self.setup = Some(setup);
                        self.prompt_setup_step();
                        return;
                    }
                }
                Some(SetupStep::LoginUser)
            }
            SetupStep::LoginUser => {
                if let Some(login) = setup.draft.login.as_mut() {
                    if !answer.is_empty() {
                        login.user = answer.clone();
                    }
                    if login.user.is_empty() {
                        self.push(Kind::Err, "a login needs a user");
                        self.setup = Some(setup);
                        self.prompt_setup_step();
                        return;
                    }
                }
                Some(SetupStep::LoginField)
            }
            SetupStep::LoginField => {
                if let Some(login) = setup.draft.login.as_mut() {
                    if !answer.is_empty() {
                        login.user_field = answer.clone();
                    }
                }
                Some(SetupStep::Theme)
            }
            SetupStep::Theme => {
                if !answer.is_empty() {
                    if !matches!(answer.as_str(), "ember" | "light" | "dracula") {
                        self.push(Kind::Err, "choose ember, light or dracula");
                        self.setup = Some(setup);
                        self.prompt_setup_step();
                        return;
                    }
                    setup.draft.theme = answer.clone();
                }
                None
            }
        };
        match next.take() {
            Some(step) => {
                setup.step = step;
                self.setup = Some(setup);
                self.prompt_setup_step();
            }
            None => self.finish_setup(setup.draft),
        }
    }

    fn finish_setup(&mut self, draft: Prefs) {
        self.mode = Mode::Normal;
        self.setup = None;
        match config::save(&self.prefs_path, &draft) {
            Ok(()) => {
                self.prefs = draft;
                self.push(Kind::Ok, format!("saved to {}", self.prefs_path.display()));
                self.push(Kind::Dim, "Never saved. Asked once per session, before the first scan that needs it.");
            }
            Err(e) => self.push(Kind::Err, format!("setup not saved: {e}")),
        }
    }

    fn save_prefs(&mut self) {
        if let Err(e) = config::save(&self.prefs_path, &self.prefs) {
            self.push(Kind::Err, format!("not saved: {e}"));
        }
    }

    // ---- passwords ---------------------------------------------------------

    fn finish_password(&mut self, secret: String, rt: &Runtime) {
        self.mode = Mode::Normal;
        if secret.is_empty() {
            self.push(Kind::Err, "empty password; nothing was set");
            self.pending = Pending::None;
            return;
        }
        if let Pending::Key(provider) = std::mem::replace(&mut self.pending, Pending::None) {
            self.prefs.api_keys.insert(provider.clone(), secret);
            self.save_prefs();
            self.push(Kind::Ok, format!("key stored for {provider}; use /key show to check it"));
            return;
        }
        self.password = Some(secret);
        self.push(Kind::Ok, "password received (kept in memory for this session)");
        if let Pending::Scan(args) = std::mem::replace(&mut self.pending, Pending::None) {
            self.scan(rt, &args);
        }
    }

    fn ask_password(&mut self, pending: Pending) {
        self.mode = Mode::Password;
        self.pending = pending;
        let who = self.prefs.login.as_ref().map(|l| mask_account(&l.user)).unwrap_or_default();
        self.push(Kind::Accent, format!("password for {who} (typed input is hidden)"));
    }

    fn login_config(&self) -> Option<LoginConfig> {
        let saved = self.prefs.login.as_ref()?;
        let url = Url::parse(&saved.url).ok()?;
        Some(LoginConfig {
            url,
            json: true,
            user_field: saved.user_field.clone(),
            pass_field: "password".into(),
            username: saved.user.clone(),
            password: self.password.clone()?,
            token_pointer: saved.token_pointer.clone(),
        })
    }

    fn login_cmd(&mut self, args: &str) {
        let args = args.trim();
        if args == "off" {
            self.prefs.login = None;
            self.password = None;
            self.save_prefs();
            self.push(Kind::Ok, "login removed; the password is forgotten");
            return;
        }
        let parts: Vec<&str> = args.split_whitespace().collect();
        if parts.len() < 2 {
            self.push(Kind::Err, "usage: /login <url> <user> [user-field]   or /login off");
            return;
        }
        if Url::parse(parts[0]).is_err() {
            self.push(Kind::Err, "the login URL is not valid");
            return;
        }
        self.prefs.login = Some(SavedLogin {
            url: parts[0].to_string(),
            user: parts[1].to_string(),
            user_field: parts.get(2).copied().unwrap_or("username").to_string(),
            token_pointer: self.prefs.login.as_ref().map(|l| l.token_pointer.clone()).unwrap_or_else(|| "/token".into()),
        });
        self.password = None;
        self.save_prefs();
        self.push(Kind::Ok, format!("login saved for {}", mask_account(parts[1])));
        self.ask_password(Pending::None);
    }

    fn auth_cmd(&mut self, args: &str) {
        let args = args.trim();
        if args == "off" {
            self.manual = AuthSetup::default();
            self.push(Kind::Ok, "session credentials cleared");
        } else if args == "show" || args.is_empty() {
            self.push(Kind::Dim, format!("session credentials: {} header(s), {} cookie(s); values hidden", self.manual.headers.len(), self.manual.cookies.len()));
        } else if let Some(rest) = args.strip_prefix("cookie ") {
            match rest.split_once('=') {
                Some((n, v)) if !n.trim().is_empty() => {
                    self.manual.cookies.push((n.trim().into(), v.trim().into()));
                    self.push(Kind::Ok, format!("cookie {} added (value hidden)", n.trim()));
                }
                _ => self.push(Kind::Err, "usage: /auth cookie name=value"),
            }
        } else if let Some(rest) = args.strip_prefix("header ") {
            match rest.split_once(':') {
                Some((n, v)) if !n.trim().is_empty() => {
                    self.manual.headers.push((n.trim().into(), v.trim().into()));
                    self.push(Kind::Ok, format!("header {} added (value hidden)", n.trim()));
                }
                _ => self.push(Kind::Err, "usage: /auth header 'Name: value'"),
            }
        } else {
            self.push(Kind::Err, "usage: /auth cookie name=value | header 'Name: value' | off | show");
        }
    }

    // ---- assessments -------------------------------------------------------

    fn scan(&mut self, rt: &Runtime, args: &str) {
        if self.run_active() {
            self.push(Kind::Warn, "an assessment is already running; press Esc to stop it first");
            return;
        }
        let mut target_text: Option<String> = None;
        let mut ports_text: Option<String> = self.prefs.ports.clone();
        let mut authorized = false;
        for token in args.split_whitespace() {
            if token == "--authorized" {
                authorized = true;
            } else if target_text.is_none() {
                target_text = Some(token.to_string());
            } else {
                ports_text = Some(token.to_string());
            }
        }
        let target_text = target_text.unwrap_or_else(|| self.prefs.default_target.clone());
        let needs_password = self.prefs.login.is_some() && self.password.is_none();
        if needs_password {
            self.ask_password(Pending::Scan(args.to_string()));
            return;
        }
        let config = match self.build_config(&target_text, ports_text, authorized) {
            Ok(c) => c,
            Err(e) => {
                self.push(Kind::Err, e);
                return;
            }
        };
        let target = config.target.to_string();
        let ports_label = config.ports.iter().map(u16::to_string).collect::<Vec<_>>().join(",");
        let (tx, rx) = unbounded_channel();
        let task = rt.spawn(async move { dc_engine::run(config, Some(tx)).await });
        self.push(Kind::Title, format!("● Assessing {target}"));
        self.push(Kind::Dim, format!("  ports {ports_label} · scope {} · esc to stop", target_host(&target)));
        self.run = Some(RunState {
            target,
            status: RunStatus::Running,
            phase: "starting".into(),
            started: Instant::now(),
            elapsed: None,
            agents: BTreeMap::new(),
            findings: Vec::new(),
            requests: 0,
            recorded: None,
            rx: Some(rx),
            task: Some(task),
        });
    }

    fn build_config(&self, target_text: &str, ports_text: Option<String>, authorized: bool) -> Result<Config, String> {
        let target = Url::parse(target_text).map_err(|e| format!("bad target URL: {e}"))?;
        if !matches!(target.scheme(), "http" | "https") {
            return Err("the target must start with http:// or https://".into());
        }
        let host = target.host_str().ok_or("the target has no host")?.to_string();
        if !is_local(&host) && !authorized {
            return Err(format!("{host} is not local. Add --authorized to confirm you have written permission to test it."));
        }
        let ports = match ports_text.as_deref() {
            None => vec![target.port_or_known_default().unwrap_or(80)],
            Some(spec) => dc_engine::ports::parse_spec(spec)?,
        };
        let login = if self.prefs.login.is_some() { self.login_config() } else { None };
        let auth = AuthSetup { login, headers: self.manual.headers.clone(), cookies: self.manual.cookies.clone() };
        let p = &self.prefs;
        Ok(Config {
            target,
            scope: Scope::parse(std::slice::from_ref(&host)),
            scope_summary: host,
            ports,
            max_requests: p.max_requests,
            concurrency: p.concurrency,
            per_host: 4,
            timeout: Duration::from_secs(p.timeout_secs),
            max_pages: p.max_pages,
            max_depth: p.max_depth,
            inject_agents: p.inject_agents,
            auth,
        })
    }

    pub fn stop_run(&mut self) {
        let Some(run) = self.run.as_mut() else {
            return;
        };
        if run.status != RunStatus::Running {
            return;
        }
        if let Some(task) = run.task.as_ref() {
            task.abort();
        }
        run.status = RunStatus::Stopped;
        run.elapsed = Some(run.started.elapsed());
        let found = run.findings.len();
        self.push(Kind::Warn, format!("■ Stopped with Esc. Nothing was recorded; {found} finding(s) above were confirmed before the stop."));
    }

    pub fn tick(&mut self, rt: &Runtime) {
        self.frame = self.frame.wrapping_add(1);
        self.tick_agent(rt);
        let Some(mut run) = self.run.take() else {
            return;
        };
        let mut out: Vec<Row> = Vec::new();
        if let Some(mut rx) = run.rx.take() {
            while let Ok(event) = rx.try_recv() {
                apply_event(&mut run, &mut out, event);
            }
            run.rx = Some(rx);
        }
        let finished = run.task.as_ref().is_some_and(|t| t.is_finished());
        if finished && run.status == RunStatus::Running {
            if let Some(task) = run.task.take() {
                run.elapsed = Some(run.started.elapsed());
                run.rx = None;
                match rt.block_on(task) {
                    Ok(Ok(report)) => {
                        run.status = RunStatus::Done;
                        match self.record(&report) {
                            Ok(id) => {
                                run.recorded = Some(id);
                                let (h, m, l) = count_sev(&run.findings);
                                out.push(Row { kind: Kind::Ok, text: format!("✓ Assessment finished · {} findings ({h} high, {m} medium, {l} low) · recorded #{id}", run.findings.len()) });
                            }
                            Err(e) => out.push(Row { kind: Kind::Err, text: format!("assessment finished but was not recorded: {e}") }),
                        }
                    }
                    Ok(Err(e)) => {
                        run.status = RunStatus::Failed;
                        out.push(Row { kind: Kind::Err, text: format!("✗ Assessment failed: {e}") });
                    }
                    Err(_) => {
                        run.status = RunStatus::Stopped;
                        out.push(Row { kind: Kind::Warn, text: "assessment ended without a report".into() });
                    }
                }
            }
        }
        self.run = Some(run);
        self.rows.extend(out);
    }

    fn record(&self, report: &RunReport) -> Result<i64, String> {
        let mut store = Store::open(&self.db).map_err(|e| format!("{}: {e}", self.db.display()))?;
        store.record_run(report, &report.scope).map_err(|e| e.to_string())
    }

    fn open_store(&self) -> Result<Store, String> {
        Store::open(&self.db).map_err(|e| format!("{}: {e}", self.db.display()))
    }

    fn findings_cmd(&mut self, args: &str) {
        if let Some(id) = parse_id(args) {
            match self.open_store().and_then(|s| s.get_run(id).map_err(|e| e.to_string())) {
                Ok(Some(detail)) => {
                    let views: Vec<FindingView> = detail.findings.iter().map(stored_view).collect();
                    self.print_findings(&format!("run #{id}"), &views);
                }
                Ok(None) => self.push(Kind::Err, format!("no run #{id}")),
                Err(e) => self.push(Kind::Err, e),
            }
            return;
        }
        if let Some(views) = self.run.as_ref().map(|r| r.findings.clone()) {
            self.print_findings("this session", &views);
            return;
        }
        let latest = self.open_store().and_then(|store| {
            let runs = store.list_runs(1).map_err(|e| e.to_string())?;
            let Some(summary) = runs.into_iter().next() else {
                return Ok(None);
            };
            let detail = store.get_run(summary.id).map_err(|e| e.to_string())?;
            Ok(detail.map(|d| (summary.id, d)))
        });
        match latest {
            Ok(Some((id, detail))) => {
                let views: Vec<FindingView> = detail.findings.iter().map(stored_view).collect();
                self.print_findings(&format!("latest run #{id}"), &views);
            }
            Ok(None) => self.push(Kind::Dim, "no assessment yet. Start one with /scan"),
            Err(e) => self.push(Kind::Err, e),
        }
    }

    fn print_findings(&mut self, label: &str, views: &[FindingView]) {
        self.push(Kind::Title, format!("Verified findings · {label} · {}", views.len()));
        if views.is_empty() {
            self.push(Kind::Dim, "  none. Each finding listed here was confirmed by a check.");
            return;
        }
        for f in views {
            self.push(Kind::Sev(f.severity), format!("  ● {:<6} {}", sev_label(f.severity), f.title));
            let param = f.param.as_ref().map(|p| format!("  (param {p})")).unwrap_or_default();
            self.push(Kind::Dim, format!("    {}{param}", f.url));
            self.push(Kind::Dim, format!("    {}  ·  {}  ·  status {}", f.check, f.agent, f.status));
            self.push(Kind::Dim, format!("    request  {}", truncate(&f.request, 150)));
            self.push(Kind::Dim, format!("    evidence {}", truncate(&f.excerpt, 180)));
        }
    }

    fn timeline_cmd(&mut self, args: &str) {
        if let Some(id) = parse_id(args) {
            let detail = match self.open_store().and_then(|s| s.get_run(id).map_err(|e| e.to_string())) {
                Ok(Some(d)) => d,
                Ok(None) => return self.push(Kind::Err, format!("no run #{id}")),
                Err(e) => return self.push(Kind::Err, e),
            };
            let report: serde_json::Value = serde_json::from_str(&detail.report_json).unwrap_or(serde_json::Value::Null);
            self.push(Kind::Title, format!("Timeline · run #{id}"));
            let agents = report.get("agents").and_then(|a| a.as_array()).cloned().unwrap_or_default();
            for agent in agents {
                let name = agent.get("name").and_then(|v| v.as_str()).unwrap_or("?");
                let status = agent.get("status").and_then(|v| v.as_str()).unwrap_or("?");
                let requests = agent.get("requests").and_then(|v| v.as_u64()).unwrap_or(0);
                let findings = agent.get("findings").and_then(|v| v.as_u64()).unwrap_or(0);
                let ms = agent.get("elapsed_ms").and_then(|v| v.as_u64()).unwrap_or(0);
                self.push(Kind::Plain, format!("  ⎿ {name:<10} {requests:>5} req  {findings:>3} findings  {ms:>6} ms  {}", truncate(status, 48)));
            }
            return;
        }
        let rows: Option<Vec<(String, AgentRow)>> = self.run.as_ref().map(|r| r.agents.iter().map(|(k, v)| (k.clone(), v.clone())).collect());
        match rows {
            Some(rows) => {
                self.push(Kind::Title, "Timeline · this session");
                for (name, row) in rows {
                    let state = if row.done { row.status.clone() } else { "running".into() };
                    self.push(Kind::Plain, format!("  ⎿ {name:<10} {:>5} req  {:>3} findings  {:>6} ms  {}", row.requests, row.findings, row.ms, truncate(&state, 48)));
                }
            }
            None => self.push(Kind::Dim, "no assessment yet"),
        }
    }

    fn runs_cmd(&mut self, args: &str) {
        let store = match self.open_store() {
            Ok(s) => s,
            Err(e) => return self.push(Kind::Err, e),
        };
        if let Some(id) = parse_id(args) {
            match store.get_run(id) {
                Ok(Some(d)) => {
                    self.push(Kind::Title, format!("Run #{id} · {}", d.summary.target));
                    self.push(Kind::Plain, format!("  scope {} · requests {} · findings {}", d.summary.scope, d.summary.requests, d.summary.findings));
                }
                Ok(None) => self.push(Kind::Err, format!("no run #{id}")),
                Err(e) => self.push(Kind::Err, e.to_string()),
            }
            return;
        }
        match store.list_runs(20) {
            Ok(list) if list.is_empty() => self.push(Kind::Dim, "no recorded assessments yet"),
            Ok(list) => {
                self.push(Kind::Title, "Recorded assessments");
                for r in list {
                    self.push(Kind::Plain, format!("  #{:<4} {:<38} {:>6} requests  {} findings", r.id, truncate(&r.target, 38), r.requests, r.findings));
                }
            }
            Err(e) => self.push(Kind::Err, e.to_string()),
        }
    }

    fn agents_cmd(&mut self) {
        self.push(Kind::Title, "Agents");
        for (name, what) in AGENTS {
            self.push(Kind::Plain, format!("  {name:<10} {what}"));
        }
    }

    fn config_cmd(&mut self, args: &str) {
        let parts: Vec<&str> = args.split_whitespace().collect();
        if parts.is_empty() || parts == ["show"] {
            let p = self.prefs.clone();
            self.push(Kind::Title, "Settings");
            self.push(Kind::Plain, format!("  concurrency {}   max-requests {}   timeout {}s", p.concurrency, p.max_requests, p.timeout_secs));
            self.push(Kind::Plain, format!("  max-pages {}   max-depth {}   inject-agents {}", p.max_pages, p.max_depth, p.inject_agents));
            self.push(Kind::Plain, format!("  ports {}   theme {}", p.ports.clone().unwrap_or_else(|| "target port".into()), p.theme));
            return;
        }
        if parts.len() != 3 || parts[0] != "set" {
            self.push(Kind::Err, "usage: /config | /config set KEY VALUE   keys: concurrency, max-requests, timeout, max-pages, max-depth, inject-agents, ports");
            return;
        }
        let (key, value) = (parts[1], parts[2]);
        let result: Result<(), String> = match key {
            "concurrency" => ranged(value, 1, 128).map(|v| self.prefs.concurrency = v),
            "max-requests" => value.parse::<u64>().map_err(|_| "not a number".into()).and_then(|v| if (1..=1_000_000).contains(&v) { self.prefs.max_requests = v; Ok(()) } else { Err("must be 1-1000000".into()) }),
            "timeout" => ranged(value, 1, 120).map(|v| self.prefs.timeout_secs = v as u64),
            "max-pages" => ranged(value, 1, 2000).map(|v| self.prefs.max_pages = v),
            "max-depth" => ranged(value, 0, 10).map(|v| self.prefs.max_depth = v),
            "inject-agents" => ranged(value, 1, 16).map(|v| self.prefs.inject_agents = v),
            "ports" => dc_engine::ports::parse_spec(value).map(|_| self.prefs.ports = Some(value.to_string())),
            _ => Err(format!("unknown setting {key}")),
        };
        match result {
            Ok(()) => {
                self.save_prefs();
                self.push(Kind::Ok, format!("{key} set to {value}"));
            }
            Err(e) => self.push(Kind::Err, format!("{key}: {e}")),
        }
    }

    fn theme_cmd(&mut self, args: &str) {
        let name = args.trim();
        if name.is_empty() {
            self.push(Kind::Dim, format!("theme {} · choose ember, light or dracula", self.prefs.theme));
        } else if matches!(name, "ember" | "light" | "dracula") {
            self.prefs.theme = name.to_string();
            self.save_prefs();
            self.push(Kind::Ok, format!("theme {name}"));
        } else {
            self.push(Kind::Err, format!("unknown theme {name}; choose ember, light or dracula"));
        }
    }

    fn status_cmd(&mut self) {
        let line = self.run.as_ref().map(|run| {
            let elapsed = run.elapsed.unwrap_or_else(|| run.started.elapsed());
            let (h, m, l) = count_sev(&run.findings);
            (
                format!("{} · {:?} · phase {} · {}s · {} requests", run.target, run.status, run.phase, elapsed.as_secs(), run.requests),
                format!("{} findings ({h} high, {m} medium, {l} low) · agents {}/{} · recorded {}", run.findings.len(), run.agents.values().filter(|a| a.done).count(), run.agents.len(), run.recorded.map(|r| format!("#{r}")).unwrap_or_else(|| "no".into())),
            )
        });
        match line {
            Some((a, b)) => {
                self.push(Kind::Title, "Status");
                self.push(Kind::Plain, format!("  {a}"));
                self.push(Kind::Plain, format!("  {b}"));
            }
            None => self.push(Kind::Dim, "no assessment yet"),
        }
    }

    fn health_cmd(&mut self) {
        self.push(Kind::Title, "Health");
        match self.open_store() {
            Ok(store) => {
                let schema = store.schema_version().map(|v| v.to_string()).unwrap_or_else(|_| "?".into());
                self.push(Kind::Ok, format!("  ✓ run history {} (schema {schema})", self.db.display()));
            }
            Err(e) => self.push(Kind::Err, format!("  ✗ run history: {e}")),
        }
        self.push(Kind::Ok, format!("  ✓ engine {VERSION} · {} agents · no model, no external tools", AGENTS.len()));
        let login = match (&self.prefs.login, self.password.is_some()) {
            (None, _) => "not configured",
            (Some(_), true) => "password in memory",
            (Some(_), false) => "saved; password asked before the next scan",
        };
        self.push(Kind::Plain, format!("  login {login}"));
    }

    fn copy_cmd(&mut self) {
        let dir = self.db.parent().map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
        let path = dir.join(format!("transcript-{}.txt", dc_engine::model::now_ms()));
        let text: String = self.rows.iter().map(|r| format!("{}\n", r.text)).collect();
        match std::fs::create_dir_all(&dir).and_then(|_| std::fs::write(&path, text)) {
            Ok(()) => self.push(Kind::Ok, format!("transcript saved to {}", path.display())),
            Err(e) => self.push(Kind::Err, format!("could not save the transcript: {e}")),
        }
    }
}

fn target_host(target: &str) -> String {
    Url::parse(target).ok().and_then(|u| u.host_str().map(str::to_string)).unwrap_or_default()
}

fn ranged(value: &str, lo: usize, hi: usize) -> Result<usize, String> {
    let v: usize = value.parse().map_err(|_| "not a number".to_string())?;
    if (lo..=hi).contains(&v) { Ok(v) } else { Err(format!("must be {lo}-{hi}")) }
}

fn parse_id(args: &str) -> Option<i64> {
    args.trim().trim_start_matches('#').parse().ok()
}

fn apply_event(run: &mut RunState, out: &mut Vec<Row>, event: Event) {
    match event {
        Event::Phase { name } => {
            run.phase = name.clone();
            out.push(Row { kind: Kind::Dim, text: format!("  ⎿ phase {name}") });
        }
        Event::AgentStarted { agent } => {
            run.agents.entry(agent).or_default().status = "running".into();
        }
        Event::AgentFinished { agent, status, requests, findings, elapsed_ms } => {
            let row = run.agents.entry(agent.clone()).or_default();
            row.status = status.clone();
            row.done = true;
            row.requests = requests;
            row.findings = findings;
            row.ms = elapsed_ms;
            run.requests += requests;
            let kind = if status.starts_with("error") || status.starts_with("stopped") { Kind::Warn } else { Kind::Dim };
            out.push(Row { kind, text: format!("  ⎿ {agent:<10} {requests:>5} req  {findings:>3} findings  {elapsed_ms:>6} ms  {}", truncate(&status, 40)) });
        }
        Event::Finding { finding } => {
            let view = finding_view(&finding);
            out.push(Row { kind: Kind::Sev(view.severity), text: format!("  ● {:<6} {}", sev_label(view.severity), view.title) });
            out.push(Row { kind: Kind::Dim, text: format!("    {}", view.url) });
            run.findings.push(view);
        }
    }
}

impl App {
    fn model_cmd(&mut self, args: &str) {
        let parts: Vec<&str> = args.split_whitespace().collect();
        match parts.as_slice() {
            [] => {
                let p = self.prefs.clone();
                self.push(Kind::Title, "Model");
                self.push(Kind::Plain, format!("  provider {}   model {}", p.agent_provider, p.agent_model));
                self.push(Kind::Dim, "  keys come from NVIDIA_API_KEY, OPENAI_API_KEY or ANTHROPIC_API_KEY; ollama needs no key");
            }
            [provider, model] if matches!(*provider, "ollama" | "nvidia" | "openai" | "anthropic") => {
                self.prefs.agent_provider = provider.to_string();
                self.prefs.agent_model = model.to_string();
                self.save_prefs();
                self.push(Kind::Ok, format!("model set to {provider} / {model}"));
            }
            _ => self.push(Kind::Err, "usage: /model   or   /model <ollama|nvidia|openai|anthropic> <model-id>"),
        }
    }

    fn model_for_agent(&self) -> Result<dc_agent::LlmModel, String> {
        let p = &self.prefs;
        let base = |d: &str| d.to_string();
        let provider = match p.agent_provider.as_str() {
            "ollama" => dc_llm::Provider::Ollama { base_url: base("http://127.0.0.1:11434") },
            "nvidia" => dc_llm::Provider::OpenAi {
                base_url: base("https://integrate.api.nvidia.com"),
                api_key: self.key_for("nvidia", "NVIDIA_API_KEY")?,
            },
            "openai" => dc_llm::Provider::OpenAi {
                base_url: base("https://api.openai.com"),
                api_key: self.key_for("openai", "OPENAI_API_KEY")?,
            },
            "anthropic" => dc_llm::Provider::Anthropic {
                base_url: base("https://api.anthropic.com"),
                api_key: self.key_for("anthropic", "ANTHROPIC_API_KEY")?,
            },
            other => return Err(format!("unknown provider {other}")),
        };
        let max_tokens = if p.agent_provider == "nvidia" { 3000 } else { 400 };
        Ok(dc_agent::LlmModel { provider, model: p.agent_model.clone(), timeout: Duration::from_secs(300), max_tokens })
    }

    pub fn start_agent(&mut self, rt: &Runtime, objective: &str) {
        if self.agent.is_some() {
            self.push(Kind::Warn, "the agent is already working; press Esc to stop it");
            return;
        }
        let model = match self.model_for_agent() {
            Ok(m) => m,
            Err(e) => {
                self.push(Kind::Err, e);
                return;
            }
        };
        let named = objective.split_whitespace().find(|w| w.starts_with("http://") || w.starts_with("https://")).map(|w| w.trim_end_matches([',', '.', ')']).to_string());
        let target = match Url::parse(named.as_deref().unwrap_or(&self.prefs.default_target)) {
            Ok(u) => u,
            Err(_) => {
                self.push(Kind::Err, "the link is not a valid URL");
                return;
            }
        };
        if !matches!(target.host_str(), Some("localhost" | "127.0.0.1" | "::1" | "[::1]")) && !objective.contains("--authorized") {
            self.push(Kind::Err, format!("{} is not local. Add --authorized to your request to confirm you may test it.", target.host_str().unwrap_or("")));
            return;
        }
        let host = target.host_str().unwrap_or("").to_string();
        let web = match dc_engine::net::Web::new(dc_scope::Scope::parse(std::slice::from_ref(&host)), self.prefs.max_requests, 4, Duration::from_secs(8)) {
            Ok(w) => w,
            Err(e) => {
                self.push(Kind::Err, e);
                return;
            }
        };
        let objective = objective.replace("--authorized", "").trim().to_string();
        let config = dc_agent::AgentConfig {
            objective: objective.clone(),
            target: target.clone(),
            scope_summary: host.clone(),
            max_steps: 12,
            observation_chars: 2000,
            stop_on_flag: false,
            workspace: None,
            policy: dc_agent::Policy::default(),
            skills_dir: None,
            sandbox: None,
            proxy: false,
            browser: None,
            search_url: None,
            judge: false,
        };
        let (tx, rx) = unbounded_channel();
        let task = rt.spawn(async move { dc_agent::run(&config, &model, web, Some(tx), &dc_agent::DenyAll).await });
        self.push(Kind::Title, format!("● {objective}"));
        self.push(Kind::Dim, format!("  {} / {} · target {} · esc to stop", self.prefs.agent_provider, self.prefs.agent_model, target));
        self.agent = Some(AgentRun { rx, task, objective: objective.to_string(), started: Instant::now(), steps: 0, findings: 0 });
    }

    pub fn stop_agent(&mut self) {
        if let Some(run) = self.agent.take() {
            run.task.abort();
            self.push(Kind::Warn, format!("■ Stopped with Esc after {} step(s). Nothing was recorded.", run.steps));
        }
    }

    fn tick_agent(&mut self, rt: &Runtime) {
        let Some(mut run) = self.agent.take() else {
            return;
        };
        let mut out: Vec<Row> = Vec::new();
        while let Ok(event) = run.rx.try_recv() {
            match event {
                dc_agent::AgentEvent::Step(n) => {
                    run.steps = n;
                    out.push(Row { kind: Kind::Dim, text: format!("  ▸ step {n}") });
                }
                dc_agent::AgentEvent::Thought(t) if !t.is_empty() => out.push(Row { kind: Kind::Dim, text: format!("    {}", truncate(&t, 160)) }),
                dc_agent::AgentEvent::Thought(_) => {}
                dc_agent::AgentEvent::Call { tool, args } => out.push(Row { kind: Kind::Plain, text: format!("  ● {}", describe_call(&tool, &args)) }),
                dc_agent::AgentEvent::Observation(o) => out.push(Row { kind: Kind::Dim, text: format!("    ⎿ {}", truncate(&o.replace('\n', " "), 160)) }),
                dc_agent::AgentEvent::Finding(f) => {
                    run.findings += 1;
                    out.push(Row { kind: Kind::Sev(f.severity), text: format!("  ● {:<6} {}  {}", sev_label(f.severity), f.title, f.url) });
                }
                dc_agent::AgentEvent::Flag(f) => out.push(Row { kind: Kind::Ok, text: format!("  ★ flag {}", f.value) }),
                dc_agent::AgentEvent::Note(n) => out.push(Row { kind: Kind::Warn, text: format!("    note: {n}") }),
                dc_agent::AgentEvent::Done(s) => out.push(Row { kind: Kind::Ok, text: format!("✓ {}", truncate(&s, 300)) }),
            }
        }
        if run.task.is_finished() {
            let elapsed = run.started.elapsed().as_secs();
            match rt.block_on(run.task) {
                Ok(outcome) => {
                    let target = Url::parse(&self.prefs.default_target).unwrap_or_else(|_| Url::parse("http://127.0.0.1/").expect("url"));
                    let scope = target.host_str().unwrap_or("").to_string();
                    let report = dc_agent::agent::to_report(&outcome, &target, &scope, 0, 0, u128::from(elapsed) * 1000);
                    let recorded = Store::open(&self.db).ok().and_then(|mut s| s.record_run(&report, &report.scope).ok());
                    let record_note = recorded.map(|id| format!(" · recorded #{id}")).unwrap_or_default();
                    let kind = if outcome.stop == "finished" || outcome.stop == "flag captured" { Kind::Ok } else { Kind::Warn };
                    out.extend(run_report_rows(&outcome, elapsed));
                    out.push(Row { kind, text: format!("■ {} · {} steps · {} requests · {} findings · {elapsed}s{record_note}", outcome.stop, outcome.steps, outcome.requests, outcome.findings.len()) });
                }
                Err(e) => out.push(Row { kind: Kind::Err, text: format!("agent task ended: {e}") }),
            }
            self.rows.extend(out);
            return;
        }
        self.agent = Some(run);
        self.rows.extend(out);
    }
}

impl App {
    fn key_for(&self, provider: &str, env_name: &str) -> Result<String, String> {
        if let Ok(v) = std::env::var(env_name) {
            if !v.trim().is_empty() {
                return Ok(v);
            }
        }
        match self.prefs.api_keys.get(provider) {
            Some(k) if !k.is_empty() => Ok(k.clone()),
            _ => Err(format!("no {provider} key yet: type /key {provider} and paste it")),
        }
    }

    fn key_cmd(&mut self, args: &str) {
        let arg = args.trim();
        if arg.is_empty() || arg == "show" {
            self.push(Kind::Title, "API keys");
            for p in ["nvidia", "openai", "anthropic"] {
                let state = if let Some(k) = self.prefs.api_keys.get(p) {
                    format!("stored, ends {}", k.chars().rev().take(4).collect::<String>().chars().rev().collect::<String>())
                } else {
                    "not set".into()
                };
                self.push(Kind::Plain, format!("  {p:<10} {state}"));
            }
            self.push(Kind::Dim, "  ollama needs no key. An environment variable (NVIDIA_API_KEY etc.) overrides a stored key.");
            return;
        }
        if !matches!(arg, "nvidia" | "openai" | "anthropic") {
            self.push(Kind::Err, "usage: /key nvidia | openai | anthropic | show");
            return;
        }
        self.mode = Mode::Password;
        self.pending = Pending::Key(arg.to_string());
        self.push(Kind::Accent, format!("paste the {arg} API key (typed input is hidden; it is stored owner-only in your config)"));
    }
}

#[cfg(test)]
mod report_tests {
    use super::*;

    #[test]
    fn call_lines_say_what_the_agent_does_in_plain_words() {
        assert_eq!(describe_call("http", r#"{"method":"GET","url":"/rest/products/search?q=x"}"#), "http GET /rest/products/search?q=x");
        assert_eq!(describe_call("http", r#"{"url":"/a"}"#), "http GET /a");
        assert_eq!(describe_call("probe", r#"{"paths":["/a","/b"]}"#), "probe 2 path(s)");
        assert_eq!(describe_call("finding", r#"{"title":"SQL error"}"#), "record finding: SQL error");
        assert_eq!(describe_call("finish", "{}"), "finish");
    }

    #[test]
    fn the_run_report_names_the_findings_the_proof_and_the_steps() {
        let outcome = dc_agent::AgentOutcome {
            summary: "done".into(),
            stop: "finished".into(),
            steps: 1,
            findings: vec![dc_engine::Finding {
                check: "sql-error".into(),
                title: "SQL error on search".into(),
                severity: dc_engine::Severity::High,
                agent: "agent".into(),
                url: "http://127.0.0.1:3000/rest/products/search".into(),
                param: Some("q".into()),
                evidence: dc_engine::Evidence { request: "GET /x HTTP/1.1".into(), status: 500, excerpt: "SQLITE_ERROR near the query".into() },
            }],
            endpoints: vec![],
            open_ports: vec![],
            requests: 3,
            flags: vec![],
            step_log: vec![dc_agent::StepRecord { step: 1, thought: String::new(), tool: "http".into(), args: r#"{"url":"/x"}"#.into(), observation: String::new() }],
            unknowns: vec![],
            proxy_log: vec![],
            threat_model: String::new(),
            candidates: vec![],
            coverage: vec![],
            finding_notes: vec![],
            usage: Default::default(),
        };
        let text: Vec<String> = run_report_rows(&outcome, 9).into_iter().map(|r| r.text).collect();
        let all = text.join("\n");
        assert!(all.contains("Findings (1)"), "{all}");
        assert!(all.contains("SQL error on search"), "{all}");
        assert!(all.contains("proof: SQLITE_ERROR near the query"), "{all}");
        assert!(all.contains("How it was done"), "{all}");
        assert!(all.contains("http GET /x"), "{all}");
    }
}
