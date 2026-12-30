mod bench;

use clap::{Args, Parser, Subcommand};
use dc_engine::{AuthSetup, Config, Event, LoginConfig, RunReport, Severity};
use dc_scope::Scope;
use dc_store::{Store, severity_label};
use reqwest::Url;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

#[derive(Parser)]
#[command(name = "drogonclaw", version, about = "Native Rust web assessment engine: concurrent agents, verified findings")]
struct Cli {
    #[arg(long, global = true, help = "run history database (default ~/.drogonclaw-rs/runs.db)")]
    db: Option<PathBuf>,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    Tui,
    Agent(AgentArgs),
    Solve(SolveArgs),
    Agents,
    Pentest(PentestArgs),
    Bench(bench::BenchArgs),
    Runs {
        #[command(subcommand)]
        action: RunsAction,
    },
    Scope {
        #[command(subcommand)]
        action: ScopeAction,
    },
}

#[derive(Args)]
struct PentestArgs {
    target: String,
    #[arg(long, default_value = "", help = "comma-separated hosts, *.domain, IPs or CIDRs; default: the target host")]
    scope: String,
    #[arg(long, help = "ports to connect to: 80,443,8000-8100 or 'none'; default: the target's own port")]
    ports: Option<String>,
    #[arg(long, default_value_t = 5000)]
    max_requests: u64,
    #[arg(long, default_value_t = 16)]
    concurrency: usize,
    #[arg(long, default_value_t = 4)]
    per_host: usize,
    #[arg(long, default_value_t = 8)]
    timeout: u64,
    #[arg(long, default_value_t = 150)]
    max_pages: usize,
    #[arg(long, default_value_t = 3)]
    max_depth: usize,
    #[arg(long, default_value_t = 4)]
    inject_agents: usize,
    #[arg(long)]
    authorized: bool,
    #[arg(long, help = "login endpoint; the password is read from DROGONCLAW_PASSWORD, never from the command line")]
    login_url: Option<String>,
    #[arg(long, requires = "login_url")]
    login_user: Option<String>,
    #[arg(long, default_value = "username", requires = "login_url")]
    login_user_field: String,
    #[arg(long, default_value = "password", requires = "login_url")]
    login_pass_field: String,
    #[arg(long, help = "send the login as a form instead of JSON", requires = "login_url")]
    login_form: bool,
    #[arg(long, default_value = "/token", help = "JSON pointer to the token in the login response")]
    token_pointer: String,
    #[arg(long = "auth-header", help = "extra request header, e.g. 'Authorization: Bearer ...' (visible in the process list)")]
    auth_headers: Vec<String>,
    #[arg(long = "auth-cookie", help = "cookies, e.g. 'sid=abc; theme=dark' (visible in the process list)")]
    auth_cookies: Vec<String>,
    #[arg(long)]
    json: bool,
    #[arg(long)]
    no_record: bool,
}

#[derive(Args)]
struct AgentArgs {
    objective: String,
    #[arg(long)]
    target: String,
    #[arg(long, default_value = "ollama", help = "ollama, nvidia, openai or anthropic")]
    provider: String,
    #[arg(long, default_value = "phi3:mini")]
    model: String,
    #[arg(long, help = "provider base URL; defaults to the local ollama or the public API")]
    base_url: Option<String>,
    #[arg(long, default_value_t = 25)]
    max_steps: usize,
    #[arg(long, help = "output token limit per model reply; default 400 locally, 3000 for nvidia")]
    max_tokens: Option<u32>,
    #[arg(long, default_value = "", help = "comma-separated scope; default: the target host")]
    scope: String,
    #[arg(long)]
    authorized: bool,
    #[arg(long)]
    json: bool,
    #[arg(long)]
    no_record: bool,
    #[arg(long, help = "folder the agent may read, list and write, and where its shell commands run")]
    workspace: Option<PathBuf>,
    #[arg(long, num_args = 0..=1, default_missing_value = "drogonclaw/scanners:latest", help = "run shell commands in a Docker container from this image (default drogonclaw/scanners:latest, built from containers/scanners)")]
    sandbox: Option<String>,
    #[arg(long, default_value = "none", help = "container network: none (default), or a Docker network name")]
    sandbox_network: String,
    #[arg(long = "sandbox-allow", help = "with --sandbox-network scoped: a host, IP, CIDR, or host:port the container may reach (repeatable); the target is always included")]
    sandbox_allow: Vec<String>,
    #[arg(long = "sandbox-cap", help = "grant one Linux capability to the container, such as NET_RAW for nmap SYN scans (repeatable)")]
    sandbox_cap: Vec<String>,
    #[arg(long, help = "record shell traffic through a local proxy the agent can list, view and replay (needs --workspace)")]
    proxy: bool,
    #[arg(long, help = "folder of skill workflows the agent may load; default ./skills when it exists")]
    skills: Option<PathBuf>,
    #[arg(long, help = "let the agent render pages in a headless browser (the browser's traffic goes through the proxy, so scope applies)")]
    browser: bool,
    #[arg(long, help = "ask the model to pre-review shell commands the rules do not classify; a command it marks safe runs without asking you. Costs model calls")]
    judge: bool,
    #[arg(long, value_name = "USD", help = "stop the run once its model calls have cost this much; needs --price-input and --price-output (not for ollama)")]
    max_cost: Option<f64>,
    #[arg(long, value_name = "USD", help = "what the model charges per million input tokens")]
    price_input: Option<f64>,
    #[arg(long, value_name = "USD", help = "what the model charges per million output tokens")]
    price_output: Option<f64>,
    #[arg(long, help = "a SearXNG search endpoint, such as http://127.0.0.1:8888/search; queries go to this service, so pick one you trust")]
    search_url: Option<String>,
    #[arg(long, default_value = "chromium", help = "the browser program to run with --browser")]
    browser_binary: String,
    #[arg(long, help = "run shell commands directly on this machine (only without --sandbox)")]
    host_shell: bool,
}

#[derive(Args)]
struct SolveArgs {
    #[arg(help = "the challenge link, e.g. http://127.0.0.1:8080/challenge")]
    url: String,
    #[arg(long, default_value = "Solve this CTF challenge. Find the flag (flag{...} or CTF{...}), work out the vulnerability, exploit it, and stop when the flag appears in a response.")]
    objective: String,
    #[arg(long, default_value = "ollama")]
    provider: String,
    #[arg(long, default_value = "phi3:mini")]
    model: String,
    #[arg(long)]
    base_url: Option<String>,
    #[arg(long, default_value_t = 20)]
    max_steps: usize,
    #[arg(long)]
    max_tokens: Option<u32>,
    #[arg(long)]
    authorized: bool,
    #[arg(long, help = "folder for the Markdown and JSON reports")]
    report_dir: Option<PathBuf>,
    #[arg(long)]
    no_record: bool,
}

#[derive(Subcommand)]
enum RunsAction {
    List {
        #[arg(long, default_value_t = 20)]
        limit: i64,
    },
    Show {
        id: i64,
        #[arg(long)]
        json: bool,
    },
    Verify {
        id: i64,
        #[arg(long, help = "confirms written permission to send these requests again to a non-local target")]
        authorized: bool,
    },
}

#[derive(Subcommand)]
enum ScopeAction {
    Check {
        #[arg(long)]
        scope: String,
        target: String,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    if matches!(cli.command, None | Some(Command::Tui)) {
        let db = cli.db.clone().unwrap_or_else(default_db_path);
        let prefs = db.with_file_name("config.json");
        return match dc_tui::run(db, prefs) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::from(2)
            }
        };
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("error: cannot start runtime: {err}");
            return ExitCode::from(2);
        }
    };
    runtime.block_on(dispatch(cli))
}

async fn dispatch(cli: Cli) -> ExitCode {
    match cli.command {
        None | Some(Command::Tui) => ExitCode::SUCCESS,
        Some(Command::Agent(args)) => agent_command(args, cli.db).await,
        Some(Command::Solve(args)) => solve_command(args, cli.db).await,
        Some(Command::Agents) => {
            for (name, what) in dc_engine::AGENTS {
                println!("{name:<10} {what}");
            }
            ExitCode::SUCCESS
        }
        Some(Command::Pentest(args)) => pentest(args, cli.db).await,
        Some(Command::Bench(args)) => bench::bench_command(args).await,
        Some(Command::Runs { action }) => match action {
            RunsAction::Verify { id, authorized } => verify_run(id, authorized, cli.db).await,
            other => runs(other, cli.db),
        },
        Some(Command::Scope { action }) => match action {
            ScopeAction::Check { scope, target } => {
                let scope = Scope::parse(&[scope]);
                match Url::parse(&target).ok().and_then(|u| u.host_str().map(str::to_string)) {
                    Some(host) if scope.allows(&host) => {
                        println!("in scope: {host}");
                        ExitCode::SUCCESS
                    }
                    Some(host) => {
                        println!("out of scope: {host}");
                        ExitCode::from(1)
                    }
                    None => {
                        eprintln!("error: target must be a URL with a host");
                        ExitCode::from(2)
                    }
                }
            }
        },
    }
}

fn default_db_path() -> PathBuf {
    if let Some(path) = std::env::var_os("DROGONCLAW_RS_DB") {
        return PathBuf::from(path);
    }
    match std::env::var_os("HOME") {
        Some(home) => PathBuf::from(home).join(".drogonclaw-rs").join("runs.db"),
        None => PathBuf::from("drogonclaw-runs.db"),
    }
}

fn open_store(db: Option<PathBuf>) -> Result<Store, String> {
    let path = db.unwrap_or_else(default_db_path);
    Store::open(&path).map_err(|e| format!("{}: {e}", path.display()))
}

fn parse_ports(spec: &str) -> Result<Vec<u16>, String> {
    if spec.trim().eq_ignore_ascii_case("none") {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for part in spec.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let (lo, hi) = match part.split_once('-') {
            Some((a, b)) => (a.trim(), b.trim()),
            None => (part, part),
        };
        let lo: u16 = lo.parse().map_err(|_| format!("bad port {lo:?}"))?;
        let hi: u16 = hi.parse().map_err(|_| format!("bad port {hi:?}"))?;
        if lo == 0 || hi < lo {
            return Err(format!("bad port range {part:?}"));
        }
        for p in lo..=hi {
            out.push(p);
            if out.len() > 65535 {
                return Err("too many ports".into());
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

fn mask_account(account: &str) -> String {
    match account.split_once('@') {
        Some((local, domain)) => {
            let keep: String = local.chars().take(2).collect();
            format!("{keep}***@{domain}")
        }
        None => "***".to_string(),
    }
}

fn build_auth(args: &PentestArgs) -> Result<AuthSetup, String> {
    let mut setup = AuthSetup::default();
    for raw in &args.auth_headers {
        let (name, value) = raw.split_once(':').ok_or_else(|| format!("--auth-header needs 'Name: value', got {raw:?}"))?;
        let name = name.trim();
        if name.is_empty() {
            return Err("--auth-header has an empty name".into());
        }
        setup.headers.push((name.to_string(), value.trim().to_string()));
    }
    for raw in &args.auth_cookies {
        for pair in raw.split(';').map(str::trim).filter(|p| !p.is_empty()) {
            let (name, value) = pair.split_once('=').ok_or_else(|| format!("--auth-cookie needs name=value pairs, got {pair:?}"))?;
            setup.cookies.push((name.trim().to_string(), value.trim().to_string()));
        }
    }
    if let Some(url) = &args.login_url {
        let user = args.login_user.clone().ok_or("--login-url needs --login-user")?;
        let password = std::env::var("DROGONCLAW_PASSWORD").map_err(|_| "set DROGONCLAW_PASSWORD for the login (it is not accepted on the command line)".to_string())?;
        let url = Url::parse(url).map_err(|e| format!("bad --login-url: {e}"))?;
        eprintln!("[auth ] login as {} at {url}", mask_account(&user));
        setup.login = Some(LoginConfig {
            url,
            json: !args.login_form,
            user_field: args.login_user_field.clone(),
            pass_field: args.login_pass_field.clone(),
            username: user,
            password,
            token_pointer: args.token_pointer.clone(),
        });
    }
    Ok(setup)
}

fn print_event(e: &Event) {
    match e {
        Event::Phase { name } => eprintln!("[phase] {name}"),
        Event::AgentStarted { agent } => eprintln!("[start] {agent}"),
        Event::AgentFinished { agent, status, requests, findings, elapsed_ms } => {
            eprintln!("[done ] {agent:<10} {status}  requests {requests}  findings {findings}  {elapsed_ms} ms")
        }
        Event::Finding { finding } => eprintln!(
            "[find ] {:<6} {:<28} {}{}",
            severity_label(finding.severity),
            finding.check,
            finding.url,
            finding.param.as_ref().map(|p| format!("  param={p}")).unwrap_or_default()
        ),
    }
}

async fn pentest(args: PentestArgs, db: Option<PathBuf>) -> ExitCode {
    let target = match Url::parse(&args.target) {
        Ok(u) => u,
        Err(e) => {
            eprintln!("error: bad target URL: {e}");
            return ExitCode::from(2);
        }
    };
    let Some(host) = target.host_str().map(str::to_string) else {
        eprintln!("error: target has no host");
        return ExitCode::from(2);
    };
    let is_loopback = matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1" | "[::1]");
    if !is_loopback && !args.authorized {
        eprintln!("error: {host} is not a local address. This run sends attack payloads, so it needs --authorized,");
        eprintln!("       which confirms you have written permission to test this target.");
        return ExitCode::from(2);
    }
    let scope_csv = if args.scope.trim().is_empty() { host.clone() } else { args.scope.clone() };
    let scope = Scope::parse(&[scope_csv.clone()]);
    if !scope.allows(&host) {
        eprintln!("error: target {host} is out of scope ({scope_csv})");
        return ExitCode::from(2);
    }
    let ports = match args.ports.as_deref() {
        None => vec![target.port_or_known_default().unwrap_or(80)],
        Some(spec) => match parse_ports(spec) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::from(2);
            }
        },
    };
    let auth = match build_auth(&args) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let config = Config {
        target: target.clone(),
        scope,
        scope_summary: scope_csv.clone(),
        ports,
        max_requests: args.max_requests,
        concurrency: args.concurrency.max(1),
        per_host: args.per_host.max(1),
        timeout: Duration::from_secs(args.timeout.max(1)),
        max_pages: args.max_pages.max(1),
        max_depth: args.max_depth,
        inject_agents: args.inject_agents.max(1),
        auth,
    };

    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Event>();
    let printer = tokio::spawn(async move {
        while let Some(event) = rx.recv().await {
            print_event(&event);
        }
    });
    let result = dc_engine::run(config, Some(tx)).await;
    let _ = printer.await;

    let report = match result {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };

    let mut exit = ExitCode::SUCCESS;
    let mut recorded = None;
    if !args.no_record {
        match open_store(db).and_then(|mut s| s.record_run(&report, &scope_csv).map_err(|e| e.to_string())) {
            Ok(id) => recorded = Some(id),
            Err(e) => {
                eprintln!("error: run finished but was not recorded: {e}");
                exit = ExitCode::from(1);
            }
        }
    }
    if args.json {
        match serde_json::to_string_pretty(&report) {
            Ok(text) => println!("{text}"),
            Err(e) => {
                eprintln!("error: cannot encode report: {e}");
                return ExitCode::from(2);
            }
        }
    } else {
        print_summary(&report);
    }
    if let Some(id) = recorded {
        eprintln!("recorded run #{id}");
    }
    exit
}

fn print_summary(report: &RunReport) {
    println!();
    println!("target    {}", report.target);
    println!("scope     {}", report.scope);
    println!("auth      {}", report.auth);
    println!("requests  {}", report.requests);
    println!("ports     {}", if report.open_ports.is_empty() { "none open".into() } else { report.open_ports.iter().map(u16::to_string).collect::<Vec<_>>().join(", ") });
    println!("endpoints {}", report.endpoints.len());
    println!();
    println!("agents");
    for a in &report.agents {
        println!("  {:<11} {:<34} requests {:<5} findings {:<3} {} ms", a.name, truncate(&a.status, 34), a.requests, a.findings, a.elapsed_ms);
    }
    println!();
    if report.findings.is_empty() {
        println!("no verified findings");
        return;
    }
    println!("verified findings ({})", report.findings.len());
    for f in &report.findings {
        let label = match f.severity {
            Severity::High => "HIGH",
            Severity::Medium => "MEDIUM",
            Severity::Low => "LOW",
            Severity::Info => "INFO",
        };
        println!("  {label:<6} {}", f.title);
        println!("         url      {}{}", f.url, f.param.as_ref().map(|p| format!("  (param {p})")).unwrap_or_default());
        println!("         check    {}  agent {}", f.check, f.agent);
        println!("         request  {}", truncate(&f.evidence.request, 160));
        println!("         status   {}", f.evidence.status);
        println!("         evidence {}", truncate(&f.evidence.excerpt, 200));
    }
}

fn truncate(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let cut: String = text.chars().take(max.saturating_sub(1)).collect();
    format!("{cut}…")
}

fn provider_for(args: &AgentArgs, db: &Option<PathBuf>) -> Result<dc_llm::Provider, String> {
    provider_from(&args.provider, args.base_url.as_deref(), db)
}

fn stored_key(provider: &str, db: &Option<PathBuf>) -> Option<String> {
    let db_path = db.clone().unwrap_or_else(default_db_path);
    let text = std::fs::read_to_string(db_path.with_file_name("config.json")).ok()?;
    let value: serde_json::Value = serde_json::from_str(&text).ok()?;
    value.get("api_keys")?.get(provider)?.as_str().filter(|k| !k.is_empty()).map(str::to_string)
}

fn key_for(env: &str, provider: &str, db: &Option<PathBuf>) -> Result<String, String> {
    if let Ok(value) = std::env::var(env) {
        if !value.is_empty() {
            return Ok(value);
        }
    }
    stored_key(provider, db).ok_or_else(|| format!("set {env}, or save a key with /key {provider} in the console"))
}

fn provider_from(name: &str, base: Option<&str>, db: &Option<PathBuf>) -> Result<dc_llm::Provider, String> {
    let base_url = |default: &str| base.map(str::to_string).unwrap_or_else(|| default.to_string());
    match name {
        "ollama" => Ok(dc_llm::Provider::Ollama { base_url: base_url("http://127.0.0.1:11434") }),
        "openai" => Ok(dc_llm::Provider::OpenAi {
            base_url: base_url("https://api.openai.com"),
            api_key: key_for("OPENAI_API_KEY", "openai", db)?,
        }),
        "nvidia" => Ok(dc_llm::Provider::OpenAi {
            base_url: base_url("https://integrate.api.nvidia.com"),
            api_key: key_for("NVIDIA_API_KEY", "nvidia", db)?,
        }),
        "anthropic" => Ok(dc_llm::Provider::Anthropic {
            base_url: base_url("https://api.anthropic.com"),
            api_key: key_for("ANTHROPIC_API_KEY", "anthropic", db)?,
        }),
        other => Err(format!("unknown provider {other:?}; use ollama, nvidia, openai or anthropic")),
    }
}

async fn agent_command(args: AgentArgs, db: Option<PathBuf>) -> ExitCode {
    let target = match Url::parse(&args.target) {
        Ok(u) if matches!(u.scheme(), "http" | "https") => u,
        _ => {
            eprintln!("error: --target must be an http:// or https:// URL");
            return ExitCode::from(2);
        }
    };
    let host = target.host_str().unwrap_or("").to_string();
    let local = matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1" | "[::1]");
    if !local && !args.authorized {
        eprintln!("error: {host} is not local. The agent sends attack payloads, so add --authorized.");
        return ExitCode::from(2);
    }
    let scope_csv = if args.scope.trim().is_empty() { host.clone() } else { args.scope.clone() };
    let scope = dc_scope::Scope::parse(&[scope_csv.clone()]);
    let provider = match provider_for(&args, &db) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let default_tokens = if args.provider == "nvidia" { 3000 } else { 400 };
    let price = match (args.price_input, args.price_output) {
        (Some(input), Some(output)) if input >= 0.0 && output >= 0.0 => Some(dc_llm::Price { input_per_mtok: input, output_per_mtok: output }),
        (None, None) => None,
        _ => {
            eprintln!("error: --price-input and --price-output must be given together, as non-negative USD per million tokens");
            return ExitCode::from(2);
        }
    };
    if let Some(cap) = args.max_cost {
        if !(cap > 0.0) {
            eprintln!("error: --max-cost must be more than zero");
            return ExitCode::from(2);
        }
        if price.is_none() && args.provider != "ollama" {
            eprintln!("error: --max-cost needs --price-input and --price-output, so the cost can be measured");
            return ExitCode::from(2);
        }
    }
    let model = dc_agent::LlmModel { provider, model: args.model.clone(), timeout: Duration::from_secs(300), max_tokens: args.max_tokens.unwrap_or(default_tokens) };
    let model = dc_agent::Budgeted::new(model, price, args.max_cost);
    let web = match dc_engine::net::Web::new(scope, 5000, 4, Duration::from_secs(8)) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    if args.proxy && !args.browser && args.workspace.is_none() {
        eprintln!("error: --proxy records shell traffic, so it needs --workspace");
        return ExitCode::from(2);
    }
    if args.browser && !dc_agent::browser::binary_available(&args.browser_binary) {
        eprintln!("error: cannot run {} --version; install a Chromium-based browser or pass --browser-binary", args.browser_binary);
        return ExitCode::from(2);
    }
    if (args.proxy || args.browser) && args.sandbox.is_some() && args.sandbox_network != "host" {
        eprintln!("note: the sandbox can reach the proxy only with --sandbox-network host (or with --host-shell); scoped mode does not reach it");
    }
    if args.sandbox_network == "scoped" && args.sandbox.is_none() {
        eprintln!("error: --sandbox-network scoped needs --sandbox");
        return ExitCode::from(2);
    }
    let workspace = match workspace_setup(&args) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let config = dc_agent::AgentConfig {
        objective: args.objective.clone(),
        target: target.clone(),
        scope_summary: scope_csv.clone(),
        max_steps: args.max_steps.max(1),
        observation_chars: 2000,
        stop_on_flag: false,
        workspace: workspace.clone(),
        sandbox: workspace.as_ref().and(args.sandbox.clone()).map(|image| dc_agent::Sandbox { image, network: args.sandbox_network.clone(), add_caps: args.sandbox_cap.clone(), allow: sandbox_allow(&args, &target), ..Default::default() }),
        proxy: args.proxy || args.browser,
        browser: if args.browser { Some(args.browser_binary.clone()) } else { None },
        search_url: args.search_url.clone(),
        judge: args.judge,
        policy: dc_agent::Policy::default(),
        skills_dir: skills_folder(args.skills.as_deref()),
    };
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<dc_agent::AgentEvent>();
    let printer = tokio::spawn(async move {
        let t0 = std::time::Instant::now();
        while let Some(event) = rx.recv().await {
            match event {
                dc_agent::AgentEvent::Step(n) => eprintln!("[step {n}] +{}s", t0.elapsed().as_secs()),
                dc_agent::AgentEvent::Thought(t) if !t.is_empty() => eprintln!("  thought  {}", truncate(&t, 160)),
                dc_agent::AgentEvent::Thought(_) => {}
                dc_agent::AgentEvent::Call { tool, args } => eprintln!("  call     {tool} {}", truncate(&args, 140)),
                dc_agent::AgentEvent::Observation(o) => eprintln!("  result   {}", truncate(&o.replace('\n', " "), 160)),
                dc_agent::AgentEvent::Finding(f) => eprintln!("  FINDING  {} {} {}", dc_store::severity_label(f.severity), f.check, f.url),
                dc_agent::AgentEvent::Flag(f) => eprintln!("  FLAG     {}  (from {} at {})", f.value, f.evidence, f.url),
                dc_agent::AgentEvent::Note(n) => eprintln!("  note     {n}"),
                dc_agent::AgentEvent::Done(s) => eprintln!("[done] {s}"),
            }
        }
    });
    let started = dc_engine::model::now_ms();
    let clock = std::time::Instant::now();
    let outcome = dc_agent::run(&config, &model, web, Some(tx), &StdinApprover).await;
    let _ = printer.await;
    let report = dc_agent::agent::to_report(&outcome, &target, &scope_csv, started, dc_engine::model::now_ms(), clock.elapsed().as_millis());
    if !args.no_record {
        let path = db.clone().unwrap_or_else(default_db_path);
        let recorded = Store::open(&path).map_err(|e| e.to_string()).and_then(|mut s| s.record_run(&report, &scope_csv).map_err(|e| e.to_string()));
        match recorded {
            Ok(id) => eprintln!("recorded run #{id}"),
            Err(e) => eprintln!("error: run finished but was not recorded: {e}"),
        }
    }
    if args.json {
        match serde_json::to_string_pretty(&report) {
            Ok(text) => println!("{text}"),
            Err(e) => eprintln!("error: {e}"),
        }
    } else {
        println!("stop      {}", outcome.stop);
        println!("steps     {}", outcome.steps);
        println!("requests  {}", outcome.requests);
        println!("tokens    {} in, {} out", outcome.usage.input_tokens, outcome.usage.output_tokens);
        match price {
            Some(p) => println!("cost      ${:.4}{}", p.cost(outcome.usage), args.max_cost.map(|cap| format!(" of ${cap:.2} budget")).unwrap_or_default()),
            None if args.provider == "ollama" => println!("cost      $0.0000 (local model)"),
            None => println!("cost      unpriced (pass --price-input and --price-output)"),
        }
        let groups = dc_engine::dedup::group(&outcome.findings);
        println!("findings  {} ({} observation(s) merged by root cause)", groups.len(), outcome.findings.len());
        for g in &groups {
            let f = g.primary;
            let more = if g.merged.is_empty() { String::new() } else { format!(" (+{} merged)", g.merged.len()) };
            println!("  {} {} — {}{more}", dc_store::severity_label(f.severity), f.check, f.url);
            println!("      evidence {}", truncate(&f.evidence.excerpt, 180));
        }
        if !outcome.summary.is_empty() {
            println!("summary   {}", outcome.summary);
        }
    }
    if outcome.stop.starts_with("model error") { ExitCode::from(1) } else { ExitCode::SUCCESS }
}

fn sandbox_allow(args: &AgentArgs, target: &Url) -> Vec<String> {
    let mut entries = Vec::new();
    if let Some(host) = target.host_str() {
        entries.push(format!("{host}:{}", target.port_or_known_default().unwrap_or(80)));
    }
    entries.extend(args.sandbox_allow.iter().cloned());
    entries
}

fn skills_folder(requested: Option<&std::path::Path>) -> Option<PathBuf> {
    let dir = requested.map(PathBuf::from).unwrap_or_else(|| PathBuf::from("skills"));
    if dir.is_dir() { Some(dir) } else { None }
}

fn workspace_setup(args: &AgentArgs) -> Result<Option<PathBuf>, String> {
    match &args.workspace {
        None => {
            if args.sandbox.is_some() {
                return Err("--sandbox needs --workspace, the folder the container may use".into());
            }
            if args.host_shell {
                return Err("--host-shell needs --workspace".into());
            }
            Ok(None)
        }
        Some(dir) => {
            if args.sandbox.is_none() && !args.host_shell {
                return Err("--workspace needs --sandbox (recommended: commands run in a container) or --host-shell (commands run on this machine)".into());
            }
            if args.sandbox.is_some() && args.host_shell {
                return Err("choose one of --sandbox and --host-shell".into());
            }
            std::fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
            dir.canonicalize().map(Some).map_err(|e| format!("cannot open {}: {e}", dir.display()))
        }
    }
}

struct StdinApprover;

impl dc_agent::Approver for StdinApprover {
    async fn approve(&self, request: &dc_agent::Request) -> bool {
        let text = request.describe();
        tokio::task::spawn_blocking(move || {
            eprintln!("  APPROVE? {text}  [y/N]");
            let mut line = String::new();
            std::io::stdin().read_line(&mut line).is_ok() && matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
        })
        .await
        .unwrap_or(false)
    }

    async fn ask(&self, question: &str) -> Option<String> {
        let question = question.to_string();
        tokio::task::spawn_blocking(move || {
            eprintln!("  QUESTION {question}");
            let mut line = String::new();
            match std::io::stdin().read_line(&mut line) {
                Ok(n) if n > 0 => Some(line.trim().to_string()),
                _ => None,
            }
        })
        .await
        .ok()
        .flatten()
    }
}

async fn verify_run(id: i64, authorized: bool, db: Option<PathBuf>) -> ExitCode {
    let store = match open_store(db) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let detail = match store.get_run(id) {
        Ok(Some(d)) => d,
        Ok(None) => {
            eprintln!("error: no run #{id}");
            return ExitCode::from(2);
        }
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let base = match Url::parse(&detail.summary.target) {
        Ok(u) => u,
        Err(e) => {
            eprintln!("error: the run's target is not a URL: {e}");
            return ExitCode::from(2);
        }
    };
    let local = matches!(base.host_str(), Some("localhost" | "127.0.0.1" | "::1" | "[::1]"));
    if !local && !authorized {
        eprintln!("error: replaying requests to a non-local target needs --authorized");
        return ExitCode::from(2);
    }
    let web = match dc_engine::net::Web::new(Scope::parse(&[detail.summary.scope.clone()]), 500, 4, Duration::from_secs(10)) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let mut reproduced = 0;
    for f in &detail.findings {
        let claim = dc_engine::verify::Claim { check: f.check.clone(), request: f.request.clone(), status: f.status as u16, excerpt: f.excerpt.clone() };
        let verdict = dc_engine::verify::replay(&web, &base, &claim).await;
        if verdict == dc_engine::verify::Verdict::Reproduced {
            reproduced += 1;
        }
        let text = match &verdict {
            dc_engine::verify::Verdict::Reproduced => "REPRODUCED".to_string(),
            dc_engine::verify::Verdict::Changed { status } => format!("CHANGED (now HTTP {status})"),
            dc_engine::verify::Verdict::NotFound => "NOT FOUND (same status, the evidence text is gone)".to_string(),
            dc_engine::verify::Verdict::Unverifiable(why) => format!("UNVERIFIABLE: {why}"),
            dc_engine::verify::Verdict::Error(e) => format!("ERROR: {e}"),
        };
        println!("{:<10} {} {} — {}", f.severity, f.check, f.url, text);
    }
    println!("reproduced {reproduced} of {} finding(s); requests used {}", detail.findings.len(), web.used());
    ExitCode::SUCCESS
}

fn runs(action: RunsAction, db: Option<PathBuf>) -> ExitCode {
    let store = match open_store(db) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    match action {
        RunsAction::Verify { .. } => ExitCode::from(2),
        RunsAction::List { limit } => match store.list_runs(limit) {
            Ok(list) => {
                if list.is_empty() {
                    println!("no runs recorded");
                }
                for r in list {
                    println!("#{:<5} {:<40} requests {:<6} findings {}", r.id, truncate(&r.target, 40), r.requests, r.findings);
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::from(2)
            }
        },
        RunsAction::Show { id, json } => match store.get_run(id) {
            Ok(Some(detail)) => {
                if json {
                    println!("{}", detail.report_json);
                } else {
                    println!("run #{}  {}", detail.summary.id, detail.summary.target);
                    println!("scope {}  requests {}  findings {}", detail.summary.scope, detail.summary.requests, detail.summary.findings);
                    for f in &detail.findings {
                        println!("  {:<6} {:<28} {}", f.severity, f.check, f.url);
                    }
                }
                ExitCode::SUCCESS
            }
            Ok(None) => {
                eprintln!("error: no run #{id}");
                ExitCode::from(1)
            }
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::from(2)
            }
        },
    }
}


fn print_agent_event(event: dc_agent::AgentEvent) {
    match event {
        dc_agent::AgentEvent::Step(n) => eprintln!("[step {n}]"),
        dc_agent::AgentEvent::Thought(t) if !t.is_empty() => eprintln!("  thought  {}", truncate(&t, 160)),
        dc_agent::AgentEvent::Thought(_) => {}
        dc_agent::AgentEvent::Call { tool, args } => eprintln!("  call     {tool} {}", truncate(&args, 140)),
        dc_agent::AgentEvent::Observation(o) => eprintln!("  result   {}", truncate(&o.replace('\n', " "), 160)),
        dc_agent::AgentEvent::Finding(f) => eprintln!("  FINDING  {} {} {}", dc_store::severity_label(f.severity), f.check, f.url),
        dc_agent::AgentEvent::Flag(f) => eprintln!("  FLAG     {}  (from {} at {})", f.value, f.evidence, f.url),
        dc_agent::AgentEvent::Note(n) => eprintln!("  note     {n}"),
        dc_agent::AgentEvent::Done(s) => eprintln!("[done] {s}"),
    }
}

async fn solve_command(args: SolveArgs, db: Option<PathBuf>) -> ExitCode {
    let target = match Url::parse(&args.url) {
        Ok(u) if matches!(u.scheme(), "http" | "https") => u,
        _ => {
            eprintln!("error: the challenge link must be an http:// or https:// URL");
            return ExitCode::from(2);
        }
    };
    let host = target.host_str().unwrap_or("").to_string();
    let local = matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1" | "[::1]");
    if !local && !args.authorized {
        eprintln!("error: {host} is not local. Solving sends attack payloads, so add --authorized.");
        return ExitCode::from(2);
    }
    let provider = match provider_from(&args.provider, args.base_url.as_deref(), &db) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let default_tokens = if args.provider == "nvidia" { 3000 } else { 400 };
    let model = dc_agent::LlmModel { provider, model: args.model.clone(), timeout: Duration::from_secs(300), max_tokens: args.max_tokens.unwrap_or(default_tokens) };
    let scope = dc_scope::Scope::parse(&[host.clone()]);
    let web = match dc_engine::net::Web::new(scope, 5000, 4, Duration::from_secs(8)) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let config = dc_agent::AgentConfig {
        objective: args.objective.clone(),
        target: target.clone(),
        scope_summary: host.clone(),
        max_steps: args.max_steps.max(1),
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
    };
    eprintln!("solving {} with {} / {}", target, args.provider, args.model);
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<dc_agent::AgentEvent>();
    let printer = tokio::spawn(async move {
        while let Some(event) = rx.recv().await {
            print_agent_event(event);
        }
    });
    let started = dc_engine::model::now_ms();
    let clock = std::time::Instant::now();
    let outcome = dc_agent::run(&config, &model, web, Some(tx), &dc_agent::DenyAll).await;
    let _ = printer.await;
    let elapsed = clock.elapsed().as_millis();
    let ended = dc_engine::model::now_ms();
    let generated = format!("{ended}");
    let stem = format!("solve-{}-{}", host.replace(['.', ':'], "_"), ended);
    let report_dir = args.report_dir.clone().unwrap_or_else(|| default_db_path().parent().map(|p| p.join("reports")).unwrap_or_else(|| PathBuf::from("reports")));
    let input = dc_agent::report::ReportInput { objective: &args.objective, target: target.as_str(), scope: &host, outcome: &outcome, elapsed_ms: elapsed, generated_at: &generated };
    let written = dc_agent::report::write(&report_dir, &stem, &input);
    if !args.no_record {
        let report = dc_agent::agent::to_report(&outcome, &target, &host, started, ended, elapsed);
        let path = db.clone().unwrap_or_else(default_db_path);
        let recorded = Store::open(&path).map_err(|e| e.to_string()).and_then(|mut s| s.record_run(&report, &host).map_err(|e| e.to_string()));
        if let Err(e) = recorded {
            eprintln!("error: run finished but was not recorded: {e}");
        }
    }
    println!();
    match outcome.flags.first() {
        Some(flag) => {
            println!("RESULT  flag captured");
            println!("FLAG    {}", flag.value);
            println!("FOUND   {} · {} · {}", flag.evidence, flag.tool, flag.url);
        }
        None => println!("RESULT  no flag found ({})", outcome.stop),
    }
    println!("STEPS   {} · requests {}", outcome.steps, outcome.requests);
    if !outcome.findings.is_empty() {
        println!("FINDINGS {} verified", outcome.findings.len());
    }
    match written {
        Ok((md, json)) => {
            println!("REPORT  {}", md.display());
            println!("JSON    {}", json.display());
        }
        Err(e) => eprintln!("error: report not written: {e}"),
    }
    if outcome.flags.is_empty() { ExitCode::from(1) } else { ExitCode::SUCCESS }
}
