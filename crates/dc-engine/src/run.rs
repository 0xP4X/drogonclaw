use crate::auth::{self, AuthSetup};
use crate::model::{AgentReport, Endpoint, Finding, RunReport, Severity, now_ms};
use crate::net::Web;
use crate::{access, crawl, discover, headers, inject, ports, same_origin};
use dc_scope::Scope;
use reqwest::Url;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};
use tokio::sync::mpsc::UnboundedSender;
use tokio::task::JoinSet;

#[derive(Debug, Clone)]
pub struct Config {
    pub target: Url,
    pub scope: Scope,
    pub scope_summary: String,
    pub ports: Vec<u16>,
    pub max_requests: u64,
    pub concurrency: usize,
    pub per_host: usize,
    pub timeout: Duration,
    pub max_pages: usize,
    pub max_depth: usize,
    pub inject_agents: usize,
    pub auth: AuthSetup,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Event {
    Phase { name: String },
    AgentStarted { agent: String },
    AgentFinished { agent: String, status: String, requests: u64, findings: usize, elapsed_ms: u128 },
    Finding { finding: Finding },
}

struct Outcome {
    agent: String,
    findings: Vec<Finding>,
    endpoints: Vec<Endpoint>,
    seeds: Vec<Url>,
    open_ports: Vec<u16>,
    hints: Vec<String>,
    status: String,
    requests: u64,
    elapsed: Duration,
}

impl Outcome {
    fn new(agent: &str, started: Instant) -> Outcome {
        Outcome {
            agent: agent.into(),
            findings: Vec::new(),
            endpoints: Vec::new(),
            seeds: Vec::new(),
            open_ports: Vec::new(),
            hints: Vec::new(),
            status: "ok".into(),
            requests: 0,
            elapsed: started.elapsed(),
        }
    }
}

type Tx = Option<UnboundedSender<Event>>;

fn emit(tx: &Tx, event: Event) {
    if let Some(sender) = tx {
        let _ = sender.send(event);
    }
}

fn start(tx: &Tx, name: &str) {
    emit(tx, Event::AgentStarted { agent: name.into() });
}

#[derive(Default)]
struct Collector {
    findings: Vec<Finding>,
    endpoints: BTreeMap<(String, String), Endpoint>,
    seeds: Vec<Url>,
    open_ports: BTreeSet<u16>,
    hints: BTreeSet<String>,
    agents: Vec<AgentReport>,
}

impl Collector {
    fn absorb(&mut self, o: Outcome, tx: &Tx) {
        for f in &o.findings {
            emit(tx, Event::Finding { finding: f.clone() });
        }
        emit(
            tx,
            Event::AgentFinished {
                agent: o.agent.clone(),
                status: o.status.clone(),
                requests: o.requests,
                findings: o.findings.len(),
                elapsed_ms: o.elapsed.as_millis(),
            },
        );
        self.agents.push(AgentReport {
            name: o.agent.clone(),
            status: o.status.clone(),
            requests: o.requests,
            findings: o.findings.len(),
            elapsed_ms: o.elapsed.as_millis(),
        });
        self.findings.extend(o.findings);
        for ep in o.endpoints {
            let key = (ep.method.clone(), ep.url.clone());
            match self.endpoints.get_mut(&key) {
                Some(existing) => existing.params.extend(ep.params),
                None => {
                    self.endpoints.insert(key, ep);
                }
            }
        }
        self.seeds.extend(o.seeds);
        self.open_ports.extend(o.open_ports);
        self.hints.extend(o.hints);
    }

    async fn drain(&mut self, set: &mut JoinSet<Outcome>, tx: &Tx) {
        while let Some(joined) = set.join_next().await {
            match joined {
                Ok(outcome) => self.absorb(outcome, tx),
                Err(err) => {
                    let outcome = Outcome {
                        agent: "unknown".into(),
                        status: format!("error: agent task failed: {err}"),
                        ..Outcome::new("unknown", Instant::now())
                    };
                    self.absorb(outcome, tx);
                }
            }
        }
    }
}

fn severity_rank(s: Severity) -> u8 {
    match s {
        Severity::High => 0,
        Severity::Medium => 1,
        Severity::Low => 2,
        Severity::Info => 3,
    }
}

fn dedupe_findings(findings: Vec<Finding>) -> Vec<Finding> {
    let mut seen: BTreeSet<(String, String, Option<String>)> = BTreeSet::new();
    let mut out: Vec<Finding> = findings
        .into_iter()
        .filter(|f| seen.insert((f.check.clone(), f.url.clone(), f.param.clone())))
        .collect();
    out.sort_by(|a, b| severity_rank(a.severity).cmp(&severity_rank(b.severity)).then(a.check.cmp(&b.check)).then(a.url.cmp(&b.url)));
    out
}

pub async fn run(cfg: Config, tx: Option<UnboundedSender<Event>>) -> Result<RunReport, String> {
    let started_ms = now_ms();
    if !matches!(cfg.target.scheme(), "http" | "https") {
        return Err("target must be an http or https URL".into());
    }
    let host = cfg.target.host_str().ok_or("target has no host")?.to_string();
    if !cfg.scope.allows(&host) {
        return Err(format!("target {host} is out of scope ({})", cfg.scope_summary));
    }
    let web = Web::new(cfg.scope.clone(), cfg.max_requests, cfg.per_host, cfg.timeout)?;
    let mut col = Collector::default();
    auth::apply_manual(&web, &cfg.auth);
    let authenticated = cfg.auth.is_configured();
    if let Some(login) = cfg.auth.login.clone() {
        emit(&tx, Event::Phase { name: "auth".into() });
        start(&tx, "auth");
        let t = Instant::now();
        let view = web.agent_view();
        match auth::login(&view, &login).await {
            Ok(desc) => {
                let mut o = Outcome::new("auth", t);
                o.status = format!("ok: {desc}");
                o.requests = view.used();
                o.elapsed = t.elapsed();
                col.absorb(o, &tx);
            }
            Err(e) => return Err(e),
        }
    }

    emit(&tx, Event::Phase { name: "recon".into() });
    let mut set: JoinSet<Outcome> = JoinSet::new();
    if !cfg.ports.is_empty() {
        start(&tx, "ports");
        let (h, ports_list, timeout) = (host.clone(), cfg.ports.clone(), cfg.timeout);
        set.spawn(async move {
            let t = Instant::now();
            let mut o = Outcome::new("ports", t);
            match ports::scan(&h, &ports_list, timeout, 256).await {
                Ok((ip, open)) => {
                    for port in &open {
                        o.findings.push(Finding {
                            check: "open-port".into(),
                            title: format!("Port {port} accepts TCP connections"),
                            severity: Severity::Info,
                            agent: "ports".into(),
                            url: format!("tcp://{ip}:{port}"),
                            param: None,
                            evidence: crate::model::Evidence {
                                request: format!("TCP connect {ip}:{port}"),
                                status: 0,
                                excerpt: "connection established".into(),
                            },
                        });
                    }
                    o.open_ports = open;
                }
                Err(e) => o.status = format!("error: {e}"),
            }
            o.elapsed = t.elapsed();
            o
        });
    }
    {
        start(&tx, "headers");
        let view = web.agent_view();
        let base = cfg.target.clone();
        set.spawn(async move {
            let t = Instant::now();
            let mut o = Outcome::new("headers", t);
            match headers::check(&view, &base).await {
                Ok(f) => o.findings = f,
                Err(e) => o.status = format!("error: {e}"),
            }
            o.requests = view.used();
            o.elapsed = t.elapsed();
            o
        });
    }
    {
        start(&tx, "discover");
        let view = web.agent_view();
        let base = cfg.target.clone();
        let concurrency = cfg.concurrency;
        set.spawn(async move {
            let t = Instant::now();
            let mut o = Outcome::new("discover", t);
            let d = discover::run(&view, &base, concurrency).await;
            o.findings = d.findings;
            o.endpoints = d.endpoints;
            o.seeds = d.seeds;
            if let Some(s) = d.stopped {
                o.status = format!("stopped: {s}");
            } else if d.errors > 0 {
                o.status = format!("ok, {} request errors: {}", d.errors, d.error_notes.join("; "));
            }
            o.requests = view.used();
            o.elapsed = t.elapsed();
            o
        });
    }
    col.drain(&mut set, &tx).await;

    emit(&tx, Event::Phase { name: "crawl".into() });
    let base = cfg.target.clone();
    let mut seeds: Vec<Url> = col.seeds.drain(..).filter(|u| same_origin(&base, u)).collect();
    seeds.dedup_by_key(|u| u.to_string());
    start(&tx, "crawl");
    {
        let view = web.agent_view();
        let (max_pages, max_depth, concurrency) = (cfg.max_pages, cfg.max_depth, cfg.concurrency);
        set.spawn(async move {
            let t = Instant::now();
            let mut o = Outcome::new("crawl", t);
            let c = crawl::run(&view, &base, seeds, max_pages, max_depth, concurrency).await;
            o.endpoints = c.endpoints;
            o.findings = c.findings;
            o.hints = c.redirect_hints;
            if let Some(s) = c.stopped {
                o.status = format!("stopped: {s}");
            }
            o.status = if o.status == "ok" { format!("ok: {} pages", c.pages) } else { o.status };
            o.requests = view.used();
            o.elapsed = t.elapsed();
            o
        });
    }
    col.drain(&mut set, &tx).await;

    if authenticated {
        emit(&tx, Event::Phase { name: "access".into() });
        start(&tx, "access");
        let auth_view = web.agent_view();
        let anon = web.anonymous_view();
        let endpoints: Vec<Endpoint> = col.endpoints.values().cloned().collect();
        let concurrency = cfg.concurrency;
        set.spawn(async move {
            let t = Instant::now();
            let mut o = Outcome::new("access", t);
            let a = access::run(&auth_view, &anon, endpoints, 200, concurrency).await;
            o.status = match a.stopped {
                Some(s) => format!("stopped: {s}"),
                None => format!("ok: {} endpoints compared, {} authenticated-only confirmed", a.compared, a.authenticated_only),
            };
            o.findings = a.findings;
            o.requests = auth_view.used() + anon.used();
            o.elapsed = t.elapsed();
            o
        });
        col.drain(&mut set, &tx).await;
    }

    emit(&tx, Event::Phase { name: "inject".into() });
    let candidates: Vec<Endpoint> = col
        .endpoints
        .values()
        .filter(|e| !e.params.is_empty() || e.url.to_ascii_lowercase().contains("login"))
        .cloned()
        .collect();
    let shards = cfg.inject_agents.max(1).min(candidates.len().max(1));
    let mut buckets: Vec<Vec<Endpoint>> = vec![Vec::new(); shards];
    for (i, ep) in candidates.into_iter().enumerate() {
        buckets[i % shards].push(ep);
    }
    for (i, bucket) in buckets.into_iter().enumerate() {
        if bucket.is_empty() {
            continue;
        }
        let name = format!("inject-{}", i + 1);
        start(&tx, &name);
        let view = web.agent_view();
        let concurrency = cfg.concurrency;
        let hints: Vec<String> = col.hints.iter().cloned().collect();
        set.spawn(async move {
            let t = Instant::now();
            let mut o = Outcome::new(&name, t);
            let r = inject::run(&view, &name, bucket, concurrency, hints).await;
            o.findings = r.findings;
            if let Some(s) = r.stopped {
                o.status = format!("stopped: {s}");
            }
            o.requests = view.used();
            o.elapsed = t.elapsed();
            o
        });
    }
    col.drain(&mut set, &tx).await;

    let ended_ms = now_ms();
    let requests = col.agents.iter().map(|a| a.requests).sum();
    let report = RunReport {
        target: cfg.target.to_string(),
        scope: cfg.scope_summary.clone(),
        auth: if authenticated { web.session_description() } else { "no credentials".into() },
        started_ms,
        ended_ms,
        requests,
        open_ports: col.open_ports.iter().copied().collect(),
        endpoints: col.endpoints.into_values().collect(),
        agents: col.agents,
        findings: dedupe_findings(col.findings),
    };
    Ok(report)
}
