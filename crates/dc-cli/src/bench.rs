use dc_engine::{AuthSetup, Config, Event, Finding, RunReport};
use dc_scope::Scope;
use reqwest::Url;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

#[derive(Deserialize, Clone, Debug)]
pub struct Spec {
    pub name: String,
    /// The app to test: a URL, or `build` below.
    #[serde(default)]
    pub target: Option<String>,
    /// `vulnerable` or `patched`: start that build of the bundled fixture app and test it.
    #[serde(default)]
    pub build: Option<String>,
    /// Every finding on this target is a false positive. Use it for a patched build.
    #[serde(default)]
    pub clean: bool,
    /// Checks that describe the target rather than a weakness, such as open-port. Not scored.
    #[serde(default)]
    pub ignore: Vec<String>,
    #[serde(default)]
    pub ports: Vec<u16>,
    #[serde(default = "default_requests")]
    pub max_requests: u64,
    #[serde(default)]
    pub expect: Vec<Rule>,
    #[serde(default)]
    pub forbid: Vec<Rule>,
}

fn default_requests() -> u64 {
    3000
}

#[derive(Deserialize, Serialize, Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    #[serde(default)]
    pub check: Option<String>,
    #[serde(default)]
    pub url_contains: Option<String>,
    #[serde(default)]
    pub param: Option<String>,
}

impl Rule {
    pub fn matches(&self, f: &Finding) -> bool {
        self.check.as_deref().is_none_or(|c| f.check == c)
            && self.url_contains.as_deref().is_none_or(|u| f.url.contains(u))
            && self.param.as_deref().is_none_or(|p| f.param.as_deref() == Some(p))
    }
}

#[derive(Serialize, Debug, PartialEq)]
pub struct Score {
    pub name: String,
    pub clean: bool,
    pub expected: usize,
    pub matched: usize,
    pub recall: f64,
    pub missed: Vec<Rule>,
    pub forbidden_hits: Vec<String>,
    pub unlabelled: Vec<String>,
    pub findings: usize,
    pub ignored: usize,
    pub requests: u64,
    pub elapsed_ms: i64,
    pub stop: String,
}

pub fn score(spec: &Spec, report: &RunReport) -> Score {
    let missed: Vec<Rule> = spec.expect.iter().filter(|r| !report.findings.iter().any(|f| r.matches(f))).cloned().collect();
    let matched = spec.expect.len() - missed.len();
    let recall = if spec.expect.is_empty() { 1.0 } else { matched as f64 / spec.expect.len() as f64 };
    let describe = |f: &Finding| format!("{} {} {:?}", f.check, f.url, f.param);
    let scored: Vec<&Finding> = report.findings.iter().filter(|f| !spec.ignore.contains(&f.check)).collect();
    let ignored = report.findings.len() - scored.len();
    let forbidden_hits: Vec<String> = if spec.clean {
        scored.iter().map(|f| describe(f)).collect()
    } else {
        scored.iter().filter(|f| spec.forbid.iter().any(|r| r.matches(f))).map(|f| describe(f)).collect()
    };
    let unlabelled: Vec<String> = if spec.clean {
        Vec::new()
    } else {
        scored.iter().filter(|f| !spec.expect.iter().any(|r| r.matches(f)) && !spec.forbid.iter().any(|r| r.matches(f))).map(|f| describe(f)).collect()
    };
    let stop = report.agents.iter().map(|a| a.status.clone()).collect::<Vec<_>>().join(", ");
    Score {
        name: spec.name.clone(),
        clean: spec.clean,
        expected: spec.expect.len(),
        matched,
        recall,
        missed,
        forbidden_hits,
        unlabelled,
        findings: report.findings.len(),
        ignored,
        requests: report.requests,
        elapsed_ms: report.ended_ms - report.started_ms,
        stop,
    }
}

#[derive(clap::Args)]
pub struct BenchArgs {
    #[arg(required = true, help = "benchmark spec files (JSON)")]
    pub specs: Vec<PathBuf>,
    #[arg(long, help = "print the scores as JSON")]
    pub json: bool,
    #[arg(long, help = "exit 1 if any expected finding is missing or any forbidden finding appears")]
    pub strict: bool,
}

fn load(path: &PathBuf) -> Result<Spec, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let spec: Spec = serde_json::from_str(&text).map_err(|e| format!("bad spec {}: {e}", path.display()))?;
    if spec.expect.iter().chain(spec.forbid.iter()).any(|r| r.check.is_none() && r.url_contains.is_none() && r.param.is_none()) {
        return Err(format!("{}: every rule needs check, url_contains or param", path.display()));
    }
    match (&spec.target, &spec.build) {
        (Some(_), Some(_)) => return Err(format!("{}: give a target or a build, not both", path.display())),
        (None, None) => return Err(format!("{}: give a target or a build", path.display())),
        (None, Some(build)) if dc_fixtures::Build::parse(build).is_none() => return Err(format!("{}: unknown build {build:?}; use vulnerable or patched", path.display())),
        _ => {}
    }
    Ok(spec)
}

/// The URL a spec tests. A bundled build is started once and shared by every spec that names it.
async fn resolve_target(spec: &Spec, started: &mut HashMap<String, u16>) -> Result<String, String> {
    if let Some(name) = &spec.build {
        let build = dc_fixtures::Build::parse(name).ok_or_else(|| format!("{}: unknown build {name:?}", spec.name))?;
        let port = match started.get(name) {
            Some(port) => *port,
            None => {
                let port = dc_fixtures::spawn(build).await.map_err(|e| format!("cannot start the {name} build: {e}"))?;
                started.insert(name.clone(), port);
                port
            }
        };
        return Ok(format!("http://127.0.0.1:{port}/"));
    }
    spec.target.clone().ok_or_else(|| format!("{}: needs a target or a build", spec.name))
}

async fn run_one(spec: &Spec, target: &str) -> Result<RunReport, String> {
    let target = Url::parse(target).map_err(|e| format!("{}: bad target: {e}", spec.name))?;
    let host = target.host_str().ok_or_else(|| format!("{}: target has no host", spec.name))?.to_string();
    let scope = Scope::parse(&[host.clone()]);
    let ports = if spec.ports.is_empty() { vec![target.port_or_known_default().unwrap_or(80)] } else { spec.ports.clone() };
    let config = Config {
        target,
        scope,
        scope_summary: host,
        ports,
        max_requests: spec.max_requests,
        concurrency: 8,
        per_host: 4,
        timeout: Duration::from_secs(10),
        max_pages: 40,
        max_depth: 2,
        inject_agents: 4,
        auth: AuthSetup { login: None, headers: vec![], cookies: vec![] },
    };
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Event>();
    let drain = tokio::spawn(async move { while rx.recv().await.is_some() {} });
    let result = dc_engine::run(config, Some(tx)).await;
    let _ = drain.await;
    result
}

pub async fn bench_command(args: BenchArgs) -> ExitCode {
    let mut scores = Vec::new();
    let mut failed = false;
    let mut started = HashMap::new();
    for path in &args.specs {
        let spec = match load(path) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::from(2);
            }
        };
        let target = match resolve_target(&spec, &mut started).await {
            Ok(t) => t,
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::from(2);
            }
        };
        let report = match run_one(&spec, &target).await {
            Ok(r) => r,
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::from(2);
            }
        };
        let s = score(&spec, &report);
        if !s.missed.is_empty() || !s.forbidden_hits.is_empty() {
            failed = true;
        }
        scores.push(s);
    }
    if args.json {
        println!("{}", serde_json::to_string_pretty(&scores).unwrap_or_else(|_| "[]".into()));
    } else {
        for s in &scores {
            println!("{}", s.name);
            if s.clean {
                println!("  false positives {}", s.forbidden_hits.len());
            } else {
                println!("  recall        {}/{} ({:.0}%)", s.matched, s.expected, s.recall * 100.0);
                println!("  forbidden     {}", s.forbidden_hits.len());
                println!("  unlabelled    {}", s.unlabelled.len());
            }
            println!("  findings      {} (all verified by the engine; {} ignored as target description)", s.findings, s.ignored);
            println!("  requests      {}", s.requests);
            println!("  model cost    $0.0000 (engine checks make no model calls)");
            println!("  time          {:.1} s", s.elapsed_ms as f64 / 1000.0);
            for m in &s.missed {
                println!("  MISSED        {}", serde_json::to_string(m).unwrap_or_default());
            }
            let label = if s.clean { "FALSE POSITIVE" } else { "FORBIDDEN" };
            for f in &s.forbidden_hits {
                println!("  {label:<13} {f}");
            }
            for u in &s.unlabelled {
                println!("  unlabelled    {u}");
            }
        }
    }
    if args.strict && failed { ExitCode::from(1) } else { ExitCode::SUCCESS }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dc_engine::{Evidence, Severity};

    fn finding(check: &str, url: &str, param: Option<&str>) -> Finding {
        Finding {
            check: check.into(),
            title: "t".into(),
            severity: Severity::High,
            agent: "inject-1".into(),
            url: url.into(),
            param: param.map(str::to_string),
            evidence: Evidence { request: "GET / HTTP/1.1".into(), status: 500, excerpt: "x".into() },
        }
    }

    fn report(findings: Vec<Finding>) -> RunReport {
        RunReport {
            target: "http://127.0.0.1:3000/".into(),
            scope: "127.0.0.1".into(),
            auth: "no credentials".into(),
            started_ms: 100,
            ended_ms: 2100,
            requests: 77,
            open_ports: vec![],
            endpoints: vec![],
            agents: vec![dc_engine::AgentReport { name: "inject-1".into(), status: "ok".into(), requests: 77, findings: 0, elapsed_ms: 2000 }],
            findings,
        }
    }

    fn spec(expect: Vec<Rule>, forbid: Vec<Rule>) -> Spec {
        Spec { name: "demo".into(), target: Some("http://127.0.0.1:3000/".into()), build: None, clean: false, ignore: vec![], ports: vec![], max_requests: 100, expect, forbid }
    }

    fn rule(check: &str, url: &str) -> Rule {
        Rule { check: Some(check.into()), url_contains: Some(url.into()), param: None }
    }

    #[test]
    fn recall_counts_expected_findings_that_appear() {
        let s = spec(vec![rule("sql-error", "/search"), rule("reflection", "/search")], vec![]);
        let r = report(vec![finding("sql-error", "http://127.0.0.1:3000/rest/search", Some("q"))]);
        let out = score(&s, &r);
        assert_eq!(out.matched, 1);
        assert_eq!(out.missed, vec![rule("reflection", "/search")]);
        assert!((out.recall - 0.5).abs() < 1e-9);
        assert_eq!(out.requests, 77);
        assert_eq!(out.elapsed_ms, 2000);
    }

    #[test]
    fn forbidden_findings_are_counted_and_unlisted_ones_are_unlabelled() {
        let s = spec(vec![], vec![rule("sql-error", "/static/")]);
        let r = report(vec![finding("sql-error", "http://127.0.0.1:3000/static/app.js", None), finding("headers", "http://127.0.0.1:3000/", None)]);
        let out = score(&s, &r);
        assert_eq!(out.forbidden_hits.len(), 1);
        assert_eq!(out.unlabelled.len(), 1);
        assert!((out.recall - 1.0).abs() < 1e-9);
    }

    #[test]
    fn a_param_rule_must_match_the_parameter() {
        let r = Rule { check: None, url_contains: None, param: Some("q".into()) };
        assert!(r.matches(&finding("reflection", "http://x/", Some("q"))));
        assert!(!r.matches(&finding("reflection", "http://x/", Some("id"))));
    }

    #[test]
    fn a_clean_spec_counts_every_finding_as_a_false_positive() {
        let mut s = spec(vec![], vec![]);
        s.clean = true;
        let r = report(vec![finding("headers", "http://127.0.0.1:3000/", None), finding("sql-error", "http://127.0.0.1:3000/search", Some("q"))]);
        let out = score(&s, &r);
        assert_eq!(out.forbidden_hits.len(), 2);
        assert!(out.unlabelled.is_empty());
    }

    #[test]
    fn ignored_checks_are_not_scored_as_false_positives() {
        let mut s = spec(vec![], vec![]);
        s.clean = true;
        s.ignore = vec!["open-port".into()];
        let r = report(vec![finding("open-port", "tcp://127.0.0.1:3000", None), finding("headers", "http://127.0.0.1:3000/", None)]);
        let out = score(&s, &r);
        assert_eq!(out.ignored, 1);
        assert_eq!(out.forbidden_hits.len(), 1);
    }

    #[test]
    fn a_spec_names_a_target_or_a_build_but_not_both() {
        let path = std::env::temp_dir().join(format!("dc-bench-target-{}.json", dc_engine::model::now_ms()));
        let check = |json: &str| {
            std::fs::write(&path, json).unwrap();
            load(&path)
        };
        assert!(check(r#"{"name":"x"}"#).is_err());
        assert!(check(r#"{"name":"x","target":"http://127.0.0.1/","build":"patched"}"#).is_err());
        assert!(check(r#"{"name":"x","build":"other"}"#).is_err());
        assert!(check(r#"{"name":"x","build":"patched","clean":true}"#).is_ok());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn a_spec_rule_needs_at_least_one_field() {
        let path = std::env::temp_dir().join(format!("dc-bench-{}.json", dc_engine::model::now_ms()));
        std::fs::write(&path, r#"{"name":"x","target":"http://127.0.0.1/","expect":[{}]}"#).unwrap();
        assert!(load(&path).is_err());
        let _ = std::fs::remove_file(path);
    }
}
