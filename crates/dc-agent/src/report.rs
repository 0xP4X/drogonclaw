use crate::agent::{AgentOutcome, Candidate, Coverage, Flag, FindingNote, StepRecord};
use dc_engine::{Endpoint, Finding, Severity};
use serde::Serialize;
use std::path::{Path, PathBuf};

pub struct ReportInput<'a> {
    pub objective: &'a str,
    pub target: &'a str,
    pub scope: &'a str,
    pub outcome: &'a AgentOutcome,
    pub elapsed_ms: u128,
    pub generated_at: &'a str,
}

#[derive(Serialize)]
struct JsonReport<'a> {
    objective: &'a str,
    target: &'a str,
    scope: &'a str,
    generated_at: &'a str,
    stop: &'a str,
    summary: &'a str,
    threat_model: &'a str,
    flags: &'a [Flag],
    findings: &'a [Finding],
    proxy: &'a [dc_engine::proxy::Exchange],
    finding_notes: &'a [FindingNote],
    candidates: &'a [Candidate],
    coverage: &'a [Coverage],
    endpoints: &'a [Endpoint],
    steps: &'a [StepRecord],
    requests: u64,
    elapsed_ms: u128,
    scores: Vec<Score<'a>>,
    groups: Vec<Grouped<'a>>,
}

fn severity_word(s: Severity) -> &'static str {
    match s {
        Severity::High => "High",
        Severity::Medium => "Medium",
        Severity::Low => "Low",
        Severity::Info => "Info",
    }
}

#[derive(Serialize)]
struct Grouped<'a> {
    key: String,
    primary: &'a Finding,
    merged: Vec<&'a Finding>,
}

#[derive(Serialize)]
struct Score<'a> {
    check: &'a str,
    url: &'a str,
    param: Option<&'a str>,
    severity: &'static str,
    cvss: f64,
    rating: &'static str,
    vector: &'static str,
}

fn score_of(f: &Finding) -> (&'static str, f64, &'static str) {
    let vector = dc_engine::cvss::vector_for(&f.check, f.severity);
    let score = dc_engine::cvss::base_score(vector).unwrap_or(0.0);
    (vector, score, dc_engine::cvss::rating(score))
}

fn cvss_cell(f: &Finding) -> String {
    let (_, score, rating) = score_of(f);
    format!("{score:.1} {rating}")
}

fn state_word(state: &crate::agent::CandidateState) -> &'static str {
    use crate::agent::CandidateState::*;
    match state {
        Open => "open",
        Confirmed => "confirmed",
        RuledOut => "ruled out",
        ProofGap => "proof gap",
    }
}

fn cell(text: &str) -> String {
    text.replace('|', "\\|").replace(['\n', '\r'], " ")
}

pub fn markdown(input: &ReportInput) -> String {
    let o = input.outcome;
    let mut md = String::new();
    md.push_str(&format!("# Assessment report\n\n"));
    md.push_str(&format!("- **Target:** {}\n", input.target));
    md.push_str(&format!("- **Scope:** {}\n", input.scope));
    md.push_str(&format!("- **Objective:** {}\n", input.objective));
    md.push_str(&format!("- **Generated:** {}\n", input.generated_at));
    md.push_str(&format!("- **Result:** {}\n", o.stop));
    md.push_str(&format!("- **Steps:** {} · **Requests:** {} · **Time:** {} s\n\n", o.steps, o.requests, input.elapsed_ms / 1000));

    md.push_str("## Summary\n\n");
    if o.summary.is_empty() {
        md.push_str("The run ended without a summary from the agent.\n\n");
    } else {
        md.push_str(&format!("{}\n\n", o.summary));
    }

    md.push_str("## Threat model\n\n");
    if o.threat_model.is_empty() {
        md.push_str("The agent did not record a threat model.\n\n");
    } else {
        md.push_str(&format!("{}\n\n", o.threat_model));
    }

    md.push_str("## Flags\n\n");
    if o.flags.is_empty() {
        md.push_str("No flag was captured.\n\n");
    } else {
        for flag in &o.flags {
            md.push_str(&format!("- `{}`\n  - found in {} at `{}` ({})\n", flag.value, flag.evidence, flag.url, flag.tool));
        }
        md.push('\n');
    }

    md.push_str("## Verified findings\n\n");
    if o.findings.is_empty() {
        md.push_str("No weakness was verified.\n\n");
    } else {
        let groups = dc_engine::dedup::group(&o.findings);
        md.push_str(&format!("{} weakness(es), from {} observation(s) with the same root cause merged.\n\n", groups.len(), o.findings.len()));
        md.push_str("| Severity | CVSS | Check | URL | Parameter | Evidence | Also seen as |\n|---|---|---|---|---|---|---|\n");
        for g in &groups {
            let f = g.primary;
            let also = if g.merged.is_empty() { "-".to_string() } else { g.merged.iter().map(|m| cell(&m.check)).collect::<Vec<_>>().join(", ") };
            md.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} | {} |\n",
                severity_word(f.severity),
                cvss_cell(f),
                cell(&f.check),
                cell(&f.url),
                cell(f.param.as_deref().unwrap_or("-")),
                cell(&f.evidence.excerpt.chars().take(160).collect::<String>()),
                also
            ));
        }
        md.push('\n');
    }
    if !o.finding_notes.is_empty() {
        md.push_str("### Counterevidence and confidence (agent findings)\n\n");
        for note in &o.finding_notes {
            md.push_str(&format!("- **{}** at `{}`, confidence {}: {}\n", cell(&note.check), cell(&note.url), note.confidence, note.counterevidence.replace('\n', " ")));
        }
        md.push('\n');
    }

    md.push_str("## Candidates\n\n");
    if o.candidates.is_empty() {
        md.push_str("The agent did not open any candidate.\n\n");
    } else {
        md.push_str("| ID | State | Title | Reason |\n|---|---|---|---|\n");
        for c in &o.candidates {
            md.push_str(&format!("| {} | {} | {} | {} |\n", c.id, state_word(&c.state), cell(&c.title), cell(&c.reason)));
        }
        md.push('\n');
    }

    md.push_str("## Coverage\n\n");
    if o.coverage.is_empty() {
        md.push_str("No surface was tested with a recorded check.\n\n");
    } else {
        md.push_str(&format!("{} check(s) recorded.\n\n| Surface | Check | Outcome |\n|---|---|---|\n", o.coverage.len()));
        for c in o.coverage.iter().take(200) {
            md.push_str(&format!("| {} | {} | {} |\n", cell(&c.surface), cell(&c.check), cell(&c.outcome)));
        }
        if o.coverage.len() > 200 {
            md.push_str(&format!("\n{} more check(s) are in the JSON report.\n", o.coverage.len() - 200));
        }
        md.push('\n');
    }

    md.push_str("## Attack path\n\n");
    if o.step_log.is_empty() {
        md.push_str("No steps were taken.\n\n");
    } else {
        for s in &o.step_log {
            md.push_str(&format!("### Step {}: `{}`\n\n", s.step, s.tool));
            if !s.thought.is_empty() {
                md.push_str(&format!("*{}*\n\n", s.thought.replace('\n', " ")));
            }
            if !s.args.is_empty() {
                md.push_str(&format!("Arguments: `{}`\n\n", s.args.replace('`', "'")));
            }
            let obs: String = s.observation.chars().take(400).collect();
            md.push_str(&format!("```\n{}\n```\n\n", obs));
        }
    }

    md.push_str("## Endpoints found\n\n");
    if o.endpoints.is_empty() {
        md.push_str("None recorded.\n\n");
    } else {
        for e in o.endpoints.iter().take(100) {
            let params: Vec<&str> = e.params.iter().map(String::as_str).collect();
            md.push_str(&format!("- {} `{}` params: {}\n", e.method, e.url, if params.is_empty() { "-".to_string() } else { params.join(", ") }));
        }
        md.push('\n');
    }

    md.push_str("## Notes\n\n");
    md.push_str("- Every finding and flag is backed by an observed response stored in the run. Nothing is taken from the model's own claims alone.\n");
    md.push_str("- Requests were limited to the scope above. Loopback addresses are always in scope.\n");
    md
}

pub fn json(input: &ReportInput) -> String {
    let o = input.outcome;
    let report = JsonReport {
        objective: input.objective,
        target: input.target,
        scope: input.scope,
        generated_at: input.generated_at,
        stop: &o.stop,
        summary: &o.summary,
        threat_model: &o.threat_model,
        flags: &o.flags,
        findings: &o.findings,
        proxy: &o.proxy_log,
        finding_notes: &o.finding_notes,
        candidates: &o.candidates,
        coverage: &o.coverage,
        endpoints: &o.endpoints,
        steps: &o.step_log,
        requests: o.requests,
        elapsed_ms: input.elapsed_ms,
        groups: dc_engine::dedup::group(&o.findings).into_iter().map(|g| Grouped { key: g.key, primary: g.primary, merged: g.merged }).collect(),
        scores: o
            .findings
            .iter()
            .map(|f| {
                let (vector, cvss, rating) = score_of(f);
                Score { check: &f.check, url: &f.url, param: f.param.as_deref(), severity: severity_word(f.severity), cvss, rating, vector }
            })
            .collect(),
    };
    serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".into())
}

pub fn write(dir: &Path, stem: &str, input: &ReportInput) -> Result<(PathBuf, PathBuf), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let md_path = dir.join(format!("{stem}.md"));
    let json_path = dir.join(format!("{stem}.json"));
    std::fs::write(&md_path, markdown(input)).map_err(|e| format!("cannot write {}: {e}", md_path.display()))?;
    std::fs::write(&json_path, json(input)).map_err(|e| format!("cannot write {}: {e}", json_path.display()))?;
    Ok((md_path, json_path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::AgentOutcome;

    #[test]
    fn report_lists_flags_steps_and_findings() {
        let outcome = AgentOutcome {
            summary: "captured flag{x_1}".into(),
            stop: "flag captured".into(),
            steps: 1,
            findings: vec![],
            endpoints: vec![],
            open_ports: vec![],
            requests: 2,
            flags: vec![Flag { value: "flag{x_1}".into(), evidence: "E1".into(), url: "GET /hidden".into(), tool: "http".into() }],
            step_log: vec![StepRecord { step: 1, thought: "look".into(), tool: "http".into(), args: "{}".into(), observation: "E1 GET /hidden -> 200".into() }],
            unknowns: vec![],
            proxy_log: vec![],
            threat_model: "anonymous visitor; the product search is untrusted input".into(),
            candidates: vec![Candidate { id: "C1".into(), title: "SQL injection in search".into(), state: crate::agent::CandidateState::RuledOut, reason: "quote not reproduced".into() }],
            coverage: vec![Coverage { surface: "GET /hidden".into(), check: "http".into(), outcome: "HTTP 200".into() }],
            finding_notes: vec![],
            usage: Default::default(),
        };
        let input = ReportInput { objective: "solve", target: "http://x/", scope: "x", outcome: &outcome, elapsed_ms: 3000, generated_at: "now" };
        let md = markdown(&input);
        assert!(md.contains("`flag{x_1}`"));
        assert!(md.contains("### Step 1"));
        assert!(md.contains("| C1 | ruled out |"));
        assert!(md.contains("untrusted input"));
        assert!(md.contains("| GET /hidden | http | HTTP 200 |"));
        assert!(json(&input).contains("\"flags\""));
        assert!(json(&input).contains("\"candidates\""));
    }
}
