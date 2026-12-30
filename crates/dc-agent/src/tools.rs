use crate::actions::Action;
use crate::agent::{Coverage, FindingNote};
use crate::evidence::Ledger;
use dc_engine::checks::mask_emails;
use dc_engine::model::around;
use dc_engine::net::Resp;
use dc_engine::net::Web;
use dc_engine::{Endpoint, Evidence, Finding, Severity, crawl, headers, inject, ports};
use futures_util::StreamExt;
use reqwest::Url;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

pub const TOOL_GUIDE: &str = "\
http    {\"method\": \"GET\", \"url\": \"/path?x=1\", \"headers\": {}, \"body\": \"optional\"}
        send one request; the observation gives an evidence id such as E3
probe    {\"paths\": [\"/a\", \"/b\"]}
        GET several paths at once; each result gets an evidence id
crawl    {}
        follow links, forms and API paths of the target; lists the endpoints it finds
test     {\"url\": \"/rest/products/search\", \"method\": \"GET\", \"params\": [\"q\"]}
        run the built-in verified checks on one endpoint: reflection, SQL errors, blind SQL,
        open redirect, path traversal, template injection, stack traces, login bypass
headers  {}
        audit the security headers and cookies of the root page
port     {\"ports\": \"3000,8080\"}
        TCP connect scan of the target host (only in scope)
finding  {\"evidence\": \"E3\", \"quote\": \"exact text from that evidence\", \"check\": \"short-id\", \"title\": \"what is wrong\", \"severity\": \"high|medium|low|info\", \"counterevidence\": \"the strongest case against it\", \"confidence\": \"high|medium|low\"}
        record a weakness. It is accepted only if the quote appears in the evidence and counterevidence is given.
web_search {\"query\": \"sql injection error based payloads\"}
        search the web for a technique or a product (never the target's name); returns titles, links and snippets
browser  {\"url\": \"/app\", \"marker\": \"optional text to look for\"}
        render a page with a headless browser (its JavaScript runs); the rendered DOM becomes evidence. Needs the proxy
proxy_list {\"limit\": 20}
        list the most recent requests that shell commands sent through the proxy
proxy_view {\"id\": 3}
        show one recorded exchange (P3); its response becomes evidence you can quote in a finding
proxy_replay {\"id\": 3, \"body\": \"optional new body\"}
        send a recorded request again through the scope check and budget
parallel {\"tasks\": [{\"objective\": \"...\", \"max_steps\": 6}]}
        run up to 4 child agents at once, each on its own objective. They share the request budget and report back their findings and checks
finish   {\"summary\": \"what you found and why you stopped\"}
        stop when the objective is covered or nothing new is worth testing";

pub struct State {
    pub web: Web,
    pub base: Url,
    pub ledger: Ledger,
    pub findings: Vec<Finding>,
    pub endpoints: BTreeMap<(String, String), Endpoint>,
    pub open_ports: BTreeSet<u16>,
    pub coverage: Vec<Coverage>,
    pub finding_notes: Vec<FindingNote>,
    pub proxy: Option<dc_engine::proxy::Recorder>,
    pub proxy_addr: Option<String>,
    pub browser: Option<String>,
    pub search_url: Option<String>,
    pub searches: usize,
}

fn cover(state: &mut State, surface: String, check: &str, outcome: String) {
    state.coverage.push(Coverage { surface, check: check.to_string(), outcome });
}

pub struct Outcome {
    pub observation: String,
    pub finished: Option<String>,
}

fn text<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key).and_then(Value::as_str)
}

fn strings(args: &Value, key: &str) -> Vec<String> {
    args.get(key)
        .and_then(Value::as_array)
        .map(|items| items.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
        .unwrap_or_default()
}

fn clip(text: &str, max: usize) -> String {
    let cut: String = text.chars().take(max).collect();
    if cut.chars().count() < text.chars().count() { format!("{cut}…") } else { cut }
}

fn content_type(body: &str) -> &'static str {
    let t = body.trim_start();
    if t.starts_with('{') || t.starts_with('[') {
        "application/json"
    } else if t.contains('=') && !t.contains(' ') {
        "application/x-www-form-urlencoded"
    } else {
        "text/plain"
    }
}

pub(crate) fn add_finding(state: &mut State, f: Finding) -> bool {
    let duplicate = state.findings.iter().any(|x| x.check == f.check && x.url == f.url && x.param == f.param);
    if duplicate {
        return false;
    }
    state.findings.push(f);
    true
}

pub(crate) fn add_endpoint(state: &mut State, ep: Endpoint) {
    let key = (ep.method.clone(), ep.url.clone());
    match state.endpoints.get_mut(&key) {
        Some(existing) => existing.params.extend(ep.params),
        None => {
            state.endpoints.insert(key, ep);
        }
    }
}

pub async fn dispatch(state: &mut State, action: &Action) -> Outcome {
    let args = &action.args;
    let observation = match action.tool.as_str() {
        "http" => http(state, args).await,
        "probe" => probe(state, args).await,
        "crawl" => crawl_tool(state).await,
        "test" => test(state, args).await,
        "headers" => headers_tool(state).await,
        "port" => port(state, args).await,
        "finding" => finding(state, args),
        "browser" => browser_tool(state, args).await,
        "web_search" => web_search_tool(state, args).await,
        "proxy_list" => proxy_list(state, args),
        "proxy_view" => proxy_view(state, args),
        "proxy_replay" => proxy_replay(state, args).await,
        "finish" => {
            return Outcome { observation: String::new(), finished: Some(text(args, "summary").unwrap_or("finished").to_string()) };
        }
        other => format!("unknown tool {other:?}. Tools: http, probe, crawl, test, headers, port, finding, finish"),
    };
    Outcome { observation, finished: None }
}

async fn http(state: &mut State, args: &Value) -> String {
    let method = text(args, "method").unwrap_or("GET").to_ascii_uppercase();
    let Some(raw) = text(args, "url") else {
        return "http needs \"url\"".into();
    };
    let url = match state.base.join(raw) {
        Ok(u) => u,
        Err(e) => return format!("bad url {raw:?}: {e}"),
    };
    let headers: Vec<(String, String)> = args
        .get("headers")
        .and_then(Value::as_object)
        .map(|m| m.iter().filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string()))).collect())
        .unwrap_or_default();
    let header_refs: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let body = text(args, "body").map(str::to_string);
    let body_pair = body.as_ref().map(|b| (content_type(b), b.as_str()));
    match state.web.request(&method, &url, &header_refs, body_pair).await {
        Ok(resp) => {
            let surface = format!("{method} {url}");
            cover(state, surface, "http", format!("HTTP {}", resp.status));
            observe(state, "http", &resp)
        }
        Err(e) => format!("request not sent: {e}"),
    }
}

pub fn compact_body(body: &str) -> String {
    let trimmed = body.trim_start();
    if !(trimmed.starts_with('<') || trimmed.to_ascii_lowercase().starts_with("<!doctype")) {
        return body.to_string();
    }
    static RE_BLOCK: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    static RE_TAG: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    static RE_SPACE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let block = RE_BLOCK.get_or_init(|| regex::Regex::new(r"(?is)<(script|style|svg)\b.*?</(script|style|svg)>").expect("block regex"));
    let tag = RE_TAG.get_or_init(|| regex::Regex::new(r"(?s)<[^>]*>").expect("tag regex"));
    let space = RE_SPACE.get_or_init(|| regex::Regex::new(r"\s+").expect("space regex"));
    let no_blocks = block.replace_all(body, " ");
    let text = tag.replace_all(&no_blocks, " ");
    space.replace_all(&text, " ").trim().to_string()
}

fn observe(state: &mut State, tool: &str, resp: &Resp) -> String {
    let id = state.ledger.add(tool, resp.request.clone(), resp.status, resp.body.clone());
    format!("{id} {} -> {} ({} bytes)\n{}", resp.request, resp.status, resp.body.len(), clip(&compact_body(&resp.body), 900))
}

async fn probe(state: &mut State, args: &Value) -> String {
    let paths: Vec<String> = strings(args, "paths").into_iter().take(30).collect();
    if paths.is_empty() {
        return "probe needs \"paths\": [\"/a\", \"/b\"]".into();
    }
    let jobs: Vec<(String, Url)> = paths.iter().filter_map(|p| state.base.join(p).ok().map(|u| (p.clone(), u))).collect();
    let web = state.web.clone();
    let results: Vec<(String, Result<Resp, String>)> = futures_util::stream::iter(jobs)
        .map(move |(p, u)| {
            let w = web.clone();
            async move {
                let r = w.get(&u).await.map_err(|e| e.to_string());
                (p, r)
            }
        })
        .buffer_unordered(8)
        .collect()
        .await;
    let mut lines = Vec::new();
    for (path, result) in results {
        match result {
            Ok(resp) => {
                cover(state, format!("GET {path}"), "probe", format!("HTTP {}", resp.status));
                let id = state.ledger.add("probe", resp.request.clone(), resp.status, resp.body.clone());
                lines.push(format!("{id} GET {path} -> {} ({} bytes)", resp.status, resp.body.len()));
            }
            Err(e) => lines.push(format!("GET {path} not sent: {e}")),
        }
    }
    lines.join("\n")
}

async fn crawl_tool(state: &mut State) -> String {
    let c = crawl::run(&state.web, &state.base, vec![state.base.clone()], 40, 2, 8).await;
    let surface = state.base.to_string();
    cover(state, surface, "crawl", format!("{} endpoint(s) on {} page(s)", c.endpoints.len(), c.pages));
    for ep in c.endpoints {
        add_endpoint(state, ep);
    }
    for f in c.findings {
        add_finding(state, f);
    }
    let shown: Vec<String> = state
        .endpoints
        .values()
        .take(60)
        .map(|e| format!("{} {} params {:?}", e.method, e.url, e.params))
        .collect();
    format!("crawl: {} endpoints known ({} pages read)\n{}", state.endpoints.len(), c.pages, shown.join("\n"))
}

async fn test(state: &mut State, args: &Value) -> String {
    let Some(raw) = text(args, "url") else {
        return "test needs \"url\"".into();
    };
    let url = match state.base.join(raw) {
        Ok(u) => u,
        Err(e) => return format!("bad url {raw:?}: {e}"),
    };
    let mut bare = url.clone();
    bare.set_query(None);
    let method = text(args, "method").unwrap_or("GET").to_ascii_uppercase();
    let mut params: BTreeSet<String> = strings(args, "params")
        .into_iter()
        .map(|p| p.split('=').next().unwrap_or("").trim().to_string())
        .filter(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.'))
        .collect();
    for known in state.endpoints.values().filter(|e| e.url == bare.to_string() && e.method == method) {
        params.extend(known.params.iter().cloned());
    }
    let ep = Endpoint { method, url: bare.to_string(), params, source: "agent".into() };
    let (found, stopped) = inject::test_endpoint(&state.web, "agent", &ep, &[]).await;
    let mut lines = Vec::new();
    for f in found {
        let line = format!("verified {} at {} param {:?}", f.check, f.url, f.param);
        if add_finding(state, f) {
            lines.push(line);
        } else {
            lines.push(format!("{line} (already recorded)"));
        }
    }
    let surface = format!("{} {} {:?}", ep.method, ep.url, ep.params);
    cover(state, surface, "inject", format!("{} verified", lines.len()));
    let mut out = format!("test {} {:?}: {} verified result(s)", ep.url, ep.params, lines.len());
    for l in lines {
        out.push('\n');
        out.push_str(&l);
    }
    if let Some(s) = stopped {
        out.push_str(&format!("\nstopped early: {s}"));
    }
    out
}

async fn headers_tool(state: &mut State) -> String {
    match headers::check(&state.web, &state.base).await {
        Ok(found) => {
            let names: Vec<String> = found.iter().map(|f| f.check.clone()).collect();
            let mut added = 0;
            for f in found {
                if add_finding(state, f) {
                    added += 1;
                }
            }
            let surface = state.base.to_string();
            cover(state, surface, "headers", format!("{added} new finding(s)"));
            format!("headers: {} new finding(s): {}", added, names.join(", "))
        }
        Err(e) => format!("headers not checked: {e}"),
    }
}

async fn port(state: &mut State, args: &Value) -> String {
    let host = text(args, "host").map(str::to_string).unwrap_or_else(|| state.base.host_str().unwrap_or("").to_string());
    if !state.web.scope().allows(&host) {
        return format!("port scan refused: {host} is out of scope");
    }
    let list: Vec<u16> = match args.get("ports") {
        Some(Value::String(spec)) => match ports::parse_spec(spec) {
            Ok(p) => p,
            Err(e) => return format!("bad ports: {e}"),
        },
        Some(Value::Array(items)) => items.iter().filter_map(|v| v.as_u64().and_then(|n| u16::try_from(n).ok())).collect(),
        _ => vec![21, 22, 25, 80, 443, 3000, 3306, 5432, 8000, 8080, 8443],
    };
    if list.len() > 2048 {
        return "port scan limited to 2048 ports".into();
    }
    match ports::scan(&host, &list, Duration::from_millis(800), 128).await {
        Ok((_, open)) => {
            state.open_ports.extend(open.iter().copied());
            cover(state, host.clone(), "port", format!("{} open of {} tried", open.len(), list.len()));
            if open.is_empty() {
                format!("no open ports on {host} among {} tried", list.len())
            } else {
                format!("open ports on {host}: {}", open.iter().map(u16::to_string).collect::<Vec<_>>().join(", "))
            }
        }
        Err(e) => format!("port scan failed: {e}"),
    }
}

async fn web_search_tool(state: &mut State, args: &Value) -> String {
    let Some(endpoint) = state.search_url.clone() else {
        return "web search is not available in this run: start it with --search-url".into();
    };
    let Some(query) = text(args, "query").map(str::trim).filter(|q| !q.is_empty()) else {
        return "web_search needs \"query\"".into();
    };
    let host = state.base.host_str().unwrap_or("").to_string();
    if crate::search::mentions_target(query, &host) {
        return format!("REFUSED: the query names the target {host}. Search for the technique or the product name instead; the target stays out of third-party searches.");
    }
    if state.searches >= crate::search::MAX_SEARCHES {
        return format!("REFUSED: {} searches already used in this run", crate::search::MAX_SEARCHES);
    }
    state.searches += 1;
    match crate::search::query(&endpoint, query).await {
        Ok(hits) => format!("search {:?}: {} result(s)\n{}", query, hits.len(), crate::search::render(&hits)),
        Err(e) => format!("search failed: {e}"),
    }
}

async fn browser_tool(state: &mut State, args: &Value) -> String {
    let Some(binary) = state.browser.clone() else {
        return "browser is not available in this run: start it with --browser".into();
    };
    let Some(proxy) = state.proxy_addr.clone() else {
        return "browser needs the proxy, so that the page and its scripts stay in scope".into();
    };
    let Some(raw) = text(args, "url") else {
        return "browser needs \"url\"".into();
    };
    let url = match state.base.join(raw) {
        Ok(u) => u,
        Err(e) => return format!("bad url {raw:?}: {e}"),
    };
    let marker = text(args, "marker").map(str::to_string);
    let page = match state.web.get(&url).await {
        Ok(resp) => resp,
        Err(e) => return format!("browser not run: {e}"),
    };
    let dom = match crate::browser::render(&binary, url.as_str(), &proxy, std::time::Duration::from_secs(30)).await {
        Ok(dom) => dom,
        Err(e) => return format!("render failed: {e}"),
    };
    let id = state.ledger.add("browser", format!("RENDER GET {url}"), page.status, dom.clone());
    format!("{id} rendered {url} (HTTP {})\n{}", page.status, crate::browser::summarize(&dom, marker.as_deref()))
}

fn proxy_id(args: &Value) -> Option<usize> {
    match args.get("id") {
        Some(Value::Number(n)) => n.as_u64().map(|v| v as usize),
        Some(Value::String(s)) => s.trim().trim_start_matches(['P', 'p']).parse().ok(),
        _ => None,
    }
}

fn proxy_list(state: &State, args: &Value) -> String {
    let Some(recorder) = &state.proxy else {
        return "no proxy is running: start the run with --proxy and --workspace".into();
    };
    let all = recorder.all();
    if all.is_empty() {
        return "proxy: no traffic recorded yet".into();
    }
    let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(20).clamp(1, 200) as usize;
    let start = all.len().saturating_sub(limit);
    all[start..].iter().map(|e| format!("P{} {} {} -> {} ({})", e.id, e.method, e.url, e.status, e.note)).collect::<Vec<_>>().join("\n")
}

fn proxy_view(state: &mut State, args: &Value) -> String {
    let Some(recorder) = state.proxy.clone() else {
        return "no proxy is running: start the run with --proxy and --workspace".into();
    };
    let Some(id) = proxy_id(args) else {
        return "proxy_view needs \"id\", such as 3 for P3".into();
    };
    let Some(e) = recorder.get(id) else {
        return format!("no recorded exchange P{id}");
    };
    let request = format!("{} {}", e.method, e.url);
    let evidence = state.ledger.add("proxy", request.clone(), e.status, e.response_body.clone());
    let headers = |h: &[(String, String)]| h.iter().map(|(k, v)| format!("{k}: {v}")).collect::<Vec<_>>().join("; ");
    format!(
        "{evidence} P{id} {request} -> {} ({})\nrequest headers: {}\nrequest body: {}\nresponse headers: {}\nresponse body:\n{}",
        e.status,
        e.note,
        clip(&headers(&e.request_headers), 400),
        clip(&e.request_body, 400),
        clip(&headers(&e.response_headers), 400),
        clip(&compact_body(&e.response_body), 1500)
    )
}

async fn proxy_replay(state: &mut State, args: &Value) -> String {
    let Some(recorder) = state.proxy.clone() else {
        return "no proxy is running: start the run with --proxy and --workspace".into();
    };
    let Some(id) = proxy_id(args) else {
        return "proxy_replay needs \"id\", such as 3 for P3".into();
    };
    let Some(e) = recorder.get(id) else {
        return format!("no recorded exchange P{id}");
    };
    let Ok(url) = reqwest::Url::parse(&e.url) else {
        return format!("P{id} has no replayable URL");
    };
    let body = args.get("body").and_then(Value::as_str).map(str::to_string).unwrap_or_else(|| e.request_body.clone());
    let headers: Vec<(String, String)> = e
        .request_headers
        .iter()
        .filter(|(k, v)| v != "<redacted>" && !["host", "content-length", "accept-encoding", "connection", "proxy-connection"].contains(&k.to_ascii_lowercase().as_str()))
        .cloned()
        .collect();
    let mut refs: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    refs.push(("accept-encoding", "identity"));
    let content_type = headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("content-type")).map(|(_, v)| v.clone()).unwrap_or_else(|| "application/octet-stream".into());
    let body_pair = if body.is_empty() { None } else { Some((content_type.as_str(), body.as_str())) };
    match state.web.request(&e.method, &url, &refs, body_pair).await {
        Ok(resp) => observe(state, "proxy_replay", &resp),
        Err(err) => format!("replay of P{id} not sent: {err}"),
    }
}

fn finding(state: &mut State, args: &Value) -> String {
    let id = text(args, "evidence").unwrap_or("").trim().to_string();
    let quote = text(args, "quote").unwrap_or("");
    let Some(entry) = state.ledger.get(&id).cloned() else {
        let n = state.ledger.len();
        let recent: Vec<String> = state
            .ledger
            .since(n.saturating_sub(5))
            .iter()
            .map(|e| format!("{} {} -> {}", e.id, e.request.split_whitespace().take(2).collect::<Vec<_>>().join(" "), e.status))
            .collect();
        let choices = if recent.is_empty() { "none yet; make a request first".to_string() } else { recent.join("; ") };
        return format!("REJECTED: no evidence {id:?}. Cite one of the recent observations: {choices}");
    };
    if quote.chars().count() < 4 {
        return "REJECTED: the quote must be at least 4 characters, copied exactly from the evidence".into();
    }
    let counter = text(args, "counterevidence").unwrap_or("").trim().to_string();
    if counter.chars().count() < 10 {
        return "REJECTED: counterevidence is required. State the strongest case against this finding in at least 10 characters.".into();
    }
    let confidence = text(args, "confidence").unwrap_or("medium").trim().to_ascii_lowercase();
    if !matches!(confidence.as_str(), "high" | "medium" | "low") {
        return format!("REJECTED: confidence must be high, medium or low, not {confidence:?}");
    }
    let start: String = entry.body.chars().take(160).collect::<String>().replace(['\n', '\r'], " ");
    let (source, pos) = match entry.body.find(quote) {
        Some(p) => (entry.body.clone(), p),
        None => match entry.request.find(quote) {
            Some(p) => (entry.request.clone(), p),
            None => {
                return format!("REJECTED: the quote is not in the response body of {id}. The body of {id} begins: {start:?}. Copy text exactly from there.");
            }
        },
    };
    let path = entry.request.split_whitespace().nth(1).unwrap_or("/").to_string();
    let url = match state.base.join(&path) {
        Ok(mut u) => {
            u.set_query(None);
            u.to_string()
        }
        Err(_) => state.base.to_string(),
    };
    let check = text(args, "check").unwrap_or("agent-finding").to_string();
    let title = text(args, "title").unwrap_or("weakness found by the agent").to_string();
    let severity = match text(args, "severity").unwrap_or("info").to_ascii_lowercase().as_str() {
        "high" => Severity::High,
        "medium" => Severity::Medium,
        "low" => Severity::Low,
        _ => Severity::Info,
    };
    let excerpt = mask_emails(&around(&source, pos, pos + quote.len(), 90));
    let finding = Finding {
        check: check.clone(),
        title,
        severity,
        agent: "agent".into(),
        url: url.clone(),
        param: None,
        evidence: Evidence { request: entry.request, status: entry.status, excerpt },
    };
    if add_finding(state, finding) {
        state.finding_notes.push(FindingNote { check: check.clone(), url: url.clone(), confidence, counterevidence: counter });
        format!("RECORDED {check} at {url}, backed by {id}")
    } else {
        format!("already recorded: {check} at {url}")
    }
}
