use crate::checks;
use crate::model::{Endpoint, Evidence, Finding};
use crate::net::{NetError, Resp, Web};
use crate::same_origin;
use futures_util::StreamExt;
use regex::Regex;
use reqwest::Url;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

pub struct Crawl {
    pub endpoints: Vec<Endpoint>,
    pub pages: usize,
    pub stopped: Option<String>,
    pub findings: Vec<Finding>,
    pub redirect_hints: Vec<String>,
}

fn link_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)(?:href|src)\s*=\s*["']([^"'\s<>#]+)["']"#).expect("link regex"))
}

fn form_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?is)<form\b([^>]*)>(.*?)</form>").expect("form regex"))
}

fn action_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)\baction\s*=\s*["']([^"']*)["']"#).expect("action regex"))
}

fn method_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)\bmethod\s*=\s*["']([a-z]+)["']"#).expect("method regex"))
}

fn input_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)<(?:input|select|textarea)\b[^>]*?\bname\s*=\s*["']([^"']+)["']"#).expect("input regex"))
}

fn js_literal_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(/(?:api|rest)/[A-Za-z0-9_\-/.%?=&]*)").expect("js regex"))
}

fn js_relative_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"["\x60](\./[A-Za-z0-9_\-/]+(?:\?[^"\x60\s]*)?)["\x60]"#).expect("js relative regex"))
}

fn external_url_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&()*+,;=%\-]{4,200}").expect("external url regex"))
}

fn external_destinations(body: &str, base: &Url, hints: &mut BTreeSet<String>) {
    for m in external_url_re().find_iter(body) {
        if hints.len() >= 20 {
            return;
        }
        let Ok(parsed) = Url::parse(m.as_str()) else {
            continue;
        };
        if !same_origin(base, &parsed) {
            hints.insert(m.as_str().to_string());
        }
    }
}

fn bare(url: &Url) -> String {
    let mut u = url.clone();
    u.set_query(None);
    u.set_fragment(None);
    u.to_string()
}

fn add_endpoint(map: &mut BTreeMap<(String, String), Endpoint>, method: &str, url: &Url, params: BTreeSet<String>, source: &str) {
    let key = (method.to_string(), bare(url));
    let entry = map.entry(key.clone()).or_insert_with(|| Endpoint {
        method: key.0.clone(),
        url: key.1.clone(),
        params: BTreeSet::new(),
        source: source.to_string(),
    });
    entry.params.extend(params);
}

fn query_params(url: &Url) -> BTreeSet<String> {
    url.query_pairs().map(|(k, _)| k.into_owned()).filter(|k| !k.is_empty()).collect()
}

fn html_links(body: &str, page: &Url) -> Vec<Url> {
    link_re()
        .captures_iter(body)
        .filter_map(|c| page.join(c.get(1)?.as_str()).ok())
        .filter(|u| matches!(u.scheme(), "http" | "https"))
        .collect()
}

fn html_forms(body: &str, page: &Url, map: &mut BTreeMap<(String, String), Endpoint>) {
    for form in form_re().captures_iter(body) {
        let attrs = form.get(1).map(|m| m.as_str()).unwrap_or("");
        let inner = form.get(2).map(|m| m.as_str()).unwrap_or("");
        let action = action_re().captures(attrs).and_then(|c| c.get(1)).map(|m| m.as_str()).unwrap_or("");
        let method = method_re()
            .captures(attrs)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().to_ascii_uppercase())
            .unwrap_or_else(|| "GET".into());
        let Ok(target) = page.join(if action.is_empty() { page.path() } else { action }) else {
            continue;
        };
        if !same_origin(page, &target) {
            continue;
        }
        let params: BTreeSet<String> = input_re().captures_iter(inner).filter_map(|c| c.get(1).map(|m| m.as_str().to_string())).collect();
        add_endpoint(map, &method, &target, params, "form");
    }
}

fn js_endpoints(body: &str, page: &Url, map: &mut BTreeMap<(String, String), Endpoint>) {
    let literals = js_literal_re().captures_iter(body).chain(js_relative_re().captures_iter(body));
    for c in literals {
        let Some(literal) = c.get(1) else {
            continue;
        };
        let Ok(target) = page.join(literal.as_str()) else {
            continue;
        };
        if !same_origin(page, &target) {
            continue;
        }
        let params = query_params(&target);
        add_endpoint(map, "GET", &target, params, "javascript");
    }
}

pub async fn run(web: &Web, base: &Url, seeds: Vec<Url>, max_pages: usize, max_depth: usize, concurrency: usize) -> Crawl {
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut frontier: Vec<(Url, usize)> = Vec::new();
    for s in seeds.into_iter().chain(std::iter::once(base.clone())) {
        if same_origin(base, &s) && visited.insert(s.to_string()) {
            frontier.push((s, 0));
        }
    }
    let mut endpoints: BTreeMap<(String, String), Endpoint> = BTreeMap::new();
    let mut findings: Vec<Finding> = Vec::new();
    let mut hints: BTreeSet<String> = BTreeSet::new();
    let mut pages = 0usize;
    let mut stopped = None;

    'waves: while !frontier.is_empty() && pages < max_pages {
        let batch = std::mem::take(&mut frontier);
        let fetched: Vec<(Url, usize, Result<Resp, NetError>)> = futures_util::stream::iter(batch)
            .map(|(url, depth)| {
                let w = web.clone();
                async move {
                    let result = w.get(&url).await;
                    (url, depth, result)
                }
            })
            .buffer_unordered(concurrency.max(1))
            .collect()
            .await;
        for (url, depth, result) in fetched {
            let resp = match result {
                Ok(r) => r,
                Err(NetError::BudgetExhausted) => {
                    stopped = Some(NetError::BudgetExhausted.to_string());
                    break 'waves;
                }
                Err(_) => continue,
            };
            pages += 1;
            let mut with_params = url.clone();
            let params = query_params(&url);
            if !params.is_empty() {
                add_endpoint(&mut endpoints, "GET", &with_params, params, "link");
                with_params.set_query(None);
            }
            if resp.status >= 400 {
                continue;
            }
            let ct = resp.content_type();
            if ct.contains("html") || ct.contains("javascript") {
                external_destinations(&resp.body, base, &mut hints);
                for hit in checks::secrets(&resp.body) {
                    findings.push(Finding {
                        check: hit.check.into(),
                        title: hit.title.into(),
                        severity: hit.severity,
                        agent: "crawl".into(),
                        url: url.to_string(),
                        param: None,
                        evidence: Evidence { request: resp.request.clone(), status: resp.status, excerpt: hit.excerpt },
                    });
                }
            }
            if ct.contains("javascript") {
                let candidate = match checks::sourcemap_ref(&resp.body) {
                    Some(reference) => url.join(&reference).ok(),
                    None => url.join(&format!("{}.map", url.path().rsplit('/').next().unwrap_or(""))).ok(),
                };
                if let Some(map_url) = candidate.filter(|u| same_origin(base, u)) {
                    if let Ok(map) = web.get(&map_url).await {
                        if map.status == 200 && checks::sourcemap_is_real(&map.body) {
                            findings.push(Finding {
                                check: "sourcemap-exposed".into(),
                                title: "JavaScript source map is publicly readable".into(),
                                severity: crate::model::Severity::Low,
                                agent: "crawl".into(),
                                url: map_url.to_string(),
                                param: None,
                                evidence: Evidence {
                                    request: map.request.clone(),
                                    status: map.status,
                                    excerpt: map.body.chars().take(160).collect::<String>().replace(['\n', '\r'], " "),
                                },
                            });
                        }
                    }
                }
            }
            let links = if ct.contains("html") {
                html_forms(&resp.body, &url, &mut endpoints);
                html_links(&resp.body, &url)
            } else if ct.contains("javascript") {
                js_endpoints(&resp.body, &url, &mut endpoints);
                Vec::new()
            } else {
                Vec::new()
            };
            if depth + 1 > max_depth {
                continue;
            }
            for link in links {
                if !same_origin(base, &link) || !visited.insert(link.to_string()) {
                    continue;
                }
                if pages + frontier.len() >= max_pages {
                    break;
                }
                frontier.push((link, depth + 1));
            }
        }
    }
    Crawl { endpoints: endpoints.into_values().collect(), pages, stopped, findings, redirect_hints: hints.into_iter().collect() }
}
