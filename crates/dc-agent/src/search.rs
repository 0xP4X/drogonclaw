use serde::Deserialize;
use std::time::Duration;

pub const MAX_SEARCHES: usize = 10;
const SHOWN: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub title: String,
    pub url: String,
    pub snippet: String,
}

#[derive(Deserialize)]
struct Page {
    #[serde(default)]
    results: Vec<Item>,
}

#[derive(Deserialize)]
struct Item {
    #[serde(default)]
    title: String,
    #[serde(default)]
    url: String,
    #[serde(default)]
    content: String,
}

pub fn parse(body: &str) -> Result<Vec<Hit>, String> {
    let page: Page = serde_json::from_str(body).map_err(|e| format!("the search service did not return SearXNG JSON: {e}"))?;
    Ok(page.results.into_iter().filter(|r| !r.url.is_empty()).map(|r| Hit { title: r.title, url: r.url, snippet: r.content }).collect())
}

pub fn mentions_target(query: &str, target_host: &str) -> bool {
    !target_host.is_empty() && query.to_ascii_lowercase().contains(&target_host.to_ascii_lowercase())
}

pub async fn query(endpoint: &str, text: &str) -> Result<Vec<Hit>, String> {
    let mut url = reqwest::Url::parse(endpoint).map_err(|e| format!("bad search URL: {e}"))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err("the search URL must be http or https".into());
    }
    url.query_pairs_mut().append_pair("q", text).append_pair("format", "json");
    let client = reqwest::Client::builder().timeout(Duration::from_secs(20)).build().map_err(|e| e.to_string())?;
    let response = client.get(url).send().await.map_err(|e| format!("search request failed: {e}"))?;
    let status = response.status();
    let body = response.text().await.map_err(|e| format!("search response unreadable: {e}"))?;
    if !status.is_success() {
        return Err(format!("the search service returned {status}"));
    }
    parse(&body)
}

pub fn render(hits: &[Hit]) -> String {
    if hits.is_empty() {
        return "no results".into();
    }
    hits.iter()
        .take(SHOWN)
        .enumerate()
        .map(|(i, h)| format!("{}. {} — {}\n   {}", i + 1, h.title.trim(), h.url, h.snippet.trim().chars().take(240).collect::<String>()))
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn results_are_read_and_empty_urls_dropped() {
        let hits = parse(r#"{"results":[{"title":"A","url":"https://x.test/a","content":"snippet a"},{"title":"no url","url":""}]}"#).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].title, "A");
        assert!(render(&hits).contains("1. A — https://x.test/a"));
        assert!(parse("<html>not json</html>").is_err());
    }

    #[test]
    fn queries_that_name_the_target_are_caught() {
        assert!(mentions_target("sqli on Shop.example.com login", "shop.example.com"));
        assert!(!mentions_target("sqli in login forms", "shop.example.com"));
    }
}
