use serde::Serialize;
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Evidence {
    pub request: String,
    pub status: u16,
    pub excerpt: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub check: String,
    pub title: String,
    pub severity: Severity,
    pub agent: String,
    pub url: String,
    pub param: Option<String>,
    pub evidence: Evidence,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Endpoint {
    pub method: String,
    pub url: String,
    pub params: BTreeSet<String>,
    pub source: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AgentReport {
    pub name: String,
    pub status: String,
    pub requests: u64,
    pub findings: usize,
    pub elapsed_ms: u128,
}

#[derive(Debug, Clone, Serialize)]
pub struct RunReport {
    pub target: String,
    pub scope: String,
    pub auth: String,
    pub started_ms: i64,
    pub ended_ms: i64,
    pub requests: u64,
    pub open_ports: Vec<u16>,
    pub endpoints: Vec<Endpoint>,
    pub agents: Vec<AgentReport>,
    pub findings: Vec<Finding>,
}

pub fn around(body: &str, start: usize, end: usize, radius: usize) -> String {
    let mut lo = start.saturating_sub(radius).min(body.len());
    while lo > 0 && !body.is_char_boundary(lo) {
        lo -= 1;
    }
    let mut hi = (end + radius).min(body.len());
    while hi < body.len() && !body.is_char_boundary(hi) {
        hi += 1;
    }
    body[lo..hi].replace(['\n', '\r'], " ")
}

pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::around;

    #[test]
    fn excerpt_is_bounded_and_char_safe() {
        let body = "héllo wörld SQLITE_ERROR tail";
        let start = body.find("SQLITE").unwrap();
        let excerpt = around(body, start, start + 6, 6);
        assert!(excerpt.contains("SQLITE"));
        assert!(excerpt.len() < body.len());
        assert!(excerpt.is_char_boundary(0) && excerpt.is_char_boundary(excerpt.len()));
    }
}
