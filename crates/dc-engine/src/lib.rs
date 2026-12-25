pub mod access;
pub mod auth;
pub mod checks;
pub mod cvss;
pub mod crawl;
pub mod dedup;
pub mod discover;
pub mod headers;
pub mod inject;
pub mod model;
pub mod net;
pub mod ports;
pub mod proxy;
pub mod run;
pub mod verify;

use reqwest::Url;
use std::sync::atomic::{AtomicU64, Ordering};

pub use auth::{AuthSetup, LoginConfig};
pub use model::{AgentReport, Endpoint, Evidence, Finding, RunReport, Severity};
pub use run::{Config, Event, run};

pub const AGENTS: &[(&str, &str)] = &[
    ("auth", "login as the operator's account (authenticated scans only); fails the run if the login fails"),
    ("ports", "TCP connect scan of the requested ports"),
    ("headers", "security headers, CORS origin reflection, TRACE, cookie flags"),
    ("discover", "wordlist, robots.txt and sitemap discovery; content signatures; soft-404 baseline"),
    ("crawl", "same-origin crawl of HTML, forms and JavaScript API paths; secrets and source maps; redirect destinations"),
    ("access", "authenticated JSON endpoints requested again without credentials (authenticated scans only)"),
    ("inject", "reflection, SQL error and blind SQL tests; open redirect, path traversal, template injection, stack traces; JSON login checks"),
];

static COUNTER: AtomicU64 = AtomicU64::new(1);

pub fn nonce() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    format!("{:x}{:x}", nanos, n)
}

pub fn same_origin(a: &Url, b: &Url) -> bool {
    a.scheme() == b.scheme() && a.host_str() == b.host_str() && a.port_or_known_default() == b.port_or_known_default()
}
