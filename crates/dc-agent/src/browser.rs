use regex::Regex;
use std::sync::OnceLock;
use std::time::Duration;

const MAX_DOM: usize = 512 * 1024;

pub fn binary_available(binary: &str) -> bool {
    std::process::Command::new(binary).arg("--version").output().map(|o| o.status.success()).unwrap_or(false)
}

pub async fn render(binary: &str, url: &str, proxy: &str, timeout: Duration) -> Result<String, String> {
    let profile = std::env::temp_dir().join(format!("dc-browser-{}", dc_engine::nonce()));
    std::fs::create_dir_all(&profile).map_err(|e| format!("cannot create a browser profile: {e}"))?;
    let mut cmd = tokio::process::Command::new(binary);
    cmd.args([
        "--headless=new",
        "--disable-gpu",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-extensions",
        "--disable-sync",
        "--disable-background-networking",
        "--disable-component-update",
        "--disable-domain-reliability",
        "--disable-client-side-phishing-detection",
        "--safebrowsing-disable-auto-update",
        "--proxy-bypass-list=<-loopback>",
    ]);
    cmd.arg(format!("--proxy-server={proxy}"));
    cmd.arg(format!("--user-data-dir={}", profile.display()));
    cmd.args(["--virtual-time-budget=4000", "--dump-dom", url]);
    cmd.stdin(std::process::Stdio::null()).stderr(std::process::Stdio::null()).kill_on_drop(true);
    let result = tokio::time::timeout(timeout, cmd.output()).await;
    let _ = std::fs::remove_dir_all(&profile);
    match result {
        Err(_) => Err(format!("the browser did not finish within {}s", timeout.as_secs())),
        Ok(Err(e)) => Err(format!("could not start the browser: {e}")),
        Ok(Ok(out)) if !out.status.success() && out.stdout.is_empty() => Err(format!("the browser failed with {}", out.status)),
        Ok(Ok(out)) => {
            let mut dom = String::from_utf8_lossy(&out.stdout).into_owned();
            if dom.len() > MAX_DOM {
                dom = dom.chars().take(MAX_DOM).collect();
            }
            Ok(dom)
        }
    }
}

fn re(cell: &'static OnceLock<Regex>, pattern: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pattern).expect("browser regex"))
}

pub fn summarize(dom: &str, marker: Option<&str>) -> String {
    static TITLE: OnceLock<Regex> = OnceLock::new();
    static FORM: OnceLock<Regex> = OnceLock::new();
    static INPUT: OnceLock<Regex> = OnceLock::new();
    static SCRIPT: OnceLock<Regex> = OnceLock::new();
    static LINK: OnceLock<Regex> = OnceLock::new();
    let title = re(&TITLE, r"(?is)<title[^>]*>(.*?)</title>").captures(dom).map(|c| c[1].trim().to_string()).unwrap_or_default();
    let text = crate::tools::compact_body(dom);
    let text: String = text.chars().take(1200).collect();
    let mut out = format!("title: {title}\ntext: {text}\n");
    let forms: Vec<String> = re(&FORM, r"(?is)<form([^>]*)>").captures_iter(dom).map(|c| c[1].trim().chars().take(120).collect()).collect();
    out.push_str(&format!("forms: {}\n", if forms.is_empty() { "none".into() } else { forms.join(" | ") }));
    let inputs: Vec<String> = re(&INPUT, r#"(?is)<input[^>]*name="([^"]+)""#).captures_iter(dom).map(|c| c[1].to_string()).collect();
    out.push_str(&format!("inputs: {}\n", if inputs.is_empty() { "none".into() } else { inputs.join(", ") }));
    let scripts: Vec<String> = re(&SCRIPT, r#"(?is)<script[^>]*src="([^"]+)""#).captures_iter(dom).map(|c| c[1].to_string()).take(20).collect();
    out.push_str(&format!("scripts: {}\n", if scripts.is_empty() { "none".into() } else { scripts.join(", ") }));
    let links: Vec<String> = re(&LINK, r#"(?is)<a[^>]*href="([^"]+)""#).captures_iter(dom).map(|c| c[1].to_string()).filter(|h| !h.starts_with("javascript:")).collect();
    out.push_str(&format!("links: {} ({})\n", links.len(), links.iter().take(15).cloned().collect::<Vec<_>>().join(", ")));
    if let Some(marker) = marker {
        let count = dom.matches(marker).count();
        out.push_str(&format!("marker {marker:?}: {}\n", if count == 0 { "not found in the rendered DOM".to_string() } else { format!("found {count} time(s) in the rendered DOM") }));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_lists_forms_inputs_scripts_links_and_the_marker() {
        let dom = r#"<html><head><title>Shop</title></head><body><form action="/login" method="post"><input name="email"><input name="pw"></form><script src="/app.js"></script><a href="/about">about</a><a href="javascript:void(0)">x</a><p>Hello <b>DOM</b> world</p><img src=x onerror="alert(1)"></body></html>"#;
        let s = summarize(dom, Some("onerror"));
        assert!(s.contains("title: Shop"));
        assert!(s.contains("inputs: email, pw"));
        assert!(s.contains("scripts: /app.js"));
        assert!(s.contains("links: 1 (/about)"));
        assert!(s.contains("found 1 time(s)"));
        assert!(s.contains("Hello DOM world"));
    }
}
