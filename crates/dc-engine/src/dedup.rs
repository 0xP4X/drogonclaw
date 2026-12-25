use crate::model::{Finding, Severity};
use std::collections::HashMap;

pub struct Group<'a> {
    pub key: String,
    pub primary: &'a Finding,
    pub merged: Vec<&'a Finding>,
}

fn rank(severity: Severity) -> u8 {
    match severity {
        Severity::High => 3,
        Severity::Medium => 2,
        Severity::Low => 1,
        Severity::Info => 0,
    }
}

pub fn family(check: &str) -> &str {
    match check {
        "sql-error" | "boolean-sqli" | "auth-bypass-sqli" => "sqli",
        "csp-missing" | "content-security-policy" => "csp",
        "hsts-missing" | "strict-transport-security" => "hsts",
        "clickjacking-protection-missing" | "x-frame-options" | "frame-ancestors" => "clickjacking",
        "nosniff-missing" | "x-content-type-options" => "nosniff",
        "cors-wildcard" | "cors-reflects-origin" | "cors-reflects-origin-with-credentials" => "cors",
        "server-version-disclosed" | "x-powered-by-disclosed" | "x-powered-by" => "version",
        "cookie-httponly-missing" | "cookie-samesite-missing" | "cookie-secure-missing" | "set-cookie" => "cookie",
        other => other,
    }
}

pub fn normalize_url(url: &str) -> String {
    match reqwest::Url::parse(url) {
        Ok(u) => {
            let host = u.host_str().unwrap_or("").to_ascii_lowercase();
            let port = u.port().map(|p| format!(":{p}")).unwrap_or_default();
            let path = u.path().trim_end_matches('/');
            format!("{}://{host}{port}{path}", u.scheme())
        }
        Err(_) => url.to_string(),
    }
}

fn host_of(url: &str) -> String {
    reqwest::Url::parse(url).ok().and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase())).unwrap_or_default()
}

pub fn key(f: &Finding) -> String {
    match family(&f.check) {
        "sqli" => format!("sqli|{}|{}", normalize_url(&f.url), f.param.as_deref().unwrap_or("")),
        fam @ ("csp" | "hsts" | "clickjacking" | "nosniff" | "cors" | "version") => format!("{fam}|{}", host_of(&f.url)),
        "cookie" => format!("cookie|{}|{}", host_of(&f.url), f.title),
        _ => format!("{}|{}|{}", f.check, normalize_url(&f.url), f.param.as_deref().unwrap_or("")),
    }
}

pub fn group(findings: &[Finding]) -> Vec<Group<'_>> {
    let mut index: HashMap<String, usize> = HashMap::new();
    let mut groups: Vec<Group<'_>> = Vec::new();
    for f in findings {
        let k = key(f);
        match index.get(&k) {
            Some(&i) => {
                let group = &mut groups[i];
                if rank(f.severity) > rank(group.primary.severity) {
                    group.merged.push(group.primary);
                    group.primary = f;
                } else {
                    group.merged.push(f);
                }
            }
            None => {
                index.insert(k.clone(), groups.len());
                groups.push(Group { key: k, primary: f, merged: Vec::new() });
            }
        }
    }
    groups
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Evidence;

    fn f(check: &str, url: &str, param: Option<&str>, severity: Severity) -> Finding {
        Finding {
            check: check.into(),
            title: format!("{check} title"),
            severity,
            agent: "x".into(),
            url: url.into(),
            param: param.map(str::to_string),
            evidence: Evidence { request: "GET / HTTP/1.1".into(), status: 200, excerpt: "e".into() },
        }
    }

    #[test]
    fn sql_checks_on_the_same_parameter_are_one_weakness() {
        let findings = vec![
            f("sql-error", "http://x/rest/search/", Some("q"), Severity::Medium),
            f("boolean-sqli", "http://x/rest/search", Some("q"), Severity::High),
            f("sql-error", "http://x/rest/search", Some("id"), Severity::High),
        ];
        let groups = group(&findings);
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].primary.check, "boolean-sqli", "the higher severity is the primary");
        assert_eq!(groups[0].merged.len(), 1);
        assert_eq!(groups[1].merged.len(), 0);
    }

    #[test]
    fn header_checks_with_different_names_for_one_gap_merge_per_host() {
        let findings = vec![f("csp-missing", "http://x/", None, Severity::Low), f("content-security-policy", "http://x/about", None, Severity::Low)];
        assert_eq!(group(&findings).len(), 1);
        let other_host = vec![f("csp-missing", "http://x/", None, Severity::Low), f("csp-missing", "http://y/", None, Severity::Low)];
        assert_eq!(group(&other_host).len(), 2);
    }

    #[test]
    fn different_parameters_and_pages_stay_separate() {
        let findings = vec![
            f("reflected-unencoded", "http://x/search", Some("q"), Severity::Medium),
            f("reflected-unencoded", "http://x/search", Some("lang"), Severity::Medium),
            f("directory-listing", "http://x/ftp/", None, Severity::Medium),
            f("directory-listing", "http://x/support/", None, Severity::Medium),
        ];
        assert_eq!(group(&findings).len(), 4);
    }

    #[test]
    fn trailing_slashes_and_queries_do_not_split_one_endpoint() {
        assert_eq!(normalize_url("http://X/ftp/"), normalize_url("http://x/ftp"));
        assert_eq!(normalize_url("http://x/ftp/?a=1"), "http://x/ftp");
    }
}
