use crate::model::Severity;

const HIGH_DIRECT: &str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N";
const MEDIUM_DIRECT: &str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N";
const LOW_HYGIENE: &str = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N";
const INFO: &str = "CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N";

pub fn vector_for(check: &str, severity: Severity) -> &'static str {
    match check {
        "sql-error" | "boolean-sqli" | "auth-bypass-sqli" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "template-injection" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "path-traversal" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "open-redirect" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:N/I:L/A:N",
        "reflected-unencoded" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "cors-reflects-origin-with-credentials" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
        "cors-reflects-origin" | "cors-wildcard" => "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "secret-aws-key" | "secret-google-key" | "secret-slack-token" | "secret-private-key" | "env-file-exposed" | "actuator-env-exposed" => HIGH_DIRECT,
        "secret-generic" | "secret-value" | "hidden-value" | "git-config-exposed" => MEDIUM_DIRECT,
        "directory-listing" | "metrics-exposed" | "server-status-exposed" | "phpinfo-exposed" | "api-spec-exposed" | "sourcemap-exposed" | "anonymous-access" | "stack-trace-exposed" => MEDIUM_DIRECT,
        "csp-missing" | "content-security-policy" | "clickjacking-protection-missing" | "frame-ancestors" | "x-frame-options" | "hsts-missing" | "strict-transport-security" | "nosniff-missing" | "x-content-type-options" | "cookie-httponly-missing" | "cookie-samesite-missing" | "cookie-secure-missing" | "set-cookie" | "http-trace-enabled" | "server-version-disclosed" | "x-powered-by-disclosed" | "x-powered-by" => LOW_HYGIENE,
        "open-port" => INFO,
        _ => match severity {
            Severity::High => HIGH_DIRECT,
            Severity::Medium => MEDIUM_DIRECT,
            Severity::Low => LOW_HYGIENE,
            Severity::Info => INFO,
        },
    }
}

fn weight(metric: &str, value: &str) -> Option<f64> {
    Some(match (metric, value) {
        ("AV", "N") => 0.85,
        ("AV", "A") => 0.62,
        ("AV", "L") => 0.55,
        ("AV", "P") => 0.2,
        ("AC", "L") => 0.77,
        ("AC", "H") => 0.44,
        ("UI", "N") => 0.85,
        ("UI", "R") => 0.62,
        ("C" | "I" | "A", "H") => 0.56,
        ("C" | "I" | "A", "L") => 0.22,
        ("C" | "I" | "A", "N") => 0.0,
        _ => return None,
    })
}

fn privileges(value: &str, changed: bool) -> Option<f64> {
    Some(match (value, changed) {
        ("N", _) => 0.85,
        ("L", false) => 0.62,
        ("L", true) => 0.68,
        ("H", false) => 0.27,
        ("H", true) => 0.5,
        _ => return None,
    })
}

fn roundup(x: f64) -> f64 {
    let scaled = (x * 100000.0).round() as u64;
    if scaled % 10000 == 0 { scaled as f64 / 100000.0 } else { ((scaled / 10000) + 1) as f64 / 10.0 }
}

pub fn base_score(vector: &str) -> Option<f64> {
    let mut parts = vector.split('/');
    if parts.next()? != "CVSS:3.1" {
        return None;
    }
    let mut metrics = std::collections::BTreeMap::new();
    for part in parts {
        let (k, v) = part.split_once(':')?;
        metrics.insert(k, v);
    }
    let get = |k: &str| metrics.get(k).copied();
    let changed = match get("S")? {
        "U" => false,
        "C" => true,
        _ => return None,
    };
    let av = weight("AV", get("AV")?)?;
    let ac = weight("AC", get("AC")?)?;
    let pr = privileges(get("PR")?, changed)?;
    let ui = weight("UI", get("UI")?)?;
    let c = weight("C", get("C")?)?;
    let i = weight("I", get("I")?)?;
    let a = weight("A", get("A")?)?;
    let iss = 1.0 - (1.0 - c) * (1.0 - i) * (1.0 - a);
    let impact = if changed { 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powf(15.0) } else { 6.42 * iss };
    let exploitability = 8.22 * av * ac * pr * ui;
    if impact <= 0.0 {
        return Some(0.0);
    }
    Some(if changed { roundup((1.08 * (impact + exploitability)).min(10.0)) } else { roundup((impact + exploitability).min(10.0)) })
}

pub fn rating(score: f64) -> &'static str {
    match score {
        s if s == 0.0 => "None",
        s if s < 4.0 => "Low",
        s if s < 7.0 => "Medium",
        s if s < 9.0 => "High",
        _ => "Critical",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_published_base_scores() {
        assert_eq!(base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), Some(9.8));
        assert_eq!(base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), Some(6.1));
        assert_eq!(base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"), Some(7.5));
        assert_eq!(base_score("CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N"), Some(0.0));
    }

    #[test]
    fn rejects_malformed_vectors() {
        assert_eq!(base_score("CVSS:3.1/AV:N/AC:L"), None);
        assert_eq!(base_score("CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), None);
    }

    #[test]
    fn every_mapped_vector_scores_and_ratings_follow_the_scale() {
        for check in ["sql-error", "reflected-unencoded", "open-port", "csp-missing", "unknown-check"] {
            for sev in [Severity::High, Severity::Medium, Severity::Low, Severity::Info] {
                let v = vector_for(check, sev);
                assert!(base_score(v).is_some(), "{check} {v}");
            }
        }
        assert_eq!(rating(9.8), "Critical");
        assert_eq!(rating(6.1), "Medium");
        assert_eq!(rating(0.0), "None");
    }
}
