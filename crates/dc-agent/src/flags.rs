use regex::Regex;
use std::sync::OnceLock;

fn flag_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b[A-Za-z][A-Za-z0-9_]{1,11}\{[A-Za-z0-9_\-!@#$%^&*.,:;/+=~ ]{3,120}\}").expect("flag regex"))
}

pub fn find(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for m in flag_re().find_iter(text) {
        let value = m.as_str().to_string();
        if !out.contains(&value) {
            out.push(value);
        }
        if out.len() >= 5 {
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::find;

    #[test]
    fn recognises_common_flag_formats() {
        assert_eq!(find("see flag{test_flag_42} here"), vec!["flag{test_flag_42}".to_string()]);
        assert_eq!(find("CTF{ab_cd-9}"), vec!["CTF{ab_cd-9}".to_string()]);
        assert_eq!(find("picoCTF{some_thing}"), vec!["picoCTF{some_thing}".to_string()]);
    }

    #[test]
    fn ignores_code_and_templates() {
        assert!(find("function(){ return 1; }").is_empty());
        assert!(find("{\"name\":\"x\"}").is_empty());
        assert!(find("dc{{7*7}}ab").is_empty());
        assert!(find("x{}").is_empty());
    }
}
