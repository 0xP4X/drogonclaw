use std::path::Path;

pub fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 48 && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

pub fn list(dir: &Path) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let path = e.path();
            let name = path.file_stem()?.to_string_lossy().into_owned();
            if path.extension()? != "md" || !valid_name(&name) {
                return None;
            }
            let text = std::fs::read_to_string(&path).ok()?;
            let summary = text.lines().find(|l| !l.trim().is_empty() && !l.starts_with('#')).unwrap_or("").trim().to_string();
            Some((name, summary.chars().take(120).collect()))
        })
        .collect();
    out.sort();
    out
}

pub fn load(dir: &Path, name: &str) -> Result<String, String> {
    if !valid_name(name) {
        return Err("skill names are lowercase letters, digits and dashes".into());
    }
    let text = std::fs::read_to_string(dir.join(format!("{name}.md"))).map_err(|_| format!("no skill named {name}"))?;
    Ok(text.chars().take(8000).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_checked_and_skills_listed() {
        assert!(valid_name("sqli-union"));
        assert!(!valid_name("../etc"));
        assert!(!valid_name("A"));
        let dir = std::env::temp_dir().join(format!("dc-skills-{}", dc_engine::model::now_ms()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("demo-skill.md"), "# Demo\n\nWhat the demo does.\n").unwrap();
        std::fs::write(dir.join("bad name.md"), "x").unwrap();
        let listed = list(&dir);
        assert_eq!(listed, vec![("demo-skill".to_string(), "What the demo does.".to_string())]);
        assert!(load(&dir, "../x").is_err());
        assert!(load(&dir, "demo-skill").unwrap().contains("What the demo does"));
    }
}

#[cfg(test)]
mod library_tests {
    use super::*;

    #[test]
    fn every_skill_in_the_library_has_a_valid_name_a_title_and_a_when_line() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../skills");
        let skills = list(&dir);
        assert!(skills.len() >= 30, "expected the skill library, found {}", skills.len());
        for (name, summary) in &skills {
            assert!(valid_name(name), "{name}");
            let text = std::fs::read_to_string(dir.join(format!("{name}.md"))).unwrap();
            assert!(text.starts_with("# "), "{name} must start with a title");
            assert!(summary.starts_with("Use when"), "{name} must say when to use it, found {summary:?}");
            assert!(text.len() <= 8000, "{name} is over the 8000-character load limit");
        }
    }
}
