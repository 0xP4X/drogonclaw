use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedLogin {
    pub url: String,
    pub user: String,
    pub user_field: String,
    pub token_pointer: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Prefs {
    pub default_target: String,
    pub ports: Option<String>,
    pub theme: String,
    pub concurrency: usize,
    pub max_requests: u64,
    pub timeout_secs: u64,
    pub max_pages: usize,
    pub max_depth: usize,
    pub inject_agents: usize,
    pub login: Option<SavedLogin>,
    pub agent_provider: String,
    pub agent_model: String,
    #[serde(default)]
    pub api_keys: std::collections::BTreeMap<String, String>,
}

impl Default for Prefs {
    fn default() -> Self {
        Prefs {
            default_target: "http://127.0.0.1:3000/".into(),
            ports: None,
            theme: "ember".into(),
            concurrency: 16,
            max_requests: 5000,
            timeout_secs: 8,
            max_pages: 150,
            max_depth: 3,
            inject_agents: 4,
            login: None,
            agent_provider: "ollama".into(),
            agent_model: "phi3:mini".into(),
            api_keys: std::collections::BTreeMap::new(),
        }
    }
}

pub fn load(path: &Path) -> Option<Prefs> {
    let text = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&text).ok()
}

pub fn save(path: &Path, prefs: &Prefs) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    let text = serde_json::to_string_pretty(prefs).map_err(|e| e.to_string())?;
    std::fs::write(path, text + "\n").map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(|e| format!("cannot restrict {}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("dc-prefs-{name}-{}", dc_engine::model::now_ms())).join("config.json")
    }

    #[test]
    fn preferences_round_trip_and_missing_file_is_first_run() {
        let path = temp("round");
        assert!(load(&path).is_none(), "no file means first run");
        let mut prefs = Prefs::default();
        prefs.concurrency = 24;
        prefs.login = Some(SavedLogin {
            url: "http://127.0.0.1:3000/rest/user/login".into(),
            user: "alice@lab.test".into(),
            user_field: "email".into(),
            token_pointer: "/authentication/token".into(),
        });
        save(&path, &prefs).expect("save");
        assert_eq!(load(&path), Some(prefs));
    }

    #[test]
    fn saved_file_never_contains_a_password_field() {
        let path = temp("nopw");
        save(&path, &Prefs::default()).expect("save");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(!text.to_ascii_lowercase().contains("password"));
    }
}
