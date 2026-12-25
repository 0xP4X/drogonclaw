use std::future::Future;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    Shell { command: String },
    WriteFile { path: String, bytes: usize },
}

const DELETES: &[&str] = &["rm", "shred", "unlink", "truncate", "mkfs", "dd", "drop"];
const DISRUPTS: &[&str] = &["kill", "pkill", "killall", "shutdown", "reboot", "halt", "systemctl", "iptables", "mkswap"];
const CHANGES: &[&str] = &["mv", "cp", "chmod", "chown", "tee", "sed", "ln", "touch", "mkdir", "tar", "unzip", "git"];

impl Request {
    pub fn category(&self) -> &'static str {
        match self {
            Request::WriteFile { .. } => "changes_target",
            Request::Shell { command } => {
                let tokens: Vec<&str> = command.split(|c: char| c.is_whitespace() || ";|&()<>`".contains(c)).filter(|t| !t.is_empty()).collect();
                let has = |words: &[&str]| tokens.iter().any(|t| words.contains(&t.rsplit('/').next().unwrap_or(t)));
                if command.contains('>') || has(DELETES) {
                    "deletes_data"
                } else if has(DISRUPTS) {
                    "disrupts_service"
                } else if has(CHANGES) {
                    "changes_target"
                } else {
                    "review"
                }
            }
        }
    }

    pub fn describe(&self) -> String {
        let category = self.category();
        match self {
            Request::Shell { command } => format!("[{category}] run shell command: {command}"),
            Request::WriteFile { path, bytes } => format!("[{category}] write {bytes} bytes to {path}"),
        }
    }
}

pub trait Approver: Send + Sync {
    fn approve(&self, request: &Request) -> impl Future<Output = bool> + Send;
    fn ask(&self, question: &str) -> impl Future<Output = Option<String>> + Send;
}

pub struct DenyAll;

impl Approver for DenyAll {
    async fn approve(&self, _request: &Request) -> bool {
        false
    }
    async fn ask(&self, _question: &str) -> Option<String> {
        None
    }
}

pub struct ApproveAll;

impl Approver for ApproveAll {
    async fn approve(&self, _request: &Request) -> bool {
        true
    }
    async fn ask(&self, _question: &str) -> Option<String> {
        Some("yes".into())
    }
}

#[derive(Clone, Debug, Default)]
pub struct Policy {
    pub shell_allowlist: Vec<String>,
}

impl Policy {
    pub fn allows_without_asking(&self, command: &str) -> bool {
        let command = command.trim();
        self.shell_allowlist.iter().any(|prefix| command == prefix.as_str() || command.starts_with(&format!("{prefix} ")))
    }
}

#[cfg(test)]
mod tests {
    use super::Policy;

    #[test]
    fn allowlist_matches_whole_commands_only() {
        let p = Policy { shell_allowlist: vec!["ls".into(), "python3 --version".into()] };
        assert!(p.allows_without_asking("ls -la"));
        assert!(p.allows_without_asking("python3 --version"));
        assert!(!p.allows_without_asking("lsof"));
        assert!(!p.allows_without_asking("rm -rf /"));
    }

    #[test]
    fn shell_commands_are_sorted_into_risk_categories() {
        use super::Request;
        let shell = |c: &str| Request::Shell { command: c.into() }.category();
        assert_eq!(shell("rm -rf ./out"), "deletes_data");
        assert_eq!(shell("echo hi > notes.txt"), "deletes_data");
        assert_eq!(shell("pkill -f juice"), "disrupts_service");
        assert_eq!(shell("chmod +x run.sh"), "changes_target");
        assert_eq!(shell("cat /etc/hosts"), "review");
        assert_eq!(shell("cd x && /bin/rm y"), "deletes_data");
        assert!(Request::WriteFile { path: "a".into(), bytes: 1 }.describe().starts_with("[changes_target]"));
    }
}
