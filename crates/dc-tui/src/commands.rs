pub struct Command {
    pub name: &'static str,
    pub aliases: &'static [&'static str],
    pub args: &'static str,
    pub desc: &'static str,
}

pub const COMMANDS: &[Command] = &[
    Command { name: "/scan", aliases: &["/assess"], args: "[url] [ports] [--authorized]", desc: "Run an assessment; empty url uses your default target" },
    Command { name: "/setup", aliases: &[], args: "", desc: "Configure default target, ports, login and theme" },
    Command { name: "/login", aliases: &[], args: "<url> <user> [user-field] | off", desc: "Save a login for scans; the password is asked for and kept in memory" },
    Command { name: "/auth", aliases: &[], args: "cookie name=value | header 'Name: value' | off | show", desc: "Session credentials for this session only" },
    Command { name: "/findings", aliases: &[], args: "[run-id]", desc: "Verified findings with the request and evidence behind each one" },
    Command { name: "/timeline", aliases: &[], args: "[run-id]", desc: "Agent log: requests, findings and timing" },
    Command { name: "/runs", aliases: &[], args: "[run-id]", desc: "Recorded assessments, or one run's summary" },
    Command { name: "/agents", aliases: &[], args: "", desc: "The agents and what each one checks" },
    Command { name: "/config", aliases: &[], args: "[show] | set KEY VALUE", desc: "View or change scan settings" },
    Command { name: "/key", aliases: &[], args: "[ollama|nvidia|openai|anthropic] | show", desc: "Store the API key for a provider; typed input is hidden and the key stays in your config file, owner-only" },
    Command { name: "/model", aliases: &[], args: "[ollama|nvidia|openai|anthropic] [model-id]", desc: "Show or set the model that runs your requests" },
    Command { name: "/theme", aliases: &[], args: "[ember|light|dracula]", desc: "Switch the color theme" },
    Command { name: "/models", aliases: &[], args: "", desc: "Not applicable: the engine calls no language model" },
    Command { name: "/providers", aliases: &[], args: "", desc: "Not applicable: the engine calls no language model" },
    Command { name: "/status", aliases: &[], args: "", desc: "The current run: phase, time, requests, findings" },
    Command { name: "/health", aliases: &[], args: "", desc: "Run history, settings and engine status" },
    Command { name: "/help", aliases: &["/commands"], args: "", desc: "All commands and keys" },
    Command { name: "/new", aliases: &[], args: "", desc: "Start fresh: forget the last run and clear the screen" },
    Command { name: "/clear", aliases: &[], args: "", desc: "Clear the screen" },
    Command { name: "/copy", aliases: &[], args: "", desc: "Save the transcript to a file" },
    Command { name: "/exit", aliases: &["/quit"], args: "", desc: "Leave DrogonClaw" },
];

pub fn resolve(name: &str) -> Option<&'static Command> {
    COMMANDS.iter().find(|c| c.name == name || c.aliases.contains(&name))
}

pub fn suggest(prefix: &str) -> Vec<&'static Command> {
    COMMANDS
        .iter()
        .filter(|c| c.name.starts_with(prefix) || c.aliases.iter().any(|a| a.starts_with(prefix)))
        .collect()
}

pub fn nearest(name: &str) -> Option<&'static Command> {
    COMMANDS
        .iter()
        .map(|c| (distance(name, c.name), c))
        .filter(|(d, _)| *d <= 2)
        .min_by_key(|(d, _)| *d)
        .map(|(_, c)| c)
}

fn distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for i in 1..=a.len() {
        let mut cur = vec![i; b.len() + 1];
        for j in 1..=b.len() {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            cur[j] = (prev[j] + 1).min(cur[j - 1] + 1).min(prev[j - 1] + cost);
        }
        prev = cur;
    }
    prev[b.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aliases_resolve_and_typos_are_corrected() {
        assert_eq!(resolve("/quit").map(|c| c.name), Some("/exit"));
        assert_eq!(nearest("/scna").map(|c| c.name), Some("/scan"));
        assert!(resolve("/nope").is_none());
        assert!(suggest("/s").iter().any(|c| c.name == "/setup"));
    }
}
