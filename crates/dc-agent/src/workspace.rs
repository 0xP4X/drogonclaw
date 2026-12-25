use dc_scope::Scope;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

pub const WORKSPACE_GUIDE: &str = "\
read_file  {\"path\": \"notes.txt\"}
        read a text file inside the workspace
write_file {\"path\": \"scripts/check.sh\", \"content\": \"...\"}
        create or replace a file inside the workspace
list_dir   {\"path\": \".\"}
        list a folder inside the workspace
shell      {\"command\": \"python3 scripts/check.sh\"}
        run a shell command in the workspace; the operator approves each one first
        in a scoped sandbox, the host's services are at $DC_HOST, not 127.0.0.1";

#[derive(Clone, Debug)]
pub struct Workspace {
    pub root: PathBuf,
    pub scope: Scope,
    pub command_timeout: Duration,
    pub sandbox: Option<crate::sandbox::Sandbox>,
    pub env: Vec<(String, String)>,
}

pub fn safe_join(root: &Path, rel: &str) -> Result<PathBuf, String> {
    let rel = rel.trim();
    if rel.is_empty() {
        return Ok(root.to_path_buf());
    }
    let path = Path::new(rel);
    if path.is_absolute() {
        return Err("absolute paths are not allowed; use a path inside the workspace".into());
    }
    let mut out = root.to_path_buf();
    for component in path.components() {
        match component {
            Component::Normal(part) => out.push(part),
            Component::CurDir => {}
            _ => return Err("paths may not contain '..' or a root prefix".into()),
        }
    }
    Ok(out)
}

pub fn clip(text: &str, max: usize) -> String {
    let cut: String = text.chars().take(max).collect();
    if cut.chars().count() < text.chars().count() { format!("{cut}… (clipped)") } else { cut }
}

pub fn read_file(ws: &Workspace, rel: &str) -> Result<String, String> {
    let path = safe_join(&ws.root, rel)?;
    let text = std::fs::read_to_string(&path).map_err(|e| format!("cannot read {rel}: {e}"))?;
    Ok(clip(&text, 6000))
}

pub fn write_file(ws: &Workspace, rel: &str, content: &str) -> Result<String, String> {
    let path = safe_join(&ws.root, rel)?;
    if rel.trim().is_empty() {
        return Err("write_file needs a file path".into());
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("cannot create folder for {rel}: {e}"))?;
    }
    std::fs::write(&path, content).map_err(|e| format!("cannot write {rel}: {e}"))?;
    Ok(format!("wrote {} bytes to {rel}", content.len()))
}

pub fn list_dir(ws: &Workspace, rel: &str) -> Result<String, String> {
    let path = safe_join(&ws.root, rel)?;
    let mut names: Vec<String> = std::fs::read_dir(&path)
        .map_err(|e| format!("cannot list {rel}: {e}"))?
        .filter_map(|entry| entry.ok())
        .map(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            if entry.path().is_dir() { format!("{name}/") } else { name }
        })
        .collect();
    names.sort();
    if names.is_empty() { Ok("(empty)".into()) } else { Ok(names.join("\n")) }
}

pub fn command_violations(ws: &Workspace, command: &str) -> Vec<String> {
    ws.scope.check_command(command)
}

pub fn format_output(out: std::process::Output) -> (bool, String) {
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    let err = String::from_utf8_lossy(&out.stderr);
    if !err.trim().is_empty() {
        text.push_str("\n[stderr]\n");
        text.push_str(&err);
    }
    let code = out.status.code().map(|c| c.to_string()).unwrap_or_else(|| "signal".into());
    (out.status.success(), format!("exit {code}\n{}", clip(text.trim_end(), 6000)))
}

pub async fn shell(ws: &Workspace, command: &str) -> (bool, String) {
    if let Some(sandbox) = &ws.sandbox {
        return crate::sandbox::run(sandbox, &ws.root, command, ws.command_timeout, &ws.env).await;
    }
    let mut cmd = tokio::process::Command::new("sh");
    cmd.arg("-c").arg(command).current_dir(&ws.root).stdin(std::process::Stdio::null()).kill_on_drop(true);
    for (key, value) in &ws.env {
        cmd.env(key, value);
    }
    match tokio::time::timeout(ws.command_timeout, cmd.output()).await {
        Err(_) => (false, format!("timed out after {}s", ws.command_timeout.as_secs())),
        Ok(Err(e)) => (false, format!("could not start the shell: {e}")),
        Ok(Ok(out)) => format_output(out),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_stay_inside_the_workspace() {
        let root = Path::new("/work");
        assert_eq!(safe_join(root, "a/b.txt").unwrap(), PathBuf::from("/work/a/b.txt"));
        assert!(safe_join(root, "../etc/passwd").is_err());
        assert!(safe_join(root, "/etc/passwd").is_err());
        assert!(safe_join(root, "a/../../x").is_err());
    }
}
