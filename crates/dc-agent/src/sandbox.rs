use std::path::Path;
use std::time::Duration;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sandbox {
    pub image: String,
    pub network: String,
    pub memory: String,
    pub pids: u32,
    pub add_caps: Vec<String>,
    pub allow: Vec<String>,
}

pub const DEFAULT_IMAGE: &str = "drogonclaw/scanners:latest";

impl Default for Sandbox {
    fn default() -> Self {
        Sandbox { image: DEFAULT_IMAGE.into(), network: "none".into(), memory: "512m".into(), pids: 256, add_caps: Vec::new(), allow: Vec::new() }
    }
}

pub fn docker_args(sb: &Sandbox, root: &Path, user: &str, name: &str, command: &str, env: &[(String, String)]) -> Vec<String> {
    let mut args: Vec<String> = vec![
        "run".into(),
        "--rm".into(),
        "--name".into(),
        name.into(),
        "--user".into(),
        user.into(),
        "--network".into(),
        sb.network.clone(),
        "--cap-drop".into(),
        "ALL".into(),
        "--security-opt".into(),
        "no-new-privileges".into(),
        "--memory".into(),
        sb.memory.clone(),
        "--pids-limit".into(),
        sb.pids.to_string(),
        "--read-only".into(),
    ];
    for cap in &sb.add_caps {
        args.push("--cap-add".into());
        args.push(cap.clone());
    }
    for (key, value) in env {
        args.push("-e".into());
        args.push(format!("{key}={value}"));
    }
    args.extend([
        "--tmpfs".into(),
        "/tmp".into(),
        "-v".into(),
        format!("{}:/work", root.display()),
        "-w".into(),
        "/work".into(),
        sb.image.clone(),
        "sh".into(),
        "-c".into(),
        command.into(),
    ]);
    args
}

pub const SCOPED_SCRIPT: &str = "set -e; \
iptables -P OUTPUT DROP; iptables -A OUTPUT -o lo -j ACCEPT; iptables -A OUTPUT -m state --state ESTABLISHED,RELATED -j ACCEPT; \
ip6tables -P OUTPUT DROP 2>/dev/null || true; \
for rule in $(echo \"$DC_ALLOW\" | tr , ' '); do \
  case \"$rule\" in *:*) iptables -A OUTPUT -d \"${rule%:*}\" -p tcp --dport \"${rule##*:}\" -j ACCEPT ;; *) iptables -A OUTPUT -d \"$rule\" -j ACCEPT ;; esac; \
done; \
exec setpriv --reuid=\"$DC_UID\" --regid=\"$DC_GID\" --clear-groups sh -c \"$1\"";

pub fn scoped_args(sb: &Sandbox, root: &Path, owner: (u32, u32), name: &str, command: &str, env: &[(String, String)], rules: &[String]) -> Vec<String> {
    let mut args: Vec<String> = vec!["run".into(), "--rm".into(), "--name".into(), name.into(), "--network".into(), "bridge".into()];
    args.extend(["--cap-drop".into(), "ALL".into(), "--cap-add".into(), "NET_ADMIN".into(), "--cap-add".into(), "SETUID".into(), "--cap-add".into(), "SETGID".into()]);
    args.extend(["--security-opt".into(), "no-new-privileges".into(), "--memory".into(), sb.memory.clone(), "--pids-limit".into(), sb.pids.to_string()]);
    args.extend(["--read-only".into(), "--tmpfs".into(), "/tmp".into(), "-v".into(), format!("{}:/work", root.display()), "-w".into(), "/work".into()]);
    args.extend(["-e".into(), format!("DC_ALLOW={}", rules.join(",")), "-e".into(), format!("DC_UID={}", owner.0), "-e".into(), format!("DC_GID={}", owner.1)]);
    for cap in &sb.add_caps {
        args.push("--cap-add".into());
        args.push(cap.clone());
    }
    for (key, value) in env {
        args.push("-e".into());
        args.push(format!("{key}={value}"));
    }
    args.extend([sb.image.clone(), "sh".into(), "-c".into(), SCOPED_SCRIPT.into(), "dc".into(), command.into()]);
    args
}

pub async fn gateway() -> Result<String, String> {
    let out = tokio::process::Command::new("docker")
        .args(["network", "inspect", "bridge", "--format", "{{range .IPAM.Config}}{{.Gateway}}{{end}}"])
        .output()
        .await
        .map_err(|e| format!("docker is not available: {e}"))?;
    let gw = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if gw.parse::<std::net::Ipv4Addr>().is_ok() { Ok(gw) } else { Err("cannot find the Docker bridge gateway".into()) }
}

pub async fn allow_rules(entries: &[String]) -> Result<Vec<String>, String> {
    let mut rules = Vec::new();
    for entry in entries {
        let entry = entry.trim();
        if entry.contains('*') {
            return Err(format!("{entry}: wildcards cannot be turned into firewall rules; list the hosts"));
        }
        let (host, port) = match entry.rsplit_once(':') {
            Some((h, p)) if p.parse::<u16>().is_ok() => (h, Some(p.to_string())),
            _ => (entry, None),
        };
        let ips: Vec<String> = if host.parse::<std::net::IpAddr>().is_ok() || host.contains('/') {
            vec![host.to_string()]
        } else {
            let addrs = tokio::net::lookup_host(format!("{host}:0")).await.map_err(|e| format!("cannot resolve {host}: {e}"))?;
            addrs.filter(|a| a.is_ipv4()).map(|a| a.ip().to_string()).collect()
        };
        for ip in ips {
            let ip = if ip.starts_with("127.") { gateway().await? } else { ip };
            if ip.contains(':') {
                return Err(format!("{entry}: IPv6 addresses are not supported in scoped mode"));
            }
            rules.push(match &port {
                Some(p) => format!("{ip}:{p}"),
                None => ip,
            });
        }
    }
    if rules.is_empty() {
        return Err("scoped networking needs at least one allowed host".into());
    }
    Ok(rules)
}

pub async fn run(sb: &Sandbox, root: &Path, command: &str, timeout: Duration, env: &[(String, String)]) -> (bool, String) {
    let name = format!("dc-sb-{}", dc_engine::nonce());
    let (uid, gid) = match std::fs::metadata(root) {
        Ok(meta) => {
            use std::os::unix::fs::MetadataExt;
            (meta.uid(), meta.gid())
        }
        Err(e) => return (false, format!("cannot read the workspace: {e}")),
    };
    let user = format!("{uid}:{gid}");
    let args = if sb.network == "scoped" {
        match allow_rules(&sb.allow).await {
            Ok(rules) => {
                let mut scoped_env = env.to_vec();
                if let Ok(gw) = gateway().await {
                    scoped_env.push(("DC_HOST".to_string(), gw));
                }
                scoped_args(sb, root, (uid, gid), &name, command, &scoped_env, &rules)
            }
            Err(e) => return (false, format!("sandbox not started: {e}")),
        }
    } else {
        docker_args(sb, root, &user, &name, command, env)
    };
    let mut cmd = tokio::process::Command::new("docker");
    cmd.args(args).stdin(std::process::Stdio::null()).kill_on_drop(true);
    match tokio::time::timeout(timeout, cmd.output()).await {
        Err(_) => {
            let _ = tokio::process::Command::new("docker").args(["kill", &name]).output().await;
            (false, format!("timed out after {}s; the container was stopped", timeout.as_secs()))
        }
        Ok(Err(e)) => (false, format!("docker is not available: {e}")),
        Ok(Ok(out)) => crate::workspace::format_output(out),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_container_gets_no_host_mounts_but_the_workspace_and_no_network_by_default() {
        let args = docker_args(&Sandbox::default(), Path::new("/srv/ws"), "1000:1000", "dc-sb-x", "ls /", &[]);
        let joined = args.join(" ");
        assert!(joined.contains("--network none"));
        assert!(joined.contains("--cap-drop ALL"));
        assert!(joined.contains("--user 1000:1000"));
        assert!(joined.contains("-v /srv/ws:/work"));
        assert_eq!(args.iter().filter(|a| a.as_str() == "-v").count(), 1);
        assert!(joined.ends_with("drogonclaw/scanners:latest sh -c ls /"));
    }

    #[test]
    fn scoped_mode_drops_privileges_before_the_command() {
        let args = scoped_args(&Sandbox { network: "scoped".into(), ..Sandbox::default() }, Path::new("/srv/ws"), (1000, 1000), "dc-sb-x", "curl http://10.0.0.5/", &[], &["10.0.0.5:8080".into()]);
        let joined = args.join(" ");
        assert!(joined.contains("--cap-add NET_ADMIN"));
        assert!(joined.contains("DC_ALLOW=10.0.0.5:8080"));
        assert!(joined.contains("DC_UID=1000"));
        assert!(!joined.contains("--user"));
        assert!(SCOPED_SCRIPT.contains("setpriv --reuid"));
        assert!(args.last().unwrap() == "curl http://10.0.0.5/");
    }

    #[tokio::test]
    async fn allow_entries_become_rules_and_wildcards_are_refused() {
        let rules = allow_rules(&["10.1.2.3:8080".into(), "10.9.0.0/16".into()]).await.unwrap();
        assert_eq!(rules, vec!["10.1.2.3:8080".to_string(), "10.9.0.0/16".to_string()]);
        assert!(allow_rules(&["*.example.com".into()]).await.is_err());
    }

    #[tokio::test]
    async fn commands_see_only_the_workspace_and_have_no_network() {
        let available = std::process::Command::new("docker").args(["image", "inspect", DEFAULT_IMAGE]).output().map(|o| o.status.success()).unwrap_or(false);
        if !available {
            return;
        }
        let dir = std::env::temp_dir().join(format!("dc-sandbox-{}", dc_engine::model::now_ms()));
        std::fs::create_dir_all(&dir).unwrap();
        let (ok, out) = run(&Sandbox::default(), &dir, "echo hi > /work/from-container.txt && cat /work/from-container.txt && (test -e /home/astra && echo leaked || echo clean)", Duration::from_secs(120), &[]).await;
        assert!(ok, "{out}");
        assert!(out.contains("hi"), "{out}");
        assert!(out.contains("clean") && !out.contains("leaked"), "host home folders must not be visible: {out}");
        assert_eq!(std::fs::read_to_string(dir.join("from-container.txt")).unwrap().trim(), "hi");
        let (net_ok, net_out) = run(&Sandbox::default(), &dir, "python3 -c \"import socket; socket.create_connection(('1.1.1.1', 80), timeout=3)\"", Duration::from_secs(120), &[]).await;
        assert!(!net_ok, "the default sandbox must have no network: {net_out}");
        let (tools_ok, tools_out) = run(&Sandbox::default(), &dir, "command -v nmap && command -v sqlmap && command -v ffuf && command -v curl", Duration::from_secs(120), &[]).await;
        assert!(tools_ok, "the scanner image must carry its tools: {tools_out}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn scoped_networking_reaches_only_the_allowed_host() {
        let available = std::process::Command::new("docker").args(["image", "inspect", DEFAULT_IMAGE]).output().map(|o| o.status.success()).unwrap_or(false);
        if !available {
            return;
        }
        let Ok(gw) = gateway().await else { return };
        let listener = match tokio::net::TcpListener::bind("0.0.0.0:0").await {
            Ok(l) => l,
            Err(_) => return,
        };
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else { return };
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut buf = [0u8; 1024];
                    let _ = stream.read(&mut buf).await;
                    let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nscoped-ok\n").await;
                });
            }
        });
        let dir = std::env::temp_dir().join(format!("dc-scoped-{}", dc_engine::model::now_ms()));
        std::fs::create_dir_all(&dir).unwrap();
        let sb = Sandbox { network: "scoped".into(), allow: vec![format!("127.0.0.1:{port}")], ..Sandbox::default() };
        let (ok, out) = run(&sb, &dir, &format!("curl -s -m 5 http://{gw}:{port}/; echo; curl -s -m 5 http://1.1.1.1/ >/dev/null || echo internet-blocked; iptables -F OUTPUT 2>/dev/null || echo rules-locked; id -u"), Duration::from_secs(120), &[]).await;
        assert!(ok, "{out}");
        assert!(out.contains("scoped-ok"), "the allowed host must answer: {out}");
        assert!(out.contains("internet-blocked"), "the internet must be blocked: {out}");
        assert!(out.contains("rules-locked"), "the command must not be able to change the firewall: {out}");
        use std::os::unix::fs::MetadataExt;
        let uid = std::fs::metadata(&dir).unwrap().uid();
        assert!(out.trim_end().ends_with(&uid.to_string()), "commands must run as the workspace owner: {out}");
        let _ = std::fs::remove_dir_all(dir);
    }
}
