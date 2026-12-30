use dc_fixtures::Build;
use std::process::ExitCode;

const USAGE: &str = "usage: dc-fixtures <vulnerable|patched> [port]\n       dc-fixtures model <app-url> [port]";

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("model") if args.len() >= 2 => {
            let port = args.get(2).and_then(|p| p.parse().ok()).unwrap_or(0);
            dc_fixtures::spawn_model_at(port, &args[1]).await.map(|p| format!("model fixture on http://127.0.0.1:{p}/v1 (calls {})", args[1]))
        }
        Some(name) if Build::parse(name).is_some() => {
            let build = Build::parse(name).unwrap_or(Build::Vulnerable);
            let port = args.get(1).and_then(|p| p.parse().ok()).unwrap_or(0);
            dc_fixtures::spawn_at(port, build).await.map(|p| format!("{} build on http://127.0.0.1:{p}/", build.name()))
        }
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(line) => {
            println!("{line}  (ctrl-c to stop)");
            let _ = tokio::signal::ctrl_c().await;
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}
