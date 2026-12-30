mod app;
mod commands;
mod config;
mod ui;

pub use app::App;

use crossterm::{
    event::{self as cte, Event as CtEvent, KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};
use ratatui::{Terminal, backend::CrosstermBackend};
use std::io;
use std::path::PathBuf;
use std::time::Duration;
use tokio::runtime::Runtime;

pub fn on_key(app: &mut App, key: KeyEvent, rt: &Runtime) {
    if key.modifiers.contains(KeyModifiers::CONTROL) {
        match key.code {
            KeyCode::Char('c') => app.ctrl_c(),
            KeyCode::Char('d') => app.ctrl_d(),
            KeyCode::Char('l') => app.clear_screen(),
            KeyCode::Char('u') => app.input.clear(),
            _ => {}
        }
        return;
    }
    match key.code {
        KeyCode::Enter => {
            let items = app.menu_items();
            if let Some(selected) = items.get(app.menu_sel.min(items.len().saturating_sub(1))) {
                if selected.name != app.input.trim() {
                    app.complete();
                    return;
                }
            }
            app.submit(rt);
        }
        KeyCode::Esc => app.escape(),
        KeyCode::Tab => app.complete(),
        KeyCode::Up => {
            if app.menu_open() {
                app.menu_prev();
            } else {
                app.recall_prev();
            }
        }
        KeyCode::Down => {
            if app.menu_open() {
                app.menu_next();
            } else {
                app.recall_next();
            }
        }
        KeyCode::PageUp => app.scroll += 5,
        KeyCode::PageDown => app.scroll = app.scroll.saturating_sub(5),
        KeyCode::Backspace => {
            app.input.pop();
            app.menu_sel = 0;
        }
        KeyCode::Char(c) => {
            app.input.push(c);
            app.menu_sel = 0;
        }
        _ => {}
    }
}

struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
    }
}

pub fn run(db: PathBuf, prefs_path: PathBuf) -> Result<(), String> {
    let rt = Runtime::new().map_err(|e| format!("cannot start runtime: {e}"))?;
    enable_raw_mode().map_err(|e| format!("cannot enter raw mode: {e}"))?;
    let _guard = TerminalGuard;
    execute!(io::stdout(), EnterAlternateScreen).map_err(|e| format!("cannot open the terminal screen: {e}"))?;
    let mut terminal = Terminal::new(CrosstermBackend::new(io::stdout())).map_err(|e| format!("terminal: {e}"))?;
    let mut app = App::new(db, prefs_path);
    loop {
        app.tick(&rt);
        terminal.draw(|f| ui::draw(f, &app)).map_err(|e| format!("draw: {e}"))?;
        if app.quit {
            break;
        }
        if cte::poll(Duration::from_millis(60)).map_err(|e| format!("input: {e}"))? {
            if let CtEvent::Key(key) = cte::read().map_err(|e| format!("input: {e}"))? {
                if key.kind == KeyEventKind::Press {
                    on_key(&mut app, key, &rt);
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::{Mode, RunState, RunStatus};
    use ratatui::backend::TestBackend;
    use std::collections::BTreeMap;
    use std::time::Instant;

    fn rt() -> Runtime {
        Runtime::new().expect("runtime")
    }

    fn scratch(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("dc-tui-{name}-{}", dc_engine::model::now_ms())).join("config.json")
    }

    fn fresh(name: &str) -> App {
        let prefs = scratch(name);
        let _ = std::fs::remove_file(&prefs);
        App::new(prefs.with_file_name("runs.db"), prefs)
    }

    fn existing(name: &str) -> App {
        let prefs = scratch(name);
        config::save(&prefs, &config::Prefs::default()).expect("save defaults");
        App::new(prefs.with_file_name("runs.db"), prefs)
    }

    fn type_text(app: &mut App, rt: &Runtime, text: &str) {
        for c in text.chars() {
            on_key(app, KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE), rt);
        }
    }

    fn press(app: &mut App, rt: &Runtime, code: KeyCode) {
        on_key(app, KeyEvent::new(code, KeyModifiers::NONE), rt);
    }

    fn ctrl(app: &mut App, rt: &Runtime, c: char) {
        on_key(app, KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL), rt);
    }

    fn text(app: &App) -> String {
        app.rows.iter().map(|r| r.text.clone()).collect::<Vec<_>>().join("\n")
    }

    fn screen(app: &App, width: u16, height: u16) -> String {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).expect("terminal");
        terminal.draw(|f| ui::draw(f, app)).expect("draw");
        let buffer = terminal.backend().buffer().clone();
        let mut out = String::new();
        for y in 0..buffer.area.height {
            for x in 0..buffer.area.width {
                out.push_str(buffer[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    fn fake_running(app: &mut App) {
        let mut agents = BTreeMap::new();
        agents.insert("ports".to_string(), app::AgentRow { status: "ok".into(), done: true, requests: 0, findings: 1, ms: 1 });
        agents.insert("crawl".to_string(), app::AgentRow { status: "running".into(), done: false, requests: 0, findings: 0, ms: 0 });
        app.run = Some(RunState {
            target: "http://127.0.0.1:3000/".into(),
            status: RunStatus::Running,
            phase: "crawl".into(),
            started: Instant::now(),
            elapsed: None,
            agents,
            findings: Vec::new(),
            requests: 12,
            recorded: None,
            rx: None,
            task: None,
        });
    }

    #[test]
    fn first_run_opens_with_the_welcome_card_and_setup() {
        let app = fresh("first");
        assert_eq!(app.mode, Mode::Setup);
        let s = screen(&app, 110, 32);
        assert!(s.contains("drogonclaw"), "{s}");
        assert!(s.contains("Welcome. Let's set your defaults."), "{s}");
    }

    #[test]
    fn existing_install_opens_straight_to_the_prompt() {
        let app = existing("again");
        assert_eq!(app.mode, Mode::Normal);
        assert!(screen(&app, 110, 32).contains("Type / for commands"));
    }

    #[test]
    fn esc_stops_a_running_assessment_and_ctrl_c_does_not() {
        let rt = rt();
        let mut app = existing("esc");
        fake_running(&mut app);
        ctrl(&mut app, &rt, 'c');
        assert!(app.run_active(), "Ctrl+C must not stop a run");
        assert!(text(&app).contains("press Ctrl+C again to exit"));
        press(&mut app, &rt, KeyCode::Esc);
        assert!(!app.run_active(), "Esc must stop the run");
        assert!(text(&app).contains("Stopped with Esc"), "{}", text(&app));
        assert!(!app.quit);
    }

    #[test]
    fn ctrl_c_clears_the_prompt_then_exits_on_a_second_press() {
        let rt = rt();
        let mut app = existing("ctrlc");
        type_text(&mut app, &rt, "/he");
        ctrl(&mut app, &rt, 'c');
        assert!(app.input.is_empty());
        assert!(!app.quit);
        ctrl(&mut app, &rt, 'c');
        assert!(!app.quit, "first press on an empty prompt only arms the exit");
        ctrl(&mut app, &rt, 'c');
        assert!(app.quit, "second press exits");
    }

    #[test]
    fn enter_on_a_partial_command_completes_it_first() {
        let rt = rt();
        let mut app = existing("complete");
        type_text(&mut app, &rt, "/sc");
        press(&mut app, &rt, KeyCode::Enter);
        assert_eq!(app.input, "/scan ");
        assert!(app.run.is_none(), "completion must not start a scan");
    }

    #[test]
    fn typing_a_slash_shows_the_menu_and_tab_completes_the_selection() {
        let rt = rt();
        let mut app = existing("menu");
        type_text(&mut app, &rt, "/s");
        let s = screen(&app, 120, 32);
        assert!(s.contains("/scan"), "{s}");
        assert!(s.contains("/setup"), "{s}");
        press(&mut app, &rt, KeyCode::Tab);
        assert!(app.input.starts_with('/') && app.input.ends_with(' '));
    }

    #[test]
    fn unknown_commands_suggest_the_nearest_one() {
        let rt = rt();
        let mut app = existing("typo");
        type_text(&mut app, &rt, "/scna");
        press(&mut app, &rt, KeyCode::Enter);
        assert!(text(&app).contains("Did you mean /scan?"));
    }

    #[test]
    fn non_local_scans_need_the_authorized_flag() {
        let rt = rt();
        let mut app = existing("auth");
        type_text(&mut app, &rt, "/scan https://app.example.com/");
        press(&mut app, &rt, KeyCode::Enter);
        assert!(text(&app).contains("--authorized"), "{}", text(&app));
        assert!(app.run.is_none());
    }

    #[test]
    fn setup_with_defaults_saves_and_returns_to_the_prompt() {
        let rt = rt();
        let mut app = fresh("setup-defaults");
        for _ in 0..4 {
            press(&mut app, &rt, KeyCode::Enter);
        }
        assert_eq!(app.mode, Mode::Normal);
        assert!(app.prefs_path.exists(), "setup must save");
        assert_eq!(app.prefs.default_target, "http://127.0.0.1:3000/");
    }

    #[test]
    fn setup_with_a_login_saves_it_but_never_the_password() {
        let rt = rt();
        let mut app = fresh("setup-login");
        press(&mut app, &rt, KeyCode::Enter);
        press(&mut app, &rt, KeyCode::Enter);
        type_text(&mut app, &rt, "y");
        press(&mut app, &rt, KeyCode::Enter);
        type_text(&mut app, &rt, "http://127.0.0.1:3000/rest/user/login");
        press(&mut app, &rt, KeyCode::Enter);
        type_text(&mut app, &rt, "alice@lab.test");
        press(&mut app, &rt, KeyCode::Enter);
        type_text(&mut app, &rt, "email");
        press(&mut app, &rt, KeyCode::Enter);
        type_text(&mut app, &rt, "dracula");
        press(&mut app, &rt, KeyCode::Enter);
        assert_eq!(app.mode, Mode::Normal);
        assert_eq!(app.prefs.theme, "dracula");
        let saved = std::fs::read_to_string(&app.prefs_path).expect("saved file");
        assert!(saved.contains("alice@lab.test"));
        assert!(!saved.to_ascii_lowercase().contains("password"), "no password field may be saved");
    }

    #[test]
    fn a_scan_with_a_saved_login_asks_for_the_password_hidden() {
        let rt = rt();
        let mut app = existing("pw-ask");
        type_text(&mut app, &rt, "/login http://127.0.0.1:3000/rest/user/login alice@lab.test email");
        press(&mut app, &rt, KeyCode::Enter);
        assert_eq!(app.mode, Mode::Password);
        type_text(&mut app, &rt, "hunter2-secret");
        assert!(!screen(&app, 120, 32).contains("hunter2"), "masked while typing");
        press(&mut app, &rt, KeyCode::Enter);
        assert_eq!(app.mode, Mode::Normal);
        assert!(!text(&app).contains("hunter2"), "password must not reach the transcript");
        assert_eq!(app.password.as_deref(), Some("hunter2-secret"));
        assert!(!app.prefs_path.exists() || !std::fs::read_to_string(&app.prefs_path).unwrap_or_default().contains("hunter2"));
    }

    #[test]
    fn esc_cancels_password_entry() {
        let rt = rt();
        let mut app = existing("pw-esc");
        type_text(&mut app, &rt, "/login http://127.0.0.1:3000/rest/user/login alice@lab.test");
        press(&mut app, &rt, KeyCode::Enter);
        press(&mut app, &rt, KeyCode::Esc);
        assert_eq!(app.mode, Mode::Normal);
        assert!(app.password.is_none());
    }

    #[test]
    fn running_assessment_panel_shows_agents_and_the_stop_key() {
        let mut app = existing("panel");
        fake_running(&mut app);
        let s = screen(&app, 120, 32);
        assert!(s.contains("esc to stop"), "{s}");
        assert!(s.contains("ports"), "{s}");
        assert!(s.contains("crawl"), "{s}");
    }

    #[test]
    fn help_lists_every_command_and_both_stop_keys() {
        let rt = rt();
        let mut app = existing("help");
        type_text(&mut app, &rt, "/help");
        press(&mut app, &rt, KeyCode::Enter);
        let t = text(&app);
        for cmd in commands::COMMANDS.iter().filter(|c| commands::listed(c)) {
            assert!(t.contains(cmd.name), "help misses {}", cmd.name);
        }
        assert!(t.contains("Esc stop a running assessment"));
        assert!(t.contains("Ctrl+C clear the prompt; press twice to exit"));
    }

    #[test]
    fn exit_and_new_behave() {
        let rt = rt();
        let mut app = existing("exit");
        type_text(&mut app, &rt, "/exit");
        press(&mut app, &rt, KeyCode::Enter);
        assert!(app.quit);
        let mut fresh_app = existing("new");
        type_text(&mut fresh_app, &rt, "/new");
        press(&mut fresh_app, &rt, KeyCode::Enter);
        assert!(text(&fresh_app).contains("fresh session"));
    }

    #[test]
    fn free_text_without_a_key_says_which_key_is_missing() {
        let rt = rt();
        let mut app = existing("nokey");
        app.prefs.agent_provider = "nvidia".into();
        unsafe { std::env::remove_var("NVIDIA_API_KEY") };
        type_text(&mut app, &rt, "find the flag");
        press(&mut app, &rt, KeyCode::Enter);
        assert!(text(&app).contains("type /key nvidia"), "{}", text(&app));
        assert!(app.agent.is_none());
    }

    #[test]
    fn model_command_saves_provider_and_model() {
        let rt = rt();
        let mut app = existing("model");
        type_text(&mut app, &rt, "/model nvidia qwen/qwen4-35b-a3b");
        press(&mut app, &rt, KeyCode::Enter);
        assert_eq!(app.prefs.agent_provider, "nvidia");
        assert_eq!(app.prefs.agent_model, "qwen/qwen4-35b-a3b");
        let saved = std::fs::read_to_string(&app.prefs_path).unwrap();
        assert!(saved.contains("qwen/qwen4-35b-a3b"));
        type_text(&mut app, &rt, "/model bogus x");
        press(&mut app, &rt, KeyCode::Enter);
        assert!(text(&app).contains("usage: /model"));
    }

    #[test]
    fn api_key_is_hidden_stored_owner_only_and_never_echoed() {
        let rt = rt();
        let mut app = existing("apikey");
        type_text(&mut app, &rt, "/key nvidia");
        press(&mut app, &rt, KeyCode::Enter);
        assert_eq!(app.mode, Mode::Password);
        type_text(&mut app, &rt, "nvapi-SECRETVALUE1234");
        assert!(!screen(&app, 120, 32).contains("SECRETVALUE"), "masked while typing");
        press(&mut app, &rt, KeyCode::Enter);
        assert_eq!(app.mode, Mode::Normal);
        assert_eq!(app.prefs.api_keys.get("nvidia").map(String::as_str), Some("nvapi-SECRETVALUE1234"));
        assert!(!text(&app).contains("SECRETVALUE"), "the key must not reach the transcript");
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&app.prefs_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "config must be owner-only");
        type_text(&mut app, &rt, "/key show");
        press(&mut app, &rt, KeyCode::Enter);
        assert!(text(&app).contains("ends 1234"), "{}", text(&app));
        assert!(!text(&app).contains("SECRETVALUE"));
    }

    #[test]
    fn the_header_shows_state_and_the_footer_lists_the_keys() {
        let app = existing("chrome");
        let shot = screen(&app, 100, 30);
        assert!(shot.lines().next().unwrap().contains("drogonclaw"), "{shot}");
        assert!(shot.contains("● idle"), "{shot}");
        assert!(shot.lines().last().unwrap().contains("commands"), "{shot}");
    }

    #[test]
    fn typing_a_slash_opens_the_command_menu_with_a_selection() {
        let mut app = existing("menu");
        app.input = "/".into();
        let shot = screen(&app, 100, 30);
        assert!(shot.contains("commands 1/"), "{shot}");
        assert!(shot.contains("▸ /scan"), "{shot}");
    }

    #[test]
    fn a_running_assessment_gets_a_card_with_each_agent() {
        let mut app = existing("card");
        fake_running(&mut app);
        let shot = screen(&app, 100, 30);
        assert!(shot.contains("assessment · http://127.0.0.1:3000/"), "{shot}");
        assert!(shot.contains("✓ ports"), "{shot}");
        assert!(shot.contains("● crawl"), "{shot}");
        assert!(shot.lines().last().unwrap().contains("stop"), "{shot}");
    }
}
