use crate::app::{App, Kind, Mode, Row, RunStatus, VERSION};
use dc_engine::Severity;
use ratatui::{
    Frame,
    layout::{Constraint, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, BorderType, Borders, Paragraph, Wrap},
};

const SPINNER: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

pub struct Palette {
    pub accent: Color,
    pub text: Color,
    pub dim: Color,
    pub faint: Color,
    pub ok: Color,
    pub warn: Color,
    pub err: Color,
    pub high: Color,
    pub medium: Color,
    pub low: Color,
    pub selected: Color,
}

pub fn palette(name: &str) -> Palette {
    match name {
        "light" => Palette {
            accent: Color::Rgb(170, 70, 0),
            text: Color::Black,
            dim: Color::Rgb(100, 100, 110),
            faint: Color::Rgb(190, 190, 195),
            ok: Color::Rgb(30, 120, 50),
            warn: Color::Rgb(150, 100, 0),
            err: Color::Rgb(180, 30, 30),
            high: Color::Rgb(180, 20, 20),
            medium: Color::Rgb(160, 95, 0),
            low: Color::Rgb(20, 105, 150),
            selected: Color::Rgb(232, 222, 210),
        },
        "dracula" => Palette {
            accent: Color::Rgb(189, 147, 249),
            text: Color::Rgb(248, 248, 242),
            dim: Color::Rgb(128, 140, 180),
            faint: Color::Rgb(68, 71, 90),
            ok: Color::Rgb(80, 250, 123),
            warn: Color::Rgb(241, 250, 140),
            err: Color::Rgb(255, 85, 85),
            high: Color::Rgb(255, 85, 85),
            medium: Color::Rgb(255, 184, 108),
            low: Color::Rgb(139, 233, 253),
            selected: Color::Rgb(68, 71, 90),
        },
        _ => Palette {
            accent: Color::Rgb(255, 140, 66),
            text: Color::Rgb(232, 232, 232),
            dim: Color::Rgb(128, 128, 138),
            faint: Color::Rgb(72, 72, 82),
            ok: Color::Rgb(120, 205, 130),
            warn: Color::Rgb(235, 195, 95),
            err: Color::Rgb(235, 105, 105),
            high: Color::Rgb(255, 95, 95),
            medium: Color::Rgb(255, 185, 70),
            low: Color::Rgb(100, 190, 235),
            selected: Color::Rgb(62, 46, 36),
        },
    }
}

fn row_style(kind: Kind, p: &Palette) -> Style {
    match kind {
        Kind::Plain => Style::default().fg(p.text),
        Kind::Dim => Style::default().fg(p.dim),
        Kind::Accent => Style::default().fg(p.accent),
        Kind::Title => Style::default().fg(p.accent).add_modifier(Modifier::BOLD),
        Kind::User => Style::default().fg(p.text).add_modifier(Modifier::BOLD),
        Kind::Ok => Style::default().fg(p.ok),
        Kind::Warn => Style::default().fg(p.warn),
        Kind::Err => Style::default().fg(p.err),
        Kind::Sev(Severity::High) => Style::default().fg(p.high).add_modifier(Modifier::BOLD),
        Kind::Sev(Severity::Medium) => Style::default().fg(p.medium).add_modifier(Modifier::BOLD),
        Kind::Sev(Severity::Low) => Style::default().fg(p.low),
        Kind::Sev(Severity::Info) => Style::default().fg(p.dim),
    }
}

fn rows_for(text: &str, width: usize) -> usize {
    text.chars().count().div_ceil(width.max(1)).max(1)
}

pub fn transcript_slice(rows: &[Row], width: usize, height: usize, scroll: usize) -> Vec<Row> {
    let end = rows.len().saturating_sub(scroll);
    let mut used = 0usize;
    let mut start = end;
    while start > 0 {
        let needed = rows_for(&rows[start - 1].text, width);
        if used + needed > height {
            break;
        }
        used += needed;
        start -= 1;
    }
    rows[start..end].to_vec()
}

const MENU_ROWS: usize = 8;

pub fn draw(f: &mut Frame, app: &App) {
    let p = palette(&app.prefs.theme);
    let area = f.area();
    let items = app.menu_items();
    let menu_h = if items.is_empty() { 0 } else { items.len().min(MENU_ROWS) as u16 + 2 };
    let panel_h = live_panel_height(app);
    let chunks = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(3),
        Constraint::Length(panel_h),
        Constraint::Length(menu_h),
        Constraint::Length(3),
        Constraint::Length(1),
    ])
    .split(area);

    header(f, chunks[0], app, &p);
    transcript(f, chunks[1], app, &p);
    if panel_h > 0 {
        live_panel(f, chunks[2], app, &p);
    }
    if menu_h > 0 {
        menu(f, chunks[3], app, &p, &items);
    }
    input_box(f, chunks[4], app, &p);
    footer(f, chunks[5], app, &p);
}

fn live_panel_height(app: &App) -> u16 {
    match app.run.as_ref() {
        Some(run) if run.status == RunStatus::Running => 3 + run.agents.len().min(8) as u16,
        _ => 0,
    }
}

fn header(f: &mut Frame, area: Rect, app: &App, p: &Palette) {
    let brand = format!(" ◆ drogonclaw {VERSION} ");
    let (state, state_color) = match app.run.as_ref().map(|r| r.status) {
        Some(RunStatus::Running) => ("  ● running ", p.ok),
        _ => ("  ● idle ", p.dim),
    };
    let target = match app.run.as_ref() {
        Some(run) => run.target.clone(),
        None => app.prefs.default_target.clone(),
    };
    let model = format!(" {} · {} ", app.prefs.agent_provider, app.prefs.agent_model);
    let right_width = model.chars().count() as u16;
    let cols = Layout::horizontal([
        Constraint::Length(brand.chars().count() as u16),
        Constraint::Min(1),
        Constraint::Length(right_width),
    ])
    .split(area);
    f.render_widget(
        Paragraph::new(Span::styled(brand, Style::default().fg(Color::Black).bg(p.accent).add_modifier(Modifier::BOLD))),
        cols[0],
    );
    f.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(state, Style::default().fg(state_color)),
            Span::styled(format!("· {target}"), Style::default().fg(p.dim)),
        ])),
        cols[1],
    );
    f.render_widget(Paragraph::new(Span::styled(model, Style::default().fg(p.faint))), cols[2]);
}

fn transcript(f: &mut Frame, area: Rect, app: &App, p: &Palette) {
    let visible = transcript_slice(&app.rows, area.width as usize, area.height as usize, app.scroll);
    let lines: Vec<Line> = visible.iter().map(|r| Line::from(Span::styled(r.text.clone(), row_style(r.kind, p)))).collect();
    f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), area);
}

fn live_panel(f: &mut Frame, area: Rect, app: &App, p: &Palette) {
    let Some(run) = app.run.as_ref() else {
        return;
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(p.accent))
        .title(Span::styled(format!(" assessment · {} ", run.target), Style::default().fg(p.accent).add_modifier(Modifier::BOLD)));
    let inner = block.inner(area);
    f.render_widget(block, area);

    let spin = SPINNER[(app.frame as usize / 2) % SPINNER.len()];
    let elapsed = run.started.elapsed().as_secs();
    let findings_color = if run.findings.is_empty() { p.dim } else { p.high };
    let mut lines = vec![Line::from(vec![
        Span::styled(format!("{spin} {}", run.phase), Style::default().fg(p.accent).add_modifier(Modifier::BOLD)),
        Span::styled(format!("   {elapsed}s   "), Style::default().fg(p.dim)),
        Span::styled(format!("{} requests", run.requests), Style::default().fg(p.text)),
        Span::styled("   ", Style::default()),
        Span::styled(format!("{} findings", run.findings.len()), Style::default().fg(findings_color)),
        Span::styled("   esc to stop", Style::default().fg(p.faint)),
    ])];
    for (name, agent) in run.agents.iter().take(8) {
        let (icon, status_text, color) = if agent.done {
            if agent.status.starts_with("error") {
                ("✗", format!("error: {}", agent.status), p.err)
            } else {
                ("✓", "done".to_string(), p.ok)
            }
        } else {
            ("●", "running".to_string(), p.accent)
        };
        let findings_style = Style::default().fg(if agent.findings > 0 { p.high } else { p.dim });
        lines.push(Line::from(vec![
            Span::styled(format!("  {icon} "), Style::default().fg(color)),
            Span::styled(format!("{name:<11}"), Style::default().fg(p.text)),
            Span::styled(format!("{status_text:<22}"), Style::default().fg(color)),
            Span::styled(format!("{:>6} req", agent.requests), Style::default().fg(p.dim)),
            Span::styled(format!("   {:>3} findings", agent.findings), findings_style),
        ]));
    }
    f.render_widget(Paragraph::new(lines), inner);
}

fn menu(f: &mut Frame, area: Rect, app: &App, p: &Palette, items: &[&crate::commands::Command]) {
    let sel = app.menu_sel.min(items.len().saturating_sub(1));
    let start = if sel >= MENU_ROWS { sel + 1 - MENU_ROWS } else { 0 };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(p.faint))
        .title(Span::styled(format!(" commands {}/{} ", sel + 1, items.len()), Style::default().fg(p.dim)));
    let inner = block.inner(area);
    f.render_widget(block, area);

    let lines: Vec<Line> = items
        .iter()
        .enumerate()
        .skip(start)
        .take(MENU_ROWS)
        .map(|(i, c)| {
            let active = i == sel;
            let mut name = Style::default().fg(p.accent).add_modifier(Modifier::BOLD);
            let mut dim = Style::default().fg(p.dim);
            if active {
                name = name.bg(p.selected);
                dim = dim.bg(p.selected);
            }
            let marker = if active { "▸ " } else { "  " };
            let args = if c.args.is_empty() { String::new() } else { format!(" {}", c.args) };
            Line::from(vec![
                Span::styled(marker, name),
                Span::styled(format!("{:<12}", c.name), name),
                Span::styled(format!("{:<30} ", args.chars().take(29).collect::<String>()), dim),
                Span::styled(c.desc, dim),
            ])
        })
        .collect();
    f.render_widget(Paragraph::new(lines), inner);
}

fn input_box(f: &mut Frame, area: Rect, app: &App, p: &Palette) {
    let (title, placeholder, prompt, shown, border) = match app.mode {
        Mode::Password => (
            " password ".to_string(),
            "type the password · Enter saves it in memory · Esc cancels".to_string(),
            "› ",
            "•".repeat(app.input.chars().count()),
            p.accent,
        ),
        Mode::Setup => (
            " setup ".to_string(),
            "answer the question above · Enter continues · Esc leaves setup".to_string(),
            "› ",
            app.input.clone(),
            p.accent,
        ),
        Mode::Normal => (
            " prompt ".to_string(),
            "Type / for commands, or /scan <url> to start an assessment".to_string(),
            "❯ ",
            app.input.clone(),
            p.accent,
        ),
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(border))
        .title(Span::styled(title, Style::default().fg(p.accent)));
    let inner = block.inner(area);
    f.render_widget(block, area);
    let content = if shown.is_empty() {
        Line::from(vec![Span::styled(prompt, Style::default().fg(p.accent)), Span::styled(placeholder, Style::default().fg(p.dim))])
    } else {
        Line::from(vec![Span::styled(prompt, Style::default().fg(p.accent)), Span::styled(shown.clone(), Style::default().fg(p.text))])
    };
    f.render_widget(Paragraph::new(content), inner);
    let x = inner.x + prompt.chars().count() as u16 + shown.chars().count() as u16;
    f.set_cursor_position((x.min(inner.right().saturating_sub(1)), inner.y));
}

fn footer(f: &mut Frame, area: Rect, app: &App, p: &Palette) {
    let keys: Vec<(&str, &str)> = if app.run_active() {
        vec![("esc", "stop"), ("ctrl+c", "clear")]
    } else {
        match app.mode {
            Mode::Password => vec![("enter", "save password"), ("esc", "cancel")],
            Mode::Setup => vec![("enter", "continue"), ("esc", "leave setup")],
            Mode::Normal => vec![("/", "commands"), ("tab", "complete"), ("pgup/pgdn", "scroll"), ("ctrl+l", "clear"), ("ctrl+d", "exit")],
        }
    };
    let mut spans = Vec::new();
    for (key, label) in keys {
        spans.push(Span::styled(format!(" {key} "), Style::default().fg(Color::Black).bg(p.dim)));
        spans.push(Span::styled(format!(" {label}   "), Style::default().fg(p.dim)));
    }
    f.render_widget(Paragraph::new(Line::from(spans)), area);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(text: &str) -> Row {
        Row { kind: Kind::Plain, text: text.to_string() }
    }

    #[test]
    fn slice_keeps_the_newest_rows_that_fit() {
        let rows: Vec<Row> = (0..10).map(|i| row(&format!("row {i}"))).collect();
        let visible = transcript_slice(&rows, 80, 3, 0);
        assert_eq!(visible.iter().map(|r| r.text.as_str()).collect::<Vec<_>>(), vec!["row 7", "row 8", "row 9"]);
        assert_eq!(transcript_slice(&rows, 80, 3, 2).last().map(|r| r.text.as_str()), Some("row 7"));
    }

    #[test]
    fn wrapped_rows_count_as_several_lines() {
        let rows = vec![row("short"), row(&"x".repeat(25))];
        assert_eq!(transcript_slice(&rows, 10, 3, 0).len(), 1);
    }
}
