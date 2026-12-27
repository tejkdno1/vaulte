use std::io::{self, IsTerminal, stdout};
use std::path::PathBuf;
use std::time::Duration;

use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::Modifier;
use ratatui::text::{Line as TuiLine, Span};
use ratatui::widgets::{Paragraph, Wrap};

use crate::app::App;
use crate::screens::{LineKind, Screen, ViewLine};
use crate::start::{self, StartModel};
use crate::theme::Theme;

pub fn run(state_dir: PathBuf) -> Result<(), String> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(
            "vaulte needs a terminal for the chat screen. Use vaulte status, or open a terminal and run vaulte."
                .into(),
        );
    }
    enable_raw_mode().map_err(|err| err.to_string())?;
    let mut stdout = stdout();
    execute!(stdout, EnterAlternateScreen).map_err(|err| err.to_string())?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend).map_err(|err| err.to_string())?;
    let result = event_loop(&mut terminal, App::new(state_dir), Theme::detect());
    disable_raw_mode().ok();
    execute!(terminal.backend_mut(), LeaveAlternateScreen).ok();
    terminal.show_cursor().ok();
    result
}

fn event_loop(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    mut app: App,
    theme: Theme,
) -> Result<(), String> {
    loop {
        app.poll_job();
        terminal
            .draw(|frame| draw(frame, &app, theme))
            .map_err(|err| err.to_string())?;
        if !event::poll(Duration::from_millis(200)).map_err(|err| err.to_string())? {
            continue;
        }
        let Event::Key(key) = event::read().map_err(|err| err.to_string())? else {
            continue;
        };
        if key.kind != KeyEventKind::Press {
            continue;
        }
        match key.code {
            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => return Ok(()),
            KeyCode::Esc => {
                if app.on_esc() {
                    return Ok(());
                }
            }
            KeyCode::Enter => {
                if app.submit() {
                    return Ok(());
                }
            }
            KeyCode::Up => app.move_sel(-1),
            KeyCode::Down => app.move_sel(1),
            KeyCode::Backspace => {
                app.input.pop();
                app.suggest_sel = 0;
            }
            KeyCode::Tab | KeyCode::BackTab | KeyCode::Char('\t') => app.complete(),
            KeyCode::Char('d')
                if app.input.is_empty()
                    && !key.modifiers.contains(KeyModifiers::CONTROL)
                    && matches!(
                        app.screen,
                        crate::screens::Screen::Home | crate::screens::Screen::Blocked
                    ) =>
            {
                app.details = !app.details;
                if app.screen == crate::screens::Screen::Blocked {
                    app.screen = crate::screens::Screen::Details;
                }
            }
            KeyCode::Char('?')
                if app.input.is_empty()
                    && app.screen == crate::screens::Screen::Home
                    && !key.modifiers.contains(KeyModifiers::CONTROL) =>
            {
                app.open_help();
            }
            KeyCode::Char(ch) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                app.input.push(ch);
                app.suggest_sel = 0;
            }
            _ => {}
        }
    }
}

fn draw(frame: &mut ratatui::Frame<'_>, app: &App, theme: Theme) {
    if app.screen == Screen::Home {
        draw_start(frame, app, theme);
        return;
    }
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2),
            Constraint::Min(5),
            Constraint::Length(1),
            Constraint::Length(1),
        ])
        .split(frame.area());

    let width = chunks[0].width as usize;
    let right = app.esc_label();
    let pad = width.saturating_sub(7 + right.len());
    let title = format!("VAULTE{}{right}", " ".repeat(pad.max(1)));
    frame.render_widget(
        Paragraph::new(TuiLine::from(vec![
            Span::styled("▌ ", theme.gold()),
            Span::styled(title, theme.title()),
        ])),
        chunks[0],
    );

    let mut lines = Vec::new();
    for line in app.lines() {
        lines.push(draw_line(&line, theme));
    }
    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .style(theme.body()),
        chunks[1],
    );

    frame.render_widget(
        Paragraph::new(format!("> {}", app.input)).style(theme.body()),
        chunks[2],
    );
    frame.render_widget(Paragraph::new(app.hint()).style(theme.hint()), chunks[3]);
}

fn draw_start(frame: &mut ratatui::Frame<'_>, app: &App, theme: Theme) {
    let facts = app.facts();
    let model = start::model(&app.state_dir, &facts);
    let width = frame.area().width as usize;
    let lines = start::render(width, &model);
    let box_height = u16::try_from(lines.len()).unwrap_or(u16::MAX);
    let input_width = crate::input::line_width(width);
    let label = crate::input::prompt_label(&app.box_label());
    let prompt_rows = crate::input::prompt_lines(input_width, &label, &app.input);
    let suggestions = app.suggestions();
    let suggest_height = u16::try_from(suggestions.len()).unwrap_or(0);
    let input_height = 3u16.saturating_add(u16::try_from(prompt_rows.len()).unwrap_or(1));
    let talk_height =
        u16::try_from(
            app.talk
                .len()
                .saturating_add(if app.talk.is_empty() { 0 } else { 1 }),
        )
        .unwrap_or(0);
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(box_height),
            Constraint::Length(1),
            Constraint::Length(talk_height),
            Constraint::Length(suggest_height),
            Constraint::Length(input_height),
            Constraint::Min(0),
        ])
        .split(frame.area());
    let mut painted = Vec::new();
    for line in lines {
        painted.push(paint_start_line(&line, &model, theme));
    }
    frame.render_widget(Paragraph::new(painted).style(theme.body()), chunks[0]);

    let mut talk = Vec::new();
    if !app.talk.is_empty() {
        talk.push(TuiLine::from(""));
    }
    for line in &app.talk {
        if line.prompt {
            talk.push(TuiLine::from(vec![
                Span::styled(" ▌ ", theme.gold()),
                Span::styled(format!("{} ", start::prompt_prefix()), theme.title()),
                Span::styled("▸ ", theme.gold()),
                Span::styled(line.text.clone(), theme.body()),
            ]));
        } else {
            let style = if line.danger {
                theme.block()
            } else {
                theme.body()
            };
            talk.push(TuiLine::from(vec![
                Span::raw(" "),
                Span::styled("│ ", theme.gold()),
                Span::styled(line.text.clone(), style),
            ]));
        }
    }
    let visible = chunks[2].height as usize;
    if talk.len() > visible {
        talk = talk.split_off(talk.len() - visible);
    }
    frame.render_widget(Paragraph::new(talk).style(theme.body()), chunks[2]);

    if !suggestions.is_empty() {
        let mut rows = Vec::new();
        for (index, item) in suggestions.iter().enumerate() {
            let mark = if index == app.suggest_sel {
                "▸ "
            } else {
                "  "
            };
            rows.push(TuiLine::from(Span::styled(
                format!("{mark}{item}"),
                theme.grey(),
            )));
        }
        frame.render_widget(Paragraph::new(rows), chunks[3]);
    }

    let mut input_lines = Vec::new();
    input_lines.push(TuiLine::from(Span::styled(
        crate::input::rule(input_width),
        theme.grey(),
    )));
    for (index, row) in prompt_rows.iter().enumerate() {
        if index == 0 {
            let prefix = format!("  {label} ");
            let rest = row.strip_prefix(&prefix).unwrap_or(row);
            input_lines.push(TuiLine::from(vec![
                Span::raw("  "),
                Span::styled(label.clone(), theme.gold()),
                Span::raw(" "),
                Span::styled(rest.to_string(), theme.body()),
            ]));
        } else {
            input_lines.push(TuiLine::from(Span::styled(row.clone(), theme.body())));
        }
    }
    input_lines.push(TuiLine::from(Span::styled(
        crate::input::rule(input_width),
        theme.grey(),
    )));
    input_lines.push(TuiLine::from(Span::styled(
        crate::input::HINT.to_string(),
        theme.grey(),
    )));
    frame.render_widget(Paragraph::new(input_lines), chunks[4]);
}

fn paint_start_line(line: &str, model: &StartModel, theme: Theme) -> TuiLine<'static> {
    let mut spans = Vec::new();
    for ch in line.chars() {
        let style = if "╔╗╚╝║═╦╩╠╣╬╟╢┌┐└┘─│┏┓┗┛┃◆●▸".contains(ch)
        {
            theme.gold()
        } else {
            theme.body()
        };
        spans.push(Span::styled(ch.to_string(), style));
    }
    let text: String = spans.iter().map(|span| span.content.as_ref()).collect();
    if text.contains("V A U L T E") || text.contains("RECENT") || text.contains("COMMANDS") {
        return TuiLine::from(Span::styled(line.to_string(), theme.title()));
    }
    if model
        .recent
        .iter()
        .any(|item| item.blocked && text.contains(&item.text))
    {
        return TuiLine::from(Span::styled(line.to_string(), theme.block()));
    }
    TuiLine::from(spans)
}

fn draw_line(line: &ViewLine, theme: Theme) -> TuiLine<'static> {
    let mut spans = Vec::new();
    if line.rail() {
        spans.push(Span::styled("▌ ", theme.gold()));
    } else if line.kind != LineKind::Blank {
        spans.push(Span::raw("  "));
    }
    if line.selected {
        spans.push(Span::styled("▸ ", theme.gold()));
    } else if line.kind == LineKind::Choice {
        spans.push(Span::raw("  "));
    }
    let style = if line.danger {
        theme.block()
    } else if line.kind == LineKind::Heading {
        theme.title()
    } else if line.selected {
        theme.body().add_modifier(Modifier::BOLD)
    } else {
        theme.body()
    };
    spans.push(Span::styled(line.text.clone(), style));
    TuiLine::from(spans)
}
