//! locksmith-client-tui: terminal UI for the Locksmith engine.
//! Shows downloads, progress bars, sources and peers; keys: q quit,
//! p pause/resume selected, c cancel, r refresh.

use std::io;
use std::time::Duration;

use anyhow::Result;
use crossterm::event::{self, Event, KeyCode};
use crossterm::terminal::{disable_raw_mode, enable_raw_mode};
use crossterm::ExecutableCommand;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Gauge, List, ListItem, Paragraph};
use ratatui::Terminal;

use locksmith_config::EngineConfig;
use locksmith_engine::{DownloadStatus, Engine};

struct App {
    downloads: Vec<DownloadStatus>,
    selected: usize,
    peers: Vec<String>,
    message: String,
}

pub async fn run(engine: Engine, _cfg: EngineConfig) -> Result<()> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    stdout.execute(crossterm::terminal::EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let mut app = App {
        downloads: vec![],
        selected: 0,
        peers: vec![],
        message: String::new(),
    };
    let result = event_loop(&mut terminal, &engine, &mut app).await;

    disable_raw_mode()?;
    terminal
        .backend_mut()
        .execute(crossterm::terminal::LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    result
}

async fn event_loop(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    engine: &Engine,
    app: &mut App,
) -> Result<()> {
    loop {
        refresh(engine, app).await;
        terminal.draw(|f| draw(f, app))?;

        if event::poll(Duration::from_millis(500))? {
            if let Event::Key(key) = event::read()? {
                match key.code {
                    KeyCode::Char('q') | KeyCode::Esc => return Ok(()),
                    KeyCode::Char('j') | KeyCode::Down if !app.downloads.is_empty() => {
                        app.selected = (app.selected + 1) % app.downloads.len();
                    }
                    KeyCode::Char('k') | KeyCode::Up if !app.downloads.is_empty() => {
                        app.selected =
                            (app.selected + app.downloads.len() - 1) % app.downloads.len();
                    }
                    KeyCode::Char('p') => toggle_pause(engine, app).await,
                    KeyCode::Char('c') => {
                        if let Some(d) = app.downloads.get(app.selected) {
                            let id = d.id.clone();
                            let _ = engine.cancel(&id);
                            app.message = format!("cancelled {id}");
                        }
                    }
                    KeyCode::Char('r') => app.message.clear(),
                    _ => {}
                }
            }
        }
    }
}

async fn refresh(engine: &Engine, app: &mut App) {
    app.downloads = engine.list_downloads();
    if app.downloads.is_empty() {
        app.selected = 0;
    } else if app.selected >= app.downloads.len() {
        app.selected = app.downloads.len() - 1;
    }
    app.peers = engine
        .connected_peers()
        .iter()
        .map(|p| format!("{} {}", p.node_id, p.addr))
        .collect();
}

async fn toggle_pause(engine: &Engine, app: &mut App) {
    if let Some(d) = app.downloads.get(app.selected) {
        let id = d.id.clone();
        let res = if d.state == "paused" {
            engine.resume(&id).await.map(|_| format!("resumed {id}"))
        } else {
            engine.pause(&id).map(|_| format!("paused {id}"))
        };
        app.message = res.unwrap_or_else(|e| format!("error: {e}"));
    }
}

fn draw(f: &mut ratatui::Frame, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(10), Constraint::Length(8)])
        .split(f.area());

    let items: Vec<ListItem> = app
        .downloads
        .iter()
        .enumerate()
        .map(|(i, d)| {
            let pct = (d.verified_bytes.saturating_mul(100) / d.total_bytes.max(1)) as u16;
            let style = if i == app.selected {
                Style::default().add_modifier(Modifier::REVERSED)
            } else {
                Style::default()
            };
            ListItem::new(Line::from(vec![
                Span::styled(
                    format!("{:<8} ", d.state),
                    Style::default().fg(state_color(&d.state)),
                ),
                Span::styled(format!("{:<28} ", d.name), style),
                Span::raw(format!(
                    "{pct:>3}%  {}/{} pieces",
                    d.completed_pieces, d.total_pieces
                )),
            ]))
        })
        .collect();

    let list = List::new(items).block(
        Block::default()
            .borders(Borders::ALL)
            .title("Downloads (j/k select, p pause/resume, c cancel, q quit)"),
    );
    f.render_widget(list, chunks[0]);

    let detail = app.downloads.get(app.selected);
    let mut lines: Vec<Line> = Vec::new();
    if let Some(d) = detail {
        let pct = if d.total_bytes > 0 {
            d.verified_bytes as f64 / d.total_bytes as f64
        } else {
            0.0
        };
        lines.push(Line::from(format!("id: {}  swarm: {}", d.id, d.swarm_id)));
        lines.push(Line::from(format!("dest: {}", d.dest_dir)));
        lines.push(Line::from(""));
        for src in &d.sources {
            lines.push(Line::from(format!(
                "  src {:<10} bytes={} ok={} fail={} score={:.2}",
                src.id, src.bytes, src.requests_ok, src.requests_failed, src.score
            )));
        }
        let gauge = Gauge::default()
            .gauge_style(Style::default().fg(Color::Cyan))
            .percent((pct * 100.0) as u16)
            .label(format!("{} / {} bytes", d.verified_bytes, d.total_bytes));
        f.render_widget(
            Paragraph::new(lines).block(Block::default().borders(Borders::ALL).title("Detail")),
            chunks[1],
        );
        // render gauge in a sub-area — simple approach: draw it below detail
        let gauge_area = ratatui::layout::Rect {
            y: chunks[1].y + 6,
            height: 1,
            ..chunks[1]
        };
        if gauge_area.height > 0 {
            f.render_widget(gauge, gauge_area);
        }
    } else {
        lines.push(Line::from("no downloads"));
        lines.push(Line::from(format!("peers: {}", app.peers.len())));
        for p in app.peers.iter().take(10) {
            lines.push(Line::from(format!("  {p}")));
        }
        f.render_widget(
            Paragraph::new(lines).block(Block::default().borders(Borders::ALL).title("Peers")),
            chunks[1],
        );
    }
    if !app.message.is_empty() {
        let msg_area = ratatui::layout::Rect {
            y: f.area().y + f.area().height - 1,
            height: 1,
            ..f.area()
        };
        f.render_widget(
            Paragraph::new(app.message.clone()).style(Style::default().fg(Color::Yellow)),
            msg_area,
        );
    }
}

fn state_color(state: &str) -> Color {
    match state {
        "completed" => Color::Green,
        "failed" | "cancelled" => Color::Red,
        "paused" => Color::Yellow,
        "downloading" | "verifying" => Color::Cyan,
        _ => Color::Gray,
    }
}
