use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table, TableState, Tabs};
use ratatui::{Frame, Terminal};
use tokio::task::JoinSet;

use auth_switch_core::credential_sessions::selected_secret;
use auth_switch_core::error::Result;
use auth_switch_core::provider::{
    AccountSummary, ProviderAdapter, ProviderId, SwitchOptions, UsageSnapshot,
};
use auth_switch_core::registry::RegistryStore;
use auth_switch_core::usage_store::UsageStore;
use auth_switch_core::vault::SecretVault;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TabFilter {
    All,
    Claude,
    Codex,
    Antigravity,
}

impl TabFilter {
    fn index(self) -> usize {
        match self {
            Self::All => 0,
            Self::Claude => 1,
            Self::Codex => 2,
            Self::Antigravity => 3,
        }
    }

    fn next(self) -> Self {
        match self {
            Self::All => Self::Claude,
            Self::Claude => Self::Codex,
            Self::Codex => Self::Antigravity,
            Self::Antigravity => Self::All,
        }
    }

    fn provider(self) -> Option<ProviderId> {
        match self {
            Self::All => None,
            Self::Claude => Some(ProviderId::Claude),
            Self::Codex => Some(ProviderId::Codex),
            Self::Antigravity => Some(ProviderId::Antigravity),
        }
    }
}

struct TuiState {
    tab: TabFilter,
    table_state: TableState,
    accounts: Vec<AccountSummary>,
    active_ids: HashMap<ProviderId, String>,
    usage_map: HashMap<String, UsageSnapshot>,
    autoswitch_on: bool,
    strategy: String,
    threshold: f64,
    status_msg: String,
    refresh_started: Option<Instant>,
}

impl TuiState {
    fn visible_accounts(&self) -> Vec<&AccountSummary> {
        self.accounts
            .iter()
            .filter(|a| self.tab.provider().is_none_or(|p| a.provider == p))
            .collect()
    }

    fn move_selection(&mut self, delta: isize) {
        let len = self.visible_accounts().len();
        if len == 0 {
            self.table_state.select(None);
            return;
        }
        let cur = self.table_state.selected().unwrap_or(0) as isize;
        let next = (cur + delta).rem_euclid(len as isize) as usize;
        self.table_state.select(Some(next));
    }

    fn selected_account(&self) -> Option<AccountSummary> {
        let visible = self.visible_accounts();
        self.table_state
            .selected()
            .and_then(|i| visible.get(i))
            .map(|a| (*a).clone())
    }
}

pub async fn run_tui(
    store: Arc<RegistryStore>,
    vault: Arc<dyn SecretVault>,
    usage_store: Arc<UsageStore>,
    adapters: HashMap<ProviderId, Arc<dyn ProviderAdapter>>,
    http: reqwest::Client,
    initial_provider: Option<ProviderId>,
) -> Result<()> {
    let reg = store.load()?;
    let usage_entries = usage_store.load_all().unwrap_or_default();
    let usage_map: HashMap<String, UsageSnapshot> = usage_entries
        .into_iter()
        .map(|(k, v)| (k, v.snapshot))
        .collect();

    let tab = match initial_provider {
        Some(ProviderId::Claude) => TabFilter::Claude,
        Some(ProviderId::Codex) => TabFilter::Codex,
        Some(ProviderId::Antigravity) => TabFilter::Antigravity,
        None => TabFilter::All,
    };

    let mut state = TuiState {
        tab,
        table_state: TableState::default(),
        accounts: reg.accounts,
        active_ids: reg.active,
        usage_map,
        autoswitch_on: false,
        strategy: reg.settings.autoswitch.strategy,
        threshold: reg.settings.autoswitch.threshold_pct,
        status_msg: "Ready. Press [r] to refresh usage, [Enter] to switch, [q] to quit.".into(),
        refresh_started: None,
    };
    if !state.visible_accounts().is_empty() {
        state.table_state.select(Some(0));
    }

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let refresh_interval = Duration::from_secs(reg.settings.live.interval_seconds.max(5));
    let mut last_tick = Instant::now();
    let mut refresh_tasks: JoinSet<(HashMap<String, UsageSnapshot>, usize)> = JoinSet::new();

    let res = loop {
        if let Some(result) = refresh_tasks.try_join_next() {
            state.refresh_started = None;
            last_tick = Instant::now();
            match result {
                Ok((snapshots, failed)) => {
                    let updated = snapshots.len();
                    state.usage_map.extend(snapshots);
                    state.status_msg = if failed == 0 {
                        format!("Refreshed {updated} account(s)")
                    } else {
                        format!("Refreshed {updated} account(s), {failed} failed")
                    };
                }
                Err(err) => state.status_msg = format!("Refresh failed: {err}"),
            }
        }
        terminal.draw(|f| render_ui(f, &mut state))?;

        let mut force_refresh = false;
        if event::poll(Duration::from_millis(120))? {
            if let Event::Key(key) = event::read()? {
                if key.kind != KeyEventKind::Press {
                    continue;
                }
                match key.code {
                    KeyCode::Char('q') | KeyCode::Esc => break Ok(()),
                    KeyCode::Char('1') => {
                        state.tab = TabFilter::All;
                        state.table_state.select(Some(0));
                    }
                    KeyCode::Char('2') => {
                        state.tab = TabFilter::Claude;
                        state.table_state.select(Some(0));
                    }
                    KeyCode::Char('4') => {
                        state.tab = TabFilter::Antigravity;
                        state.table_state.select(Some(0));
                    }
                    KeyCode::Char('3') => {
                        state.tab = TabFilter::Codex;
                        state.table_state.select(Some(0));
                    }
                    KeyCode::Tab => {
                        state.tab = state.tab.next();
                        state.table_state.select(Some(0));
                    }
                    KeyCode::Down | KeyCode::Char('j') => state.move_selection(1),
                    KeyCode::Up | KeyCode::Char('k') => state.move_selection(-1),
                    KeyCode::Char('a') => {
                        state.autoswitch_on = !state.autoswitch_on;
                        state.status_msg = format!(
                            "Auto-switch {}",
                            if state.autoswitch_on {
                                "ENABLED"
                            } else {
                                "PAUSED"
                            }
                        );
                    }
                    KeyCode::Enter => {
                        if let Some(acc) = state.selected_account() {
                            match selected_secret(vault.as_ref(), &acc.id) {
                                Ok(Some(_sec)) => {
                                    if let Some(adapter) = adapters.get(&acc.provider) {
                                        match crate::cli::switch_preserving_claude(
                                            &store,
                                            vault.as_ref(),
                                            adapter.as_ref(),
                                            &acc,
                                            &SwitchOptions::default(),
                                        )
                                        .await
                                        {
                                            Ok(effect) => {
                                                let _ = store.update(|r| {
                                                    r.set_active(acc.provider, acc.id.clone());
                                                    Ok(())
                                                });
                                                state
                                                    .active_ids
                                                    .insert(acc.provider, acc.id.clone());
                                                crate::cli::maybe_auto_backup_with(
                                                    &store,
                                                    vault.as_ref(),
                                                    &http,
                                                )
                                                .await;
                                                state.status_msg = effect
                                                    .message
                                                    .map(|message| message.replace('\n', " "))
                                                    .unwrap_or_else(|| {
                                                        format!(
                                                            "Switched {} to {}",
                                                            acc.provider.display_name(),
                                                            acc.alias
                                                                .as_deref()
                                                                .or(acc.email.as_deref())
                                                                .unwrap_or(&acc.id)
                                                        )
                                                    });
                                            }
                                            Err(e) => {
                                                state.status_msg = format!("Switch failed: {e}");
                                            }
                                        }
                                    }
                                }
                                Ok(None) => {
                                    state.status_msg = format!("Missing secret for {}", acc.id);
                                }
                                Err(e) => {
                                    state.status_msg = format!("Vault error: {e}");
                                }
                            }
                        }
                    }
                    KeyCode::Char('r') => {
                        force_refresh = true;
                    }
                    KeyCode::Char('b') => {
                        match crate::cli::upload_configured_backup(&store, vault.as_ref(), &http)
                            .await
                        {
                            Ok(n) => {
                                state.status_msg = format!("Backed up {n} account(s)");
                            }
                            Err(e) => {
                                state.status_msg = format!("Backup failed: {e}");
                            }
                        }
                    }
                    KeyCode::Char('x') => {
                        if let Some(acc) = state.selected_account() {
                            if let Some(adapter) = adapters.get(&acc.provider) {
                                if adapter.supports_reset_credits() {
                                    if let Ok(Some(sec)) = selected_secret(vault.as_ref(), &acc.id)
                                    {
                                        match adapter.redeem_reset_credit(&acc, &sec, None).await {
                                            Ok(r) => state.status_msg = r.message,
                                            Err(e) => {
                                                state.status_msg = format!("Reset failed: {e}")
                                            }
                                        }
                                    }
                                } else {
                                    state.status_msg =
                                        "Reset credits only supported for Codex".into();
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }

        if refresh_tasks.is_empty() && (force_refresh || last_tick.elapsed() >= refresh_interval) {
            state.refresh_started = Some(Instant::now());
            let accounts = state.accounts.clone();
            let (store, vault, usage_store, adapters, http) = (
                store.clone(),
                vault.clone(),
                usage_store.clone(),
                adapters.clone(),
                http.clone(),
            );
            refresh_tasks.spawn(async move {
                refresh_all(
                    &accounts,
                    &store,
                    vault.as_ref(),
                    &usage_store,
                    &adapters,
                    &http,
                    force_refresh,
                )
                .await
            });
        }
    };

    refresh_tasks.abort_all();
    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    res
}

async fn refresh_all(
    accounts: &[AccountSummary],
    store: &RegistryStore,
    vault: &dyn SecretVault,
    usage_store: &UsageStore,
    adapters: &HashMap<ProviderId, Arc<dyn ProviderAdapter>>,
    http: &reqwest::Client,
    force: bool,
) -> (HashMap<String, UsageSnapshot>, usize) {
    let now = Utc::now().timestamp();
    let mut snapshots = HashMap::new();
    let mut failed = 0;
    let mut refreshed_any_secret = false;
    for acc in accounts {
        let Ok(true) = usage_store.reserve(&acc.id, force, now) else {
            continue;
        };
        let Some(adapter) = adapters.get(&acc.provider) else {
            continue;
        };
        match crate::cli::fetch_account_usage(store, vault, adapter.as_ref(), acc, false).await {
            Ok(Some(outcome)) => {
                refreshed_any_secret |= outcome.secret_refreshed;
                let _ = usage_store.record(&acc.id, outcome.snapshot.clone(), now);
                snapshots.insert(acc.id.clone(), outcome.snapshot);
            }
            Ok(None) => {}
            Err(_) => failed += 1,
        }
    }
    if refreshed_any_secret {
        crate::cli::maybe_auto_backup_with(store, vault, http).await;
    }
    (snapshots, failed)
}

fn render_ui(f: &mut Frame, state: &mut TuiState) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(0),
            Constraint::Length(3),
        ])
        .split(f.area());

    render_header(f, chunks[0], state);
    render_table(f, chunks[1], state);
    render_footer(f, chunks[2], state);
}

fn render_header(f: &mut Frame, area: Rect, state: &TuiState) {
    let titles = vec!["[1] All", "[2] Claude Code", "[3] Codex", "[4] Antigravity"];
    let auto_badge = if state.autoswitch_on {
        Span::styled(
            format!(" AUTO: ON ({} @ {}%) ", state.strategy, state.threshold),
            Style::default()
                .fg(Color::Black)
                .bg(Color::Green)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(
            format!(" AUTO: OFF ({} @ {}%) ", state.strategy, state.threshold),
            Style::default().fg(Color::Gray).bg(Color::DarkGray),
        )
    };

    let tabs = Tabs::new(titles)
        .select(state.tab.index())
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(Line::from(vec![
                    Span::styled(
                        " auth-switch ",
                        Style::default()
                            .fg(Color::Cyan)
                            .add_modifier(Modifier::BOLD),
                    ),
                    auto_badge,
                ])),
        )
        .highlight_style(
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        );
    f.render_widget(tabs, area);
}

fn render_table(f: &mut Frame, area: Rect, state: &mut TuiState) {
    let visible = state.visible_accounts();
    let header = Row::new(vec![
        Cell::from("Act"),
        Cell::from("Provider"),
        Cell::from("Account / Alias"),
        Cell::from("Plan"),
        Cell::from("5h Quota"),
        Cell::from("7d Quota"),
        Cell::from("Credits"),
    ])
    .style(
        Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
    );

    let rows: Vec<Row> = visible
        .iter()
        .map(|acc| {
            let is_active = state
                .active_ids
                .get(&acc.provider)
                .is_some_and(|id| id == &acc.id);
            let act_mark = if is_active { "*" } else { " " };
            let label = match (&acc.alias, &acc.email) {
                (Some(al), Some(em)) => format!("{al} ({em})"),
                (Some(al), None) => al.clone(),
                (None, Some(em)) => em.clone(),
                (None, None) => acc.id.clone(),
            };
            let snap = state.usage_map.get(&acc.id);
            let p5 = snap
                .and_then(|s| s.primary.as_ref())
                .map(|w| format_bar(w.used_percent))
                .unwrap_or_else(|| "-".into());
            let p7 = snap
                .and_then(|s| s.secondary.as_ref())
                .map(|w| format_bar(w.used_percent))
                .unwrap_or_else(|| "-".into());
            let credits = snap
                .and_then(|s| s.reset_credits_count)
                .map(|c| format!("{c}"))
                .unwrap_or_else(|| "-".into());

            Row::new(vec![
                Cell::from(act_mark),
                Cell::from(acc.provider.display_name()),
                Cell::from(label),
                Cell::from(
                    snap.and_then(|snapshot| snapshot.plan_override.as_deref())
                        .or(acc.plan.as_deref())
                        .unwrap_or("-")
                        .to_owned(),
                ),
                Cell::from(p5),
                Cell::from(p7),
                Cell::from(credits),
            ])
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(4),
            Constraint::Length(13),
            Constraint::Min(24),
            Constraint::Length(12),
            Constraint::Length(18),
            Constraint::Length(18),
            Constraint::Length(8),
        ],
    )
    .header(header)
    .block(Block::default().borders(Borders::ALL).title(" Accounts "))
    .row_highlight_style(
        Style::default()
            .bg(Color::DarkGray)
            .add_modifier(Modifier::BOLD),
    );

    f.render_stateful_widget(table, area, &mut state.table_state);
}

fn render_footer(f: &mut Frame, area: Rect, state: &TuiState) {
    let status = state.refresh_started.map(|started| {
        let frames = ["|", "/", "-", "\\"];
        let frame = (started.elapsed().as_millis() / 120) as usize % frames.len();
        format!("{} Refreshing usage…", frames[frame])
    });
    let text = format!(
        "{}  |  [j/k] Move  [Enter] Switch  [r] Refresh  [b] Backup  [a] Auto  [x] Reset Credit  [Tab] Filter  [q] Quit",
        status.as_deref().unwrap_or(&state.status_msg)
    );
    let p = Paragraph::new(text).block(Block::default().borders(Borders::ALL));
    f.render_widget(p, area);
}

fn format_bar(used: f64) -> String {
    let filled = ((used / 100.0) * 10.0).round() as usize;
    let filled = filled.min(10);
    let empty = 10 - filled;
    format!(
        "[{}{}] {:>3.0}%",
        "#".repeat(filled),
        "-".repeat(empty),
        used
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;

    #[test]
    fn fourth_tab_renders_antigravity_and_cycles_to_all() {
        let mut state = TuiState {
            tab: TabFilter::Codex.next(),
            table_state: TableState::default(),
            accounts: Vec::new(),
            active_ids: HashMap::new(),
            usage_map: HashMap::new(),
            autoswitch_on: false,
            strategy: "balanced".into(),
            threshold: 95.0,
            status_msg: String::new(),
            refresh_started: None,
        };
        assert_eq!(state.tab.provider(), Some(ProviderId::Antigravity));
        assert_eq!(state.tab.next(), TabFilter::All);
        let mut terminal = Terminal::new(TestBackend::new(110, 12)).unwrap();
        terminal.draw(|frame| render_ui(frame, &mut state)).unwrap();
        let content: String = terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|cell| cell.symbol())
            .collect();
        assert!(content.contains("[4] Antigravity"));

        state.refresh_started = Some(Instant::now());
        state.move_selection(1);
        terminal.draw(|f| render_ui(f, &mut state)).unwrap();
        let content: String = terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|cell| cell.symbol())
            .collect();
        assert!(content.contains("Refreshing usage"));
    }
}
