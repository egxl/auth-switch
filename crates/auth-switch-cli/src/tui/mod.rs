mod state;
mod ui;
mod worker;

use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use crossterm::cursor::{Hide, Show};
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::{backend::CrosstermBackend, Terminal};
use tokio::sync::mpsc;

use auth_switch_core::error::{CoreError, Result};
use auth_switch_core::provider::{AccountSummary, ProviderAdapter, ProviderId};
use auth_switch_core::registry::RegistryStore;
use auth_switch_core::usage_store::UsageStore;
use auth_switch_core::vault::SecretVault;

use state::{account_label, StatusKind, TabFilter, TuiState};
use worker::{Worker, WorkerEvent};

struct TerminalGuard;

impl TerminalGuard {
    fn enter() -> io::Result<Self> {
        enable_raw_mode()?;
        let guard = Self;
        execute!(io::stdout(), EnterAlternateScreen, Hide)?;
        Ok(guard)
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
        let _ = execute!(io::stdout(), Show);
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
    let (tx, rx) = mpsc::unbounded_channel();
    let worker = Worker::new(store, vault, usage_store, adapters, http, tx);
    // Crossterm polling is synchronous and belongs on a blocking thread.
    tokio::task::spawn_blocking(move || event_loop(worker, rx, initial_provider))
        .await
        .map_err(|err| CoreError::Provider(format!("terminal task failed: {err}")))?
}

fn event_loop(
    worker: Worker,
    mut events: mpsc::UnboundedReceiver<WorkerEvent>,
    provider: Option<ProviderId>,
) -> Result<()> {
    let registry = worker.store.load()?;
    let usage = worker
        .usage_store
        .load_all()
        .unwrap_or_default()
        .into_iter()
        .map(|(id, entry)| (id, entry.snapshot))
        .collect();
    let interval = Duration::from_secs(registry.settings.live.interval_seconds.max(5));
    let mut state = TuiState::new(registry, usage, provider, Utc::now().timestamp());
    let _guard = TerminalGuard::enter()?;
    let mut terminal = Terminal::new(CrosstermBackend::new(io::stdout()))?;
    worker.spawn_hydrate_secrets(state.accounts.clone());

    let started = Instant::now();
    let mut last_periodic = started;
    loop {
        while let Ok(event) = events.try_recv() {
            state.apply(event);
        }
        if last_periodic.elapsed() >= interval {
            last_periodic = Instant::now();
            start_refresh(&mut state, &worker, RefreshScope::All);
        }
        let now = Utc::now().timestamp();
        state.sync_selection(now);
        let tick = (started.elapsed().as_millis() / 90) as usize;
        let area = terminal
            .draw(|frame| ui::render(frame, &mut state, now, tick))?
            .area;

        if event::poll(Duration::from_millis(60))? {
            match event::read()? {
                Event::Resize(_, _) => terminal.autoresize()?,
                Event::Key(key) => {
                    let page = ui::page_size(area, state.show_details);
                    if handle_key(&mut state, &worker, key, page, now) {
                        return Ok(());
                    }
                }
                _ => {}
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RefreshScope {
    Selected,
    Tab,
    All,
}

fn queue_refresh(state: &mut TuiState, scope: RefreshScope) -> Vec<AccountSummary> {
    state
        .accounts
        .iter()
        .filter(|account| {
            let matches_scope = match scope {
                RefreshScope::Selected => state.selected_id.as_ref() == Some(&account.id),
                RefreshScope::Tab => state.tab.provider().is_none_or(|id| account.provider == id),
                RefreshScope::All => true,
            };
            matches_scope && state.refreshing_ids.insert(account.id.clone())
        })
        .cloned()
        .collect()
}

fn start_refresh(state: &mut TuiState, worker: &Worker, scope: RefreshScope) {
    let accounts = queue_refresh(state, scope);
    if let [account] = accounts.as_slice() {
        if scope == RefreshScope::Selected {
            state.set_status(
                StatusKind::Info,
                format!("Refreshing quota for {}…", account_label(account)),
            );
        }
    }
    if scope == RefreshScope::Tab && !accounts.is_empty() {
        state.set_status(
            StatusKind::Info,
            format!("Refreshing quotas for {} account(s)…", accounts.len()),
        );
    }
    for account in accounts {
        worker.spawn_refresh(account, scope != RefreshScope::All);
    }
}

fn handle_key(state: &mut TuiState, worker: &Worker, key: KeyEvent, page: isize, now: i64) -> bool {
    if key.kind == KeyEventKind::Release {
        return false;
    }
    if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
        return true;
    }
    if state.show_help {
        if matches!(key.code, KeyCode::Esc | KeyCode::Char('?')) && key.kind == KeyEventKind::Press
        {
            state.show_help = false;
        } else if key.code == KeyCode::Char('q') {
            return true;
        }
        return false;
    }
    if state.editing_filter {
        match key.code {
            KeyCode::Esc => {
                state.filter.clear();
                state.editing_filter = false;
            }
            KeyCode::Enter => state.editing_filter = false,
            KeyCode::Backspace => {
                state.filter.pop();
            }
            KeyCode::Char(ch)
                if !key
                    .modifiers
                    .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                state.filter.push(ch)
            }
            _ => {}
        }
        state.sync_selection(now);
        return false;
    }
    let shift = key.modifiers.contains(KeyModifiers::SHIFT);
    let pressed = key.kind == KeyEventKind::Press;
    match key.code {
        KeyCode::Char('q') => return true,
        KeyCode::Char('1'..='4') if pressed => {
            if let KeyCode::Char(ch) = key.code {
                state.set_tab(TabFilter::ALL[ch as usize - '1' as usize], now);
            }
        }
        KeyCode::Tab if pressed => state.set_tab(state.tab.cycle(if shift { -1 } else { 1 }), now),
        KeyCode::BackTab if pressed => state.set_tab(state.tab.cycle(-1), now),
        KeyCode::Up if shift => state.details_scroll.0 = state.details_scroll.0.saturating_sub(1),
        KeyCode::Down if shift => state.details_scroll.0 = state.details_scroll.0.saturating_add(1),
        KeyCode::Left if shift => state.details_scroll.1 = state.details_scroll.1.saturating_sub(8),
        KeyCode::Right if shift => {
            state.details_scroll.1 = state.details_scroll.1.saturating_add(8)
        }
        KeyCode::Down | KeyCode::Char('j') => state.move_selection(1, true, now),
        KeyCode::Up | KeyCode::Char('k') => state.move_selection(-1, true, now),
        KeyCode::PageUp => state.move_selection(-page, false, now),
        KeyCode::PageDown => state.move_selection(page, false, now),
        KeyCode::Home | KeyCode::Char('g') => state.select_edge(false, now),
        KeyCode::End | KeyCode::Char('G') => state.select_edge(true, now),
        KeyCode::Char('/') if pressed => state.editing_filter = true,
        KeyCode::Esc if pressed => {
            state.filter.clear();
            state.sync_selection(now);
        }
        KeyCode::Char('?') if pressed => state.show_help = true,
        KeyCode::Char('i') if pressed => state.show_details = !state.show_details,
        KeyCode::Char('r' | 'R') if pressed => {
            let scope = if shift || key.code == KeyCode::Char('R') {
                RefreshScope::Tab
            } else {
                RefreshScope::Selected
            };
            start_refresh(state, worker, scope);
        }
        KeyCode::Enter if pressed => {
            if let Some(account) = state.selected_account().cloned() {
                if let std::collections::hash_map::Entry::Vacant(slot) =
                    state.switching_provider.entry(account.provider)
                {
                    slot.insert(account.id.clone());
                    state.set_status(
                        StatusKind::Info,
                        format!("Switching to {}…", account_label(&account)),
                    );
                    worker.spawn_switch(account);
                }
            }
        }
        KeyCode::Char('b') if pressed && !state.backing_up => {
            state.backing_up = true;
            state.set_status(StatusKind::Info, "Uploading backup…");
            worker.spawn_backup();
        }
        KeyCode::Char('x') if pressed => {
            if let Some(account) = state.selected_account().cloned() {
                if state.resetting_ids.insert(account.id.clone()) {
                    state.set_status(
                        StatusKind::Info,
                        format!("Redeeming reset credit for {}…", account_label(&account)),
                    );
                    worker.spawn_reset_credit(account);
                }
            }
        }
        _ => {}
    }
    false
}
#[cfg(test)]
mod tests {
    use super::*;
    use auth_switch_codex::adapter::CodexAdapter;
    use auth_switch_core::provider::{
        AuthMode, QuotaWindow, RefreshOutcome, ResetCreditCard, SecretBlob, UsageSnapshot,
    };
    use auth_switch_core::providers_config::ProvidersConfig;
    use auth_switch_core::registry::Registry;
    use auth_switch_core::vault::EncryptedFileVault;
    use ratatui::{
        backend::TestBackend,
        buffer::Buffer,
        style::{Color, Modifier},
    };
    use state::TokenBadge;
    use worker::{SwitchUpdate, TokenMeta, UsageError};

    const NOW: i64 = 1_700_000_000;

    fn account(provider: ProviderId, alias: &str, expires: Option<i64>) -> AccountSummary {
        AccountSummary {
            id: format!("{provider}:{alias}"),
            provider,
            alias: Some(alias.into()),
            email: Some(format!("{alias}@example.test")),
            account_name: None,
            plan: Some("Pro".into()),
            auth_mode: AuthMode::OAuth,
            priority: None,
            threshold_override: None,
            disabled: false,
            quarantined_reason: None,
            access_token_expires_at: expires,
            plan_expires_at: None,
            created_at: NOW,
            last_used_at: None,
        }
    }

    fn state_with(accounts: Vec<AccountSummary>) -> TuiState {
        TuiState::new(
            Registry {
                accounts,
                ..Registry::default()
            },
            HashMap::new(),
            None,
            NOW,
        )
    }

    fn worker_fixture() -> (
        tempfile::TempDir,
        Worker,
        mpsc::UnboundedReceiver<WorkerEvent>,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let client = reqwest::Client::new();
        let defs = ProvidersConfig::load_with_override(dir.path()).unwrap();
        let adapter: Arc<dyn ProviderAdapter> =
            Arc::new(CodexAdapter::new(client.clone(), Arc::new(defs)));
        let (tx, rx) = mpsc::unbounded_channel();
        let worker = Worker::new(
            Arc::new(RegistryStore::new(dir.path().to_owned())),
            Arc::new(EncryptedFileVault::new(
                dir.path().join("vault.json"),
                "test",
            )),
            Arc::new(UsageStore::new(dir.path())),
            HashMap::from([(ProviderId::Codex, adapter)]),
            client,
            tx,
        );
        (dir, worker, rx)
    }

    fn press(state: &mut TuiState, worker: &Worker, key: KeyCode) -> bool {
        handle_key(
            state,
            worker,
            KeyEvent::new(key, KeyModifiers::NONE),
            5,
            NOW,
        )
    }

    fn render(state: &mut TuiState, width: u16, height: u16) -> Buffer {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        state.sync_selection(NOW);
        terminal
            .draw(|frame| ui::render(frame, state, NOW, 0))
            .unwrap();
        terminal.backend().buffer().clone()
    }

    fn lines(buffer: &Buffer) -> Vec<String> {
        buffer
            .content()
            .chunks(usize::from(buffer.area.width))
            .map(|row| row.iter().map(|cell| cell.symbol()).collect())
            .collect()
    }

    fn quota(label: &str, used_percent: f64, resets_at: i64) -> QuotaWindow {
        QuotaWindow {
            id: label.into(),
            label: label.into(),
            used_percent,
            window_minutes: 300,
            resets_at: Some(resets_at),
        }
    }

    #[test]
    fn cycles_tabs_and_renders_counts_with_no_selection_in_empty_tabs() {
        let (_dir, worker, _) = worker_fixture();
        let first = account(ProviderId::Codex, "First", None);
        let second = account(ProviderId::Antigravity, "Second", None);
        let mut state = state_with(vec![first.clone(), second]);
        press(&mut state, &worker, KeyCode::BackTab);
        assert_eq!(state.tab, TabFilter::Antigravity);
        press(&mut state, &worker, KeyCode::Tab);
        assert_eq!(state.tab, TabFilter::All);
        press(&mut state, &worker, KeyCode::Char('2'));
        press(&mut state, &worker, KeyCode::Down);
        assert_eq!(state.tab, TabFilter::Claude);
        assert_eq!(state.table_state.selected(), None);
        assert!(state.selected_id.is_none());
        let screen = lines(&render(&mut state, 110, 18)).join("\n");
        assert!(screen.contains("[1] All (2)"));
        assert!(screen.contains("[2] Claude (0)"));
        assert!(screen.contains("[3] Codex (1)"));
        assert!(screen.contains("[4] Antigravity (1)"));
        assert!(screen.contains("No accounts match this view"));

        press(&mut state, &worker, KeyCode::Tab);
        assert_eq!(state.selected_id.as_deref(), Some(first.id.as_str()));
    }

    #[test]
    fn classifies_and_renders_token_health_and_expired_count() {
        let mut rejected = UsageSnapshot::default();
        rejected.refresh.http_status = Some(401);
        let mut oauth_error = UsageSnapshot::default();
        oauth_error.refresh.error_code = Some("invalid_grant".into());
        let mut accounts = Vec::new();
        for (label, expiry) in [
            ("Old", Some(NOW - 11_520)),
            ("Soon", Some(NOW + 720)),
            ("Boundary", Some(NOW + 900)),
            ("Healthy", Some(NOW + 7_200)),
            ("Unknown", None),
            ("Rejected", None),
            ("OAuthErr", None),
            ("Disabled", Some(NOW - 1)),
            ("Quarantine", None),
            ("Key", Some(NOW - 1)),
            ("Setup", None),
            ("Missing", Some(NOW - 1)),
        ] {
            accounts.push(account(ProviderId::Codex, label, expiry));
        }
        accounts[7].disabled = true;
        accounts[8].quarantined_reason = Some("manual hold".into());
        accounts[9].auth_mode = AuthMode::ApiKey;
        accounts[10].auth_mode = AuthMode::SetupToken;
        let mut state = state_with(accounts);
        state.usage_map.insert("codex:Rejected".into(), rejected);
        state.usage_map.insert("codex:OAuthErr".into(), oauth_error);
        state.apply(WorkerEvent::TokenHydrated {
            account_id: "codex:Missing".into(),
            meta: TokenMeta {
                expires_at: None,
                has_secret: false,
            },
        });

        let expected = [
            (TokenBadge::Expired { ago_secs: 11_520 }, "EXPIRED"),
            (TokenBadge::ExpiringSoon { in_secs: 720 }, "EXP 12m"),
            (TokenBadge::ExpiringSoon { in_secs: 900 }, "EXP 15m"),
            (
                TokenBadge::Valid {
                    in_secs: Some(7_200),
                },
                "OK 2h",
            ),
            (TokenBadge::Valid { in_secs: None }, "OK"),
            (TokenBadge::AuthRejected, "AUTH ERR"),
            (TokenBadge::AuthRejected, "AUTH ERR"),
            (TokenBadge::Disabled, "DISABLED"),
            (TokenBadge::Quarantined, "QUARANTINED"),
            (TokenBadge::StaticAuth, "API KEY"),
            (TokenBadge::StaticAuth, "SETUP"),
            (TokenBadge::MissingSecret, "NO SECRET"),
        ];
        let buffer = render(&mut state, 150, 29);
        let screen = lines(&buffer);
        for (index, (badge, label)) in expected.into_iter().enumerate() {
            assert_eq!(state.token_badge(&state.accounts[index], NOW), badge);
            let alias = account_label(&state.accounts[index]);
            assert!(
                screen
                    .iter()
                    .any(|line| line.contains(alias) && line.contains(label)),
                "{label} missing from the {alias} row"
            );
        }
        assert!(screen[0].contains("EXPIRED: 1"));
        assert!(buffer
            .content()
            .iter()
            .any(|cell| cell.symbol() == "E" && cell.bg == Color::Red));
        assert!(screen
            .iter()
            .any(|line| line.contains("EXPIRED (3h 12m ago)")));
        assert_eq!(
            state.token_badge(&state.accounts[1], NOW + 720),
            TokenBadge::Expired { ago_secs: 0 }
        );
    }

    #[tokio::test]
    async fn r_forces_only_selected_and_shift_r_forces_current_tab() {
        let (_dir, worker, mut events) = worker_fixture();
        let first = account(ProviderId::Codex, "First", None);
        let second = account(ProviderId::Codex, "Second", None);
        let other = account(ProviderId::Claude, "Other", None);
        for id in [&first.id, &second.id] {
            worker
                .usage_store
                .record(
                    id,
                    UsageSnapshot {
                        refresh: RefreshOutcome {
                            status: "ok".into(),
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                    Utc::now().timestamp(),
                )
                .unwrap();
        }
        let mut state = state_with(vec![first.clone(), second.clone(), other.clone()]);
        state
            .active_ids
            .insert(ProviderId::Codex, second.id.clone());
        press(&mut state, &worker, KeyCode::Char('3'));
        press(&mut state, &worker, KeyCode::Char('r'));
        assert_eq!(
            state.refreshing_ids.iter().collect::<Vec<_>>(),
            vec![&first.id]
        );
        let screen = lines(&render(&mut state, 140, 23));
        assert!(screen
            .iter()
            .any(|line| line.contains("⠋") && line.contains("First")));
        assert!(screen
            .iter()
            .any(|line| line.contains("●") && line.contains("Second") && !line.contains("⠋")));
        let event = next_event(&mut events).await;
        assert!(
            matches!(&event, WorkerEvent::AccountUsageFailed { account_id, error, .. } if account_id == &first.id && error.missing_secret)
        );
        state.apply(event);

        // A batch honors the tab even when the live filter hides another account on it.
        state.filter = "first".into();
        press(&mut state, &worker, KeyCode::Char('R'));
        assert_eq!(state.refreshing_ids.len(), 2);
        assert!(!state.refreshing_ids.contains(&other.id));
        for _ in 0..2 {
            let event = next_event(&mut events).await;
            assert!(
                matches!(&event, WorkerEvent::AccountUsageFailed { error, .. } if error.missing_secret)
            );
            state.apply(event);
        }
        assert!(state.refreshing_ids.is_empty());

        start_refresh(&mut state, &worker, RefreshScope::All);
        assert_eq!(state.refreshing_ids.len(), 3);
        let mut skipped = Vec::new();
        for _ in 0..3 {
            let event = next_event(&mut events).await;
            if let WorkerEvent::AccountUsageSkipped { account_id } = &event {
                skipped.push(account_id.clone());
            }
            state.apply(event);
        }
        skipped.sort();
        assert_eq!(skipped, [first.id, second.id]);
        assert!(state.refreshing_ids.is_empty());
    }

    async fn next_event(rx: &mut mpsc::UnboundedReceiver<WorkerEvent>) -> WorkerEvent {
        tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .unwrap()
            .unwrap()
    }

    #[tokio::test]
    async fn hydration_falls_back_to_secret_expiry_and_detects_missing_credentials() {
        let (dir, worker, mut events) = worker_fixture();
        let claude = account(ProviderId::Claude, "Legacy", Some(NOW - 5));
        let missing = account(ProviderId::Codex, "Missing", None);
        let vault = EncryptedFileVault::new(dir.path().join("vault.json"), "test");
        let mut sessions = auth_switch_core::credential_sessions::CredentialSessions::from_secret(SecretBlob {
            provider: ProviderId::Claude,
            payload: serde_json::json!({ "claudeAiOauth": { "expiresAt": (NOW + 720) * 1000 } }),
        });
        let session_id = sessions.selected().unwrap().id.clone();
        sessions.session_mut(&session_id).unwrap().access_token_expires_at = None;
        sessions.save(&vault, &claude.id, claude.provider).unwrap();

        let mut state = state_with(vec![claude, missing]);
        assert_eq!(state.token_badge(&state.accounts[0], NOW), TokenBadge::Expired { ago_secs: 5 });
        worker.spawn_hydrate_secrets(state.accounts.clone());
        for _ in 0..3 {
            state.apply(next_event(&mut events).await);
        }
        assert_eq!(state.token_badge(&state.accounts[0], NOW), TokenBadge::ExpiringSoon { in_secs: 720 });
        assert_eq!(state.token_badge(&state.accounts[1], NOW), TokenBadge::MissingSecret);
        assert_eq!(state.jobs(), 0);
    }

    #[test]
    fn refresh_completion_keeps_last_good_quota_on_failure_and_updates_expiry_on_success() {
        let account = account(ProviderId::Codex, "Test", Some(NOW - 1));
        let mut state = state_with(vec![account.clone()]);
        state.usage_map.insert(
            account.id.clone(),
            UsageSnapshot {
                primary: Some(quota("5h", 45.0, NOW + 3_600)),
                ..Default::default()
            },
        );
        state.refreshing_ids.insert(account.id.clone());
        state.apply(WorkerEvent::AccountUsageFailed {
            account_id: account.id.clone(),
            error: UsageError::from(RefreshOutcome {
                status: "http_error".into(),
                http_status: Some(403),
                ..Default::default()
            }),
            token: None,
        });
        assert!(state.refreshing_ids.is_empty());
        assert_eq!(
            state.usage_map[&account.id]
                .primary
                .as_ref()
                .unwrap()
                .used_percent,
            45.0
        );
        assert_eq!(
            state.token_badge(&state.accounts[0], NOW),
            TokenBadge::AuthRejected
        );
        assert!(state.status.message.contains("HTTP 403"));
        assert!(state.last_error[&account.id].contains("HTTP 403"));

        state.refreshing_ids.insert(account.id.clone());
        state.apply(WorkerEvent::AccountUsageUpdated {
            account_id: account.id.clone(),
            snapshot: Box::new(UsageSnapshot {
                primary: Some(quota("5h", 20.0, NOW + 1_800)),
                ..Default::default()
            }),
            token: Some(TokenMeta {
                expires_at: Some(NOW + 7_200),
                has_secret: true,
            }),
            warning: None,
        });
        state.apply(WorkerEvent::TokenHydrated {
            account_id: account.id.clone(),
            meta: TokenMeta {
                expires_at: Some(NOW - 1),
                has_secret: true,
            },
        });
        assert_eq!(state.accounts[0].access_token_expires_at, Some(NOW + 7_200));
        assert_eq!(
            state.token_badge(&state.accounts[0], NOW),
            TokenBadge::Valid {
                in_secs: Some(7_200)
            }
        );
        assert_eq!(
            state.usage_map[&account.id]
                .primary
                .as_ref()
                .unwrap()
                .used_percent,
            20.0
        );
        assert!(!state.last_error.contains_key(&account.id));
        assert!(state.refreshing_ids.is_empty());
    }

    #[tokio::test]
    async fn switch_guard_is_per_provider_and_completion_updates_active_row() {
        let (_dir, worker, _) = worker_fixture();
        let target = account(ProviderId::Codex, "First", None);
        let previous = account(ProviderId::Codex, "Second", None);
        let other = account(ProviderId::Claude, "Third", None);
        let mut state = state_with(vec![target.clone(), previous.clone(), other.clone()]);
        state
            .active_ids
            .insert(ProviderId::Codex, previous.id.clone());
        press(&mut state, &worker, KeyCode::Enter);
        assert!(state.status.message.contains("Switching to First"));
        press(&mut state, &worker, KeyCode::Down);
        press(&mut state, &worker, KeyCode::Enter);
        assert_eq!(state.switching_provider[&ProviderId::Codex], target.id);
        press(&mut state, &worker, KeyCode::Down);
        press(&mut state, &worker, KeyCode::Enter);
        assert_eq!(state.switching_provider[&ProviderId::Claude], other.id);
        assert!(lines(&render(&mut state, 140, 23))
            .iter()
            .any(|line| line.contains("⠋") && line.contains("First")));

        let mut updated = target.clone();
        updated.access_token_expires_at = Some(NOW + 3_600);
        state.apply(WorkerEvent::SwitchFinished {
            provider: ProviderId::Codex,
            account_id: target.id.clone(),
            result: Ok(SwitchUpdate {
                effect: Default::default(),
                registry: Ok(Box::new(Registry {
                    accounts: vec![updated, previous, other],
                    active: HashMap::from([(ProviderId::Codex, target.id.clone())]),
                    ..Default::default()
                })),
            }),
        });
        assert_eq!(state.active_ids[&ProviderId::Codex], target.id);
        assert_eq!(state.switching_provider.len(), 1);
        assert_eq!(state.accounts[0].access_token_expires_at, Some(NOW + 3_600));
        assert!(lines(&render(&mut state, 140, 23))
            .iter()
            .any(|line| line.contains("●") && line.contains("First")));
    }

    #[test]
    fn live_filter_matches_expired_provider_and_retains_selection_when_possible() {
        let (_dir, worker, _) = worker_fixture();
        let claude = account(ProviderId::Claude, "Work", None);
        let expired = account(ProviderId::Codex, "Old", Some(NOW - 1));
        let mut state = state_with(vec![claude.clone(), expired.clone()]);
        press(&mut state, &worker, KeyCode::Char('/'));
        assert!(!press(&mut state, &worker, KeyCode::Char('q')));
        assert_eq!(state.table_state.selected(), None);
        press(&mut state, &worker, KeyCode::Backspace);
        for key in "expired".chars() {
            press(&mut state, &worker, KeyCode::Char(key));
        }
        assert_eq!(state.selected_id.as_deref(), Some(expired.id.as_str()));
        let screen = lines(&render(&mut state, 140, 23));
        assert!(screen.last().unwrap().contains("/ Filter: expired_"));
        press(&mut state, &worker, KeyCode::Enter);
        press(&mut state, &worker, KeyCode::Esc);
        assert_eq!(state.selected_id.as_deref(), Some(expired.id.as_str()));
        press(&mut state, &worker, KeyCode::Char('/'));
        for key in "claude".chars() {
            press(&mut state, &worker, KeyCode::Char(key));
        }
        assert_eq!(state.selected_id.as_deref(), Some(claude.id.as_str()));
        assert_eq!(state.visible_accounts(NOW).len(), 1);
    }

    #[test]
    fn inspector_renders_scoped_quotas_and_full_error_and_adapts_to_width() {
        let agy = account(ProviderId::Antigravity, "ModelAccount", None);
        let codex = account(ProviderId::Codex, "CreditAccount", None);
        let mut state = state_with(vec![agy.clone(), codex.clone()]);
        state.usage_map.insert(
            agy.id.clone(),
            UsageSnapshot {
                primary: Some(quota("Primary", 50.0, NOW + 3_600)),
                secondary: Some(quota("Secondary", 90.0, NOW - 1)),
                scoped: vec![quota("Gemini Pro", 70.0, NOW + 7_200)],
                updated_at: Some(NOW - 120),
                ..Default::default()
            },
        );
        state.usage_map.insert(
            codex.id.clone(),
            UsageSnapshot {
                reset_credits_count: Some(1),
                reset_credits: vec![ResetCreditCard {
                    id: "credit".into(),
                    status: "available".into(),
                    expires_at: Some(NOW + 7_200),
                    title: Some("Monthly reset".into()),
                }],
                ..Default::default()
            },
        );
        let error = "Provider returned a detailed failure which is wider than the wide inspector and ends here";
        state.last_error.insert(agy.id.clone(), error.into());
        assert!(state.show_details);
        let wide_buffer = render(&mut state, 160, 38);
        let wide = lines(&wide_buffer);
        let accounts_y = wide
            .iter()
            .position(|line| line.contains(" Accounts "))
            .unwrap();
        let inspector_y = wide
            .iter()
            .position(|line| line.contains(" Account Inspector "))
            .unwrap();
        assert_eq!(accounts_y, inspector_y);
        assert!(wide[inspector_y].find("Account Inspector").unwrap() > 100);
        assert!(wide
            .iter()
            .any(|line| line.contains("ModelAccount@example.test")));
        assert!(wide.iter().any(|line| line.contains("Gemini Pro")));
        assert!(wide
            .iter()
            .any(|line| line.contains("█████░░░░░ 50%") && line.contains("resets in 1h")));
        assert!(wide
            .iter()
            .any(|line| line.contains("Updated") && line.contains("2m ago")));
        assert!(wide.iter().any(|line| line.contains("Last refresh error")));
        assert!(wide_buffer
            .content()
            .iter()
            .any(|cell| cell.symbol() == "█" && cell.fg == Color::Yellow));
        assert!(wide_buffer.content().iter().any(|cell| cell.symbol() == "s"
            && cell.fg == Color::Red
            && cell.modifier.contains(Modifier::DIM)));
        state.details_scroll.1 = u16::MAX;
        let scrolled = lines(&render(&mut state, 160, 38));
        assert!(scrolled.iter().any(|line| line.contains("ends here")));

        let narrow = lines(&render(&mut state, 90, 38));
        assert!(
            narrow
                .iter()
                .position(|line| line.contains(" Account Inspector "))
                .unwrap()
                > narrow
                    .iter()
                    .position(|line| line.contains(" Accounts "))
                    .unwrap()
        );
        state.move_selection(1, true, NOW);
        let credits = lines(&render(&mut state, 150, 38)).join("\n");
        assert!(credits.contains("Reset credits (1)"));
        assert!(credits.contains("Monthly reset · available · expires in 2h"));
    }

    #[test]
    fn help_opens_centered_and_escape_dismisses_it() {
        let (_dir, worker, _) = worker_fixture();
        let mut state = state_with(Vec::new());
        press(&mut state, &worker, KeyCode::Char('?'));
        let screen = lines(&render(&mut state, 100, 36));
        let help = screen
            .iter()
            .position(|line| line.contains(" Help "))
            .unwrap();
        assert_eq!(help, 7);
        assert!(screen[help].find(" Help ").unwrap() > 16);
        let text = screen.join("\n");
        assert!(text.contains("Token badge legend"));
        assert!(text.contains("70–89% yellow"));
        assert!(text.contains("Refresh selected / current tab"));
        press(&mut state, &worker, KeyCode::Esc);
        assert!(!lines(&render(&mut state, 100, 36))
            .join("\n")
            .contains("Token badge legend"));
    }
}
