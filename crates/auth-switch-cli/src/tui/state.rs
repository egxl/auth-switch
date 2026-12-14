use std::collections::{HashMap, HashSet};

use ratatui::widgets::TableState;

use auth_switch_core::provider::{
    AccountSummary, AuthMode, ProviderId, RefreshOutcome, UsageSnapshot,
};
use auth_switch_core::registry::Registry;

use super::worker::{SwitchUpdate, TokenMeta, WorkerEvent};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TabFilter {
    All,
    Claude,
    Codex,
    Antigravity,
}

impl TabFilter {
    pub const ALL: [Self; 4] = [Self::All, Self::Claude, Self::Codex, Self::Antigravity];

    pub fn index(self) -> usize {
        self as usize
    }

    pub fn cycle(self, step: isize) -> Self {
        Self::ALL[(self.index() as isize + step).rem_euclid(Self::ALL.len() as isize) as usize]
    }

    pub fn provider(self) -> Option<ProviderId> {
        match self {
            Self::All => None,
            Self::Claude => Some(ProviderId::Claude),
            Self::Codex => Some(ProviderId::Codex),
            Self::Antigravity => Some(ProviderId::Antigravity),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Claude => "Claude",
            Self::Codex => "Codex",
            Self::Antigravity => "Antigravity",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TokenBadge {
    Disabled,
    Quarantined,
    MissingSecret,
    AuthRejected,
    Expired { ago_secs: i64 },
    ExpiringSoon { in_secs: i64 },
    Valid { in_secs: Option<i64> },
    StaticAuth,
}

impl TokenBadge {
    fn classify(
        account: &AccountSummary,
        token: Option<&TokenMeta>,
        refresh: Option<&RefreshOutcome>,
        now: i64,
    ) -> Self {
        if account.disabled {
            return Self::Disabled;
        }
        if account.quarantined_reason.is_some() {
            return Self::Quarantined;
        }
        if token.is_some_and(|meta| !meta.has_secret) {
            return Self::MissingSecret;
        }
        if refresh.is_some_and(auth_rejected) {
            return Self::AuthRejected;
        }
        if account.auth_mode != AuthMode::OAuth {
            return Self::StaticAuth;
        }
        let expiry = token.map_or(account.access_token_expires_at, |meta| meta.expires_at);
        match expiry.map(|expiry| expiry.saturating_sub(now)) {
            Some(secs) if secs <= 0 => Self::Expired {
                ago_secs: secs.saturating_neg(),
            },
            Some(secs) if secs <= 900 => Self::ExpiringSoon { in_secs: secs },
            in_secs => Self::Valid { in_secs },
        }
    }
}

fn auth_rejected(refresh: &RefreshOutcome) -> bool {
    matches!(refresh.http_status, Some(401 | 403))
        || refresh.error_code.as_deref().is_some_and(|code| {
            let code = code.to_ascii_lowercase().replace([' ', '-'], "_");
            matches!(
                code.as_str(),
                "401"
                    | "403"
                    | "forbidden"
                    | "access_denied"
                    | "invalid_grant"
                    | "invalid_client"
                    | "invalid_token"
                    | "invalid_credentials"
                    | "token_expired"
                    | "expired_token"
                    | "token_revoked"
                    | "authentication_error"
                    | "permission_denied"
            ) || code.contains("unauthoriz")
                || code.contains("auth_reject")
                || code.starts_with("oauth_invalid_")
        })
}

#[derive(Clone, Copy)]
pub(super) enum StatusKind {
    Info,
    Success,
    Error,
}

pub(super) struct Status {
    pub message: String,
    pub kind: StatusKind,
}

pub(super) struct TuiState {
    pub tab: TabFilter,
    pub table_state: TableState,
    pub selected_id: Option<String>,
    pub accounts: Vec<AccountSummary>,
    pub active_ids: HashMap<ProviderId, String>,
    pub usage_map: HashMap<String, UsageSnapshot>,
    pub tokens: HashMap<String, TokenMeta>,
    pub last_error: HashMap<String, String>,
    pub refreshing_ids: HashSet<String>,
    pub switching_provider: HashMap<ProviderId, String>,
    pub resetting_ids: HashSet<String>,
    pub backing_up: bool,
    auto_backups: usize,
    hydrating: bool,
    pub show_details: bool,
    pub details_scroll: (u16, u16),
    pub show_help: bool,
    pub editing_filter: bool,
    pub filter: String,
    pub status: Status,
}

impl TuiState {
    pub fn new(
        registry: Registry,
        usage_map: HashMap<String, UsageSnapshot>,
        provider: Option<ProviderId>,
        now: i64,
    ) -> Self {
        let tab = TabFilter::ALL
            .into_iter()
            .find(|tab| tab.provider() == provider)
            .unwrap_or(TabFilter::All);
        let last_error = usage_map
            .iter()
            .filter(|(_, snapshot)| {
                !snapshot.refresh.status.is_empty() && snapshot.refresh.status != "ok"
            })
            .map(|(id, snapshot)| {
                (
                    id.clone(),
                    super::worker::UsageError::from(snapshot.refresh.clone()).message,
                )
            })
            .collect();
        let mut state = Self {
            tab,
            table_state: TableState::default(),
            selected_id: None,
            accounts: registry.accounts,
            active_ids: registry.active,
            usage_map,
            tokens: HashMap::new(),
            last_error,
            refreshing_ids: HashSet::new(),
            switching_provider: HashMap::new(),
            resetting_ids: HashSet::new(),
            backing_up: false,
            auto_backups: 0,
            hydrating: true,
            show_details: true,
            details_scroll: (0, 0),
            show_help: false,
            editing_filter: false,
            filter: String::new(),
            status: Status {
                message: "Ready".into(),
                kind: StatusKind::Info,
            },
        };
        state.sync_selection(now);
        state
    }

    pub fn visible_accounts(&self, now: i64) -> Vec<&AccountSummary> {
        let query = self.filter.trim().to_lowercase();
        self.accounts
            .iter()
            .filter(|account| {
                self.tab
                    .provider()
                    .is_none_or(|provider| account.provider == provider)
                    && (query.is_empty()
                        || [
                            account.alias.as_deref(),
                            account.email.as_deref(),
                            Some(account.provider.display_name()),
                            self.plan(account),
                        ]
                        .into_iter()
                        .flatten()
                        .any(|text| text.to_lowercase().contains(&query))
                        || (query == "expired"
                            && matches!(
                                self.token_badge(account, now),
                                TokenBadge::Expired { .. }
                            )))
            })
            .collect()
    }

    pub fn tab_counts(&self) -> [usize; 4] {
        let mut counts = [self.accounts.len(), 0, 0, 0];
        for account in &self.accounts {
            let index = match account.provider {
                ProviderId::Claude => TabFilter::Claude.index(),
                ProviderId::Codex => TabFilter::Codex.index(),
                ProviderId::Antigravity => TabFilter::Antigravity.index(),
            };
            counts[index] += 1;
        }
        counts
    }

    pub fn plan<'a>(&'a self, account: &'a AccountSummary) -> Option<&'a str> {
        self.usage_map
            .get(&account.id)
            .and_then(|snap| snap.plan_override.as_deref())
            .or(account.plan.as_deref())
    }

    pub fn token_badge(&self, account: &AccountSummary, now: i64) -> TokenBadge {
        TokenBadge::classify(
            account,
            self.tokens.get(&account.id),
            self.usage_map.get(&account.id).map(|snap| &snap.refresh),
            now,
        )
    }

    pub fn expired_count(&self, now: i64) -> usize {
        self.accounts
            .iter()
            .filter(|account| matches!(self.token_badge(account, now), TokenBadge::Expired { .. }))
            .count()
    }

    pub fn jobs(&self) -> usize {
        self.refreshing_ids.len()
            + self.switching_provider.len()
            + self.resetting_ids.len()
            + usize::from(self.backing_up)
            + self.auto_backups
            + usize::from(self.hydrating)
    }

    pub fn is_active(&self, account: &AccountSummary) -> bool {
        self.active_ids.get(&account.provider) == Some(&account.id)
    }

    pub fn row_busy(&self, account: &AccountSummary) -> bool {
        self.refreshing_ids.contains(&account.id)
            || self.switching_provider.get(&account.provider) == Some(&account.id)
            || self.resetting_ids.contains(&account.id)
    }

    pub fn selected_account(&self) -> Option<&AccountSummary> {
        let id = self.selected_id.as_ref()?;
        self.accounts.iter().find(|account| &account.id == id)
    }

    pub fn set_tab(&mut self, tab: TabFilter, now: i64) {
        self.tab = tab;
        self.sync_selection(now);
    }

    pub fn sync_selection(&mut self, now: i64) {
        let visible = self.visible_accounts(now);
        let index = visible
            .iter()
            .position(|account| Some(&account.id) == self.selected_id.as_ref())
            .unwrap_or(0);
        self.select(index, visible.get(index).map(|account| account.id.clone()));
    }

    pub fn move_selection(&mut self, step: isize, wrap: bool, now: i64) {
        let visible = self.visible_accounts(now);
        if visible.is_empty() {
            self.select(0, None);
            return;
        }
        let current = self.table_state.selected().unwrap_or(0);
        let index = if wrap {
            (current as isize + step).rem_euclid(visible.len() as isize) as usize
        } else {
            current.saturating_add_signed(step).min(visible.len() - 1)
        };
        self.select(index, Some(visible[index].id.clone()));
    }

    pub fn select_edge(&mut self, last: bool, now: i64) {
        let visible = self.visible_accounts(now);
        let index = if last {
            visible.len().saturating_sub(1)
        } else {
            0
        };
        self.select(index, visible.get(index).map(|account| account.id.clone()));
    }

    fn select(&mut self, index: usize, id: Option<String>) {
        if self.selected_id != id {
            self.details_scroll = (0, 0);
        }
        self.table_state.select(id.as_ref().map(|_| index));
        self.selected_id = id;
    }

    pub fn set_status(&mut self, kind: StatusKind, message: impl Into<String>) {
        self.status = Status {
            message: message.into(),
            kind,
        };
    }

    fn label_for(&self, id: &str) -> String {
        self.accounts
            .iter()
            .find(|account| account.id == id)
            .map(account_label)
            .unwrap_or(id)
            .to_owned()
    }

    pub fn apply(&mut self, event: WorkerEvent) {
        match event {
            WorkerEvent::TokenHydrated { account_id, meta } => {
                self.tokens.entry(account_id).or_insert(meta);
            }
            WorkerEvent::HydrationFinished => self.hydrating = false,
            WorkerEvent::AccountUsageSkipped { account_id } => {
                self.refreshing_ids.remove(&account_id);
            }
            WorkerEvent::AccountUsageUpdated {
                account_id,
                snapshot,
                token,
                warning,
            } => {
                self.refreshing_ids.remove(&account_id);
                self.last_error.remove(&account_id);
                if let Some(meta) = token {
                    self.set_token(&account_id, meta);
                }
                let label = self.label_for(&account_id);
                self.usage_map.insert(account_id, *snapshot);
                if let Some(warning) = warning {
                    self.set_status(
                        StatusKind::Error,
                        format!("Refreshed quota for {label}. {warning}"),
                    );
                } else {
                    self.set_status(StatusKind::Success, format!("Refreshed quota for {label}"));
                }
            }
            WorkerEvent::AccountUsageFailed {
                account_id,
                error,
                token,
            } => {
                self.refreshing_ids.remove(&account_id);
                if error.missing_secret {
                    self.tokens.insert(
                        account_id.clone(),
                        TokenMeta {
                            expires_at: None,
                            has_secret: false,
                        },
                    );
                } else if let Some(meta) = token {
                    self.set_token(&account_id, meta);
                }
                let label = self.label_for(&account_id);
                self.set_status(
                    StatusKind::Error,
                    format!("Refresh failed for {label} · {}", error.message),
                );
                self.usage_map
                    .entry(account_id.clone())
                    .or_default()
                    .refresh = error.refresh;
                self.last_error.insert(account_id, error.message);
            }
            WorkerEvent::SwitchFinished {
                provider,
                account_id,
                result,
            } => {
                self.switching_provider.remove(&provider);
                match result {
                    Ok(update) => self.finish_switch(provider, &account_id, update),
                    Err(error) => {
                        self.set_status(StatusKind::Error, format!("Switch failed · {error}"))
                    }
                }
            }
            WorkerEvent::BackupFinished(result) => {
                self.backing_up = false;
                match result {
                    Ok(count) => self
                        .set_status(StatusKind::Success, format!("Backed up {count} account(s)")),
                    Err(error) => {
                        self.set_status(StatusKind::Error, format!("Backup failed · {error}"))
                    }
                }
            }
            WorkerEvent::AutoBackupStarted => self.auto_backups += 1,
            WorkerEvent::AutoBackupFinished(result) => {
                self.auto_backups = self.auto_backups.saturating_sub(1);
                if let Some(Err(error)) = result {
                    self.set_status(StatusKind::Error, format!("Auto-backup failed · {error}"));
                }
            }
            WorkerEvent::ResetCreditFinished { account_id, result } => {
                self.resetting_ids.remove(&account_id);
                match result {
                    Ok(message) => self.set_status(StatusKind::Success, message),
                    Err(error) => {
                        self.set_status(StatusKind::Error, format!("Reset failed · {error}"))
                    }
                }
            }
        }
    }

    fn set_token(&mut self, id: &str, meta: TokenMeta) {
        if let Some(account) = self.accounts.iter_mut().find(|account| account.id == id) {
            account.access_token_expires_at = meta.expires_at;
        }
        self.tokens.insert(id.to_owned(), meta);
    }

    fn finish_switch(&mut self, provider: ProviderId, account_id: &str, update: SwitchUpdate) {
        let label = self.label_for(account_id);
        let message = update
            .effect
            .message
            .unwrap_or_else(|| format!("Switched {} to {label}", provider.display_name()));
        match update.registry {
            Ok(mut registry) => {
                // Each switch result is authoritative for its own provider's active account.
                if let Some(active) = registry.active.remove(&provider) {
                    self.active_ids.insert(provider, active);
                } else {
                    self.active_ids.remove(&provider);
                }
                for updated in registry
                    .accounts
                    .into_iter()
                    .filter(|account| account.provider == provider)
                {
                    if let Some(current) = self
                        .accounts
                        .iter_mut()
                        .find(|account| account.id == updated.id)
                    {
                        let expiry_changed =
                            updated.access_token_expires_at != current.access_token_expires_at;
                        if expiry_changed || updated.id == account_id {
                            let meta = self.tokens.entry(updated.id.clone()).or_insert(TokenMeta {
                                expires_at: updated.access_token_expires_at,
                                has_secret: true,
                            });
                            if expiry_changed {
                                meta.expires_at = updated.access_token_expires_at;
                            }
                            meta.has_secret = true;
                        }
                        *current = updated;
                    } else {
                        self.accounts.push(updated);
                    }
                }
                self.set_status(StatusKind::Success, message);
            }
            Err(err) => {
                self.active_ids.insert(provider, account_id.to_owned());
                self.set_status(
                    StatusKind::Error,
                    format!("{message}. Could not reload registry: {err}"),
                );
            }
        }
    }
}

pub(super) fn account_label(account: &AccountSummary) -> &str {
    account
        .alias
        .as_deref()
        .or(account.email.as_deref())
        .or(account.account_name.as_deref())
        .unwrap_or(&account.id)
}
