use std::collections::HashMap;
use std::sync::Arc;

use chrono::Utc;
use tokio::sync::{mpsc::UnboundedSender, Mutex, Semaphore};

use auth_switch_core::credential_sessions::{access_expiry, selected_secret, CredentialSessions};
use auth_switch_core::error::{CoreError, Result};
use auth_switch_core::provider::{
    AccountSummary, ProviderAdapter, ProviderId, RefreshOutcome, SwitchEffect, SwitchOptions,
    UsageSnapshot,
};
use auth_switch_core::registry::{Registry, RegistryStore};
use auth_switch_core::usage_store::UsageStore;
use auth_switch_core::vault::SecretVault;

use crate::cli::{
    fetch_account_usage, maybe_auto_backup_result, switch_account, upload_configured_backup,
};

#[derive(Clone, Copy, Debug)]
pub(super) struct TokenMeta {
    pub expires_at: Option<i64>,
    pub has_secret: bool,
}

pub(super) struct UsageError {
    pub message: String,
    pub refresh: RefreshOutcome,
    pub missing_secret: bool,
}

impl From<CoreError> for UsageError {
    fn from(error: CoreError) -> Self {
        let mut refresh = RefreshOutcome {
            requested: true,
            status: "error".into(),
            ..Default::default()
        };
        match &error {
            CoreError::Http(err) => {
                refresh.http_status = err.status().map(|status| status.as_u16())
            }
            CoreError::OAuthRejected(_) => refresh.error_code = Some("oauth_rejected".into()),
            _ => {}
        }
        Self {
            message: error.to_string(),
            refresh,
            missing_secret: false,
        }
    }
}

impl From<RefreshOutcome> for UsageError {
    fn from(refresh: RefreshOutcome) -> Self {
        let mut message = format!("Quota request {}", refresh.status);
        if let Some(status) = refresh.http_status {
            message.push_str(&format!(" (HTTP {status})"));
        }
        if let Some(code) = &refresh.error_code {
            message.push_str(&format!(" ({code})"));
        }
        Self {
            message,
            refresh,
            missing_secret: false,
        }
    }
}

pub(super) struct SwitchUpdate {
    pub effect: SwitchEffect,
    pub registry: Result<Box<Registry>>,
}

pub(super) enum WorkerEvent {
    TokenHydrated {
        account_id: String,
        meta: TokenMeta,
    },
    HydrationFinished,
    AccountUsageUpdated {
        account_id: String,
        snapshot: Box<UsageSnapshot>,
        token: Option<TokenMeta>,
        warning: Option<String>,
    },
    AccountUsageFailed {
        account_id: String,
        error: UsageError,
        token: Option<TokenMeta>,
    },
    AccountUsageSkipped {
        account_id: String,
    },
    SwitchFinished {
        provider: ProviderId,
        account_id: String,
        result: Result<SwitchUpdate>,
    },
    BackupFinished(Result<usize>),
    AutoBackupStarted,
    AutoBackupFinished(Option<Result<usize>>),
    ResetCreditFinished {
        account_id: String,
        result: Result<String>,
    },
}

#[derive(Clone)]
pub(super) struct Worker {
    pub store: Arc<RegistryStore>,
    vault: Arc<dyn SecretVault>,
    pub usage_store: Arc<UsageStore>,
    adapters: Arc<HashMap<ProviderId, Arc<dyn ProviderAdapter>>>,
    http: reqwest::Client,
    tx: UnboundedSender<WorkerEvent>,
    refresh_slots: Arc<Semaphore>,
    backup_lock: Arc<Mutex<()>>,
}

impl Worker {
    pub fn new(
        store: Arc<RegistryStore>,
        vault: Arc<dyn SecretVault>,
        usage_store: Arc<UsageStore>,
        adapters: HashMap<ProviderId, Arc<dyn ProviderAdapter>>,
        http: reqwest::Client,
        tx: UnboundedSender<WorkerEvent>,
    ) -> Self {
        Self {
            store,
            vault,
            usage_store,
            adapters: Arc::new(adapters),
            http,
            tx,
            refresh_slots: Arc::new(Semaphore::new(4)),
            backup_lock: Arc::new(Mutex::new(())),
        }
    }

    pub fn spawn_hydrate_secrets(&self, accounts: Vec<AccountSummary>) {
        let worker = self.clone();
        tokio::task::spawn_blocking(move || {
            for account in accounts {
                if worker.tx.is_closed() {
                    return;
                }
                if let Ok(sessions) = CredentialSessions::load(worker.vault.as_ref(), &account.id) {
                    let session = sessions.selected();
                    let meta = TokenMeta {
                        expires_at: session.and_then(|s| {
                            s.access_token_expires_at
                                .or_else(|| access_expiry(&s.secret))
                        }),
                        has_secret: session.is_some(),
                    };
                    worker.send(WorkerEvent::TokenHydrated {
                        account_id: account.id,
                        meta,
                    });
                }
            }
            worker.send(WorkerEvent::HydrationFinished);
        });
    }

    pub fn spawn_refresh(&self, account: AccountSummary, force: bool) {
        let worker = self.clone();
        tokio::spawn(async move {
            let Ok(_slot) = worker.refresh_slots.acquire().await else {
                return;
            };
            if !worker.tx.is_closed() {
                worker.refresh(account, force).await;
            }
        });
    }

    async fn refresh(&self, account: AccountSummary, force: bool) {
        let account_id = account.id.clone();
        let fail = |error, token| WorkerEvent::AccountUsageFailed {
            account_id: account_id.clone(),
            error,
            token,
        };
        let Some(adapter) = self.adapters.get(&account.provider) else {
            self.send(fail(missing_adapter(account.provider).into(), None));
            return;
        };
        match self
            .usage_store
            .reserve(&account_id, force, Utc::now().timestamp())
        {
            Ok(true) => {}
            Ok(false) => {
                self.send(WorkerEvent::AccountUsageSkipped { account_id });
                return;
            }
            Err(err) => {
                self.send(fail(err.into(), None));
                return;
            }
        }

        let mut outcome = match fetch_account_usage(
            &self.store,
            self.vault.as_ref(),
            adapter.as_ref(),
            &account,
            false,
        )
        .await
        {
            Ok(Some(outcome)) => outcome,
            Ok(None) => {
                self.usage_store.release_lease(&account_id);
                let mut error = UsageError::from(CoreError::Vault("no saved credential".into()));
                error.missing_secret = true;
                self.send(fail(error, None));
                return;
            }
            Err(err) => {
                self.usage_store.release_lease(&account_id);
                self.send(fail(err.into(), None));
                return;
            }
        };

        // Antigravity supplies a snapshot without refresh metadata on success.
        if outcome.snapshot.refresh.status.is_empty() {
            outcome.snapshot.refresh.status = "ok".into();
        }
        let (token, token_warning) = if outcome.secret_refreshed {
            match self.store.load() {
                Ok(registry) => (
                    registry
                        .accounts
                        .iter()
                        .find(|a| a.id == account_id)
                        .map(|a| TokenMeta {
                            expires_at: a.access_token_expires_at,
                            has_secret: true,
                        }),
                    None,
                ),
                Err(err) => (None, Some(format!("Could not reload token expiry: {err}"))),
            }
        } else {
            (None, None)
        };
        let cache_warning = self
            .usage_store
            .record(
                &account_id,
                outcome.snapshot.clone(),
                Utc::now().timestamp(),
            )
            .err()
            .map(|err| format!("Could not save quota cache: {err}"));

        if outcome.snapshot.refresh.status == "ok" {
            self.send(WorkerEvent::AccountUsageUpdated {
                account_id,
                snapshot: Box::new(outcome.snapshot),
                token,
                warning: token_warning.or(cache_warning),
            });
        } else {
            self.send(fail(outcome.snapshot.refresh.into(), token));
        }
        if outcome.secret_refreshed {
            self.spawn_auto_backup();
        }
    }

    pub fn spawn_switch(&self, account: AccountSummary) {
        let worker = self.clone();
        tokio::spawn(async move {
            let provider = account.provider;
            let result = match worker.adapters.get(&provider) {
                Some(adapter) => switch_account(
                    &worker.store,
                    worker.vault.as_ref(),
                    adapter.as_ref(),
                    &account,
                    &SwitchOptions::default(),
                )
                .await
                .map(|effect| SwitchUpdate {
                    effect,
                    registry: worker.store.load().map(Box::new),
                }),
                None => Err(missing_adapter(provider)),
            };
            let switched = result.is_ok();
            worker.send(WorkerEvent::SwitchFinished {
                provider,
                account_id: account.id,
                result,
            });
            if switched {
                worker.spawn_auto_backup();
            }
        });
    }

    pub fn spawn_backup(&self) {
        let worker = self.clone();
        tokio::spawn(async move {
            let _lock = worker.backup_lock.lock().await;
            let result =
                upload_configured_backup(&worker.store, worker.vault.as_ref(), &worker.http).await;
            worker.send(WorkerEvent::BackupFinished(result));
        });
    }

    fn spawn_auto_backup(&self) {
        self.send(WorkerEvent::AutoBackupStarted);
        let worker = self.clone();
        tokio::spawn(async move {
            let _lock = worker.backup_lock.lock().await;
            let result =
                maybe_auto_backup_result(&worker.store, worker.vault.as_ref(), &worker.http).await;
            worker.send(WorkerEvent::AutoBackupFinished(result));
        });
    }

    pub fn spawn_reset_credit(&self, account: AccountSummary) {
        let worker = self.clone();
        tokio::spawn(async move {
            let result = worker.reset_credit(&account).await;
            worker.send(WorkerEvent::ResetCreditFinished {
                account_id: account.id,
                result,
            });
        });
    }

    async fn reset_credit(&self, account: &AccountSummary) -> Result<String> {
        let adapter = self
            .adapters
            .get(&account.provider)
            .ok_or_else(|| missing_adapter(account.provider))?;
        if !adapter.supports_reset_credits() {
            return Err(CoreError::Unsupported(
                "reset credits are only available for Codex".into(),
            ));
        }
        let secret = selected_secret(self.vault.as_ref(), &account.id)?
            .ok_or_else(|| CoreError::Vault("no saved credential".into()))?;
        adapter
            .redeem_reset_credit(account, &secret, None)
            .await
            .map(|result| result.message)
    }

    fn send(&self, event: WorkerEvent) {
        let _ = self.tx.send(event);
    }
}

fn missing_adapter(provider: ProviderId) -> CoreError {
    CoreError::Unsupported(format!("no adapter for {}", provider.display_name()))
}
