use std::collections::HashMap;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::Utc;
use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use clap_complete::{generate, Shell};
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::terminal::{disable_raw_mode, enable_raw_mode};

use auth_switch_antigravity::{adapter::AntigravityAdapter, migrate::import_from_agy_auth};
use auth_switch_claude::adapter::ClaudeAdapter;
use auth_switch_claude::migrate::import_from_claude_swap;
use auth_switch_codex::adapter::CodexAdapter;
use auth_switch_codex::import_export::{
    export_cpa_file, import_auth_folder, import_cpa_file, import_from_codex_auth,
};
use auth_switch_core::autoswitch::{
    evaluate_provider, AccountCandidate, AutoSwitchConfig, AutoSwitchDecision, AutoSwitchState,
    AutoSwitchStrategy,
};
use auth_switch_core::backup::{
    delete_remote_account, download_account_backup, download_backup, list_remote_accounts,
    validate_backup_url, RemoteAccountBackup,
};
use auth_switch_core::credential_sessions::{access_expiry, selected_secret, CredentialSessions};
use auth_switch_core::error::{CoreError, Result};
use auth_switch_core::http::build_http_client;
use auth_switch_core::provider::{
    AccountSummary, LoginOptions, ProviderAdapter, ProviderId, SessionOptions, SwitchOptions,
    UsageSnapshot,
};
use auth_switch_core::providers_config::ProvidersConfig;
use auth_switch_core::registry::{Registry, RegistryStore};
use auth_switch_core::session::SessionManager;
use auth_switch_core::usage_store::UsageStore;
use auth_switch_core::vault::{
    decrypt_bundle_bytes, delete_backup_credentials, delete_keyring_probe, export_bundle,
    get_backup_credentials, import_bundle, set_backup_credentials, wipe_config_dirs,
    write_private_file, BackupCredentials, ExportedAccountEntry, HybridVault,
    PortableBundlePayload, SecretVault, BACKUP_MIRROR_PIN_KEY as MIRROR_PIN_KEY,
};

use crate::json_output::{
    make_account_entry, print_json, JsonErrorDoc, JsonListDoc, JsonRemoveDoc, JsonResetDoc,
    JsonSwitchDoc, JSON_SCHEMA_VERSION,
};
use crate::tui::run_tui;

#[derive(Debug, Parser)]
#[command(
    name = "auth-switch",
    version,
    about = "Unified multi-provider account switcher and quota manager for Claude Code, Codex, and Antigravity"
)]
pub struct Cli {
    #[arg(short = 'p', long = "provider", global = true)]
    pub provider: Option<ProviderId>,

    #[arg(long = "json", global = true)]
    pub json: bool,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Open the unified interactive dashboard (default when no subcommand is given)
    Tui,
    /// Alias for `tui`
    Watch,
    /// List stored accounts and quota usage
    List {
        #[arg(long)]
        active: bool,
        #[arg(long)]
        api: bool,
        #[arg(long = "skip-api")]
        skip_api: bool,
        #[arg(long)]
        live: bool,
    },
    /// Snapshot the currently active CLI login(s) into the encrypted vault
    Add {
        #[arg(long)]
        alias: Option<String>,
        /// Capture a distinct login as another saved session
        #[arg(long)]
        new_session: bool,
    },
    /// Log into a new account (or refresh an existing account's login)
    Login {
        selector: Option<String>,
        #[arg(long = "device-auth")]
        device_auth: bool,
        #[arg(long)]
        alias: Option<String>,
    },
    /// Switch active account (or pass `-` for previous account)
    Switch {
        selector: Option<String>,
        #[arg(long)]
        strategy: Option<AutoSwitchStrategy>,
        #[arg(long = "no-restart-daemon")]
        no_restart_daemon: bool,
    },
    /// Manage the saved login sessions for an account
    Sessions {
        #[command(subcommand)]
        action: SessionCmd,
    },
    /// Remove one or more stored accounts
    Remove {
        selectors: Vec<String>,
        #[arg(long)]
        all: bool,
    },
    /// Watch usage and automatically switch accounts before hitting rate limits
    Auto {
        #[arg(long)]
        threshold: Option<f64>,
        #[arg(long = "weekly-threshold")]
        weekly_threshold: Option<f64>,
        #[arg(long)]
        strategy: Option<AutoSwitchStrategy>,
        #[arg(long)]
        once: bool,
        #[arg(long = "dry-run")]
        dry_run: bool,
        #[arg(long)]
        model: Option<String>,
        #[arg(long = "include-api-key-accounts")]
        include_api_key_accounts: bool,
    },
    /// Run a CLI session isolated to a specific account (or mapped directory)
    Run {
        selector: Option<String>,
        #[arg(long = "no-share")]
        no_share: bool,
        #[arg(long = "no-share-history")]
        no_share_history: bool,
        #[arg(long = "require-session")]
        require_session: bool,
        #[arg(last = true)]
        args: Vec<String>,
    },
    /// Bind a directory to an account for `asw run`
    Map {
        selector: Option<String>,
        dir: Option<PathBuf>,
    },
    /// Remove a directory mapping
    Unmap { dir: Option<PathBuf> },
    /// Set or clear an account alias
    Alias {
        #[command(subcommand)]
        action: AliasCmd,
    },
    /// Set auto-switch priority tier for an account
    Priority { selector: String, tier: Option<u32> },
    /// Set per-account 5h threshold override (40..99.9)
    Threshold { selector: String, pct: Option<f64> },
    /// Enable an account for auto-switching
    Enable { selector: String },
    /// Disable an account from auto-switching
    Disable { selector: String },
    /// Redeem a Codex rate-limit reset credit
    Reset {
        selector: String,
        #[arg(long)]
        credit: Option<String>,
    },
    /// Export accounts to an encrypted .aswb bundle (or --cpa / --raw)
    Export {
        path: PathBuf,
        #[arg(long)]
        cpa: bool,
        #[arg(long)]
        raw: bool,
        #[arg(long = "i-understand-plaintext")]
        i_understand_plaintext: bool,
        #[arg(long = "passphrase-env")]
        passphrase_env: Option<String>,
    },
    /// Import accounts from an .aswb bundle, legacy tool, folder, or --cpa
    Import {
        path: PathBuf,
        #[arg(long)]
        from: Option<LegacySource>,
        #[arg(long)]
        cpa: bool,
        #[arg(long)]
        alias: Option<String>,
        #[arg(long = "passphrase-env")]
        passphrase_env: Option<String>,
    },
    /// Manage or upload per-account encrypted online backups protected by a PIN
    #[command(args_conflicts_with_subcommands = true)]
    Backup {
        #[command(subcommand)]
        action: Option<BackupCmd>,
        selector: Option<String>,
        #[arg(long)]
        quiet: bool,
        #[arg(long)]
        url: Option<String>,
        #[arg(long)]
        pin: Option<String>,
        #[arg(long = "pin-env")]
        pin_env: Option<String>,
        #[arg(long)]
        passphrase: Option<String>,
        #[arg(long = "passphrase-env")]
        passphrase_env: Option<String>,
    },
    /// Download and restore one or all accounts from encrypted online backups
    Restore {
        selector: Option<String>,
        #[arg(long, requires = "selector")]
        version: Option<String>,
        #[arg(long, value_enum, requires = "version")]
        source: Option<BackupSource>,
        #[arg(long)]
        url: Option<String>,
        #[arg(long)]
        pin: Option<String>,
        #[arg(long = "pin-env")]
        pin_env: Option<String>,
        #[arg(long)]
        passphrase: Option<String>,
        #[arg(long = "passphrase-env")]
        passphrase_env: Option<String>,
        #[arg(long = "no-save")]
        no_save: bool,
    },
    /// Back up one or all logins online, then delete local credentials
    Handoff {
        selector: Option<String>,
        #[arg(long)]
        url: Option<String>,
        #[arg(long)]
        pin: Option<String>,
        #[arg(long = "pin-env")]
        pin_env: Option<String>,
        #[arg(long)]
        passphrase: Option<String>,
        #[arg(long = "passphrase-env")]
        passphrase_env: Option<String>,
        #[arg(long = "keep-live")]
        keep_live: bool,
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Back up all logins online, wipe all local credentials/config, and uninstall auth-switch
    Decommission {
        #[arg(long)]
        url: Option<String>,
        #[arg(long)]
        pin: Option<String>,
        #[arg(long = "pin-env")]
        pin_env: Option<String>,
        #[arg(long)]
        passphrase: Option<String>,
        #[arg(long = "passphrase-env")]
        passphrase_env: Option<String>,
        #[arg(long = "skip-backup")]
        skip_backup: bool,
        #[arg(long = "keep-live")]
        keep_live: bool,
        #[arg(long = "keep-binary")]
        keep_binary: bool,
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Manage configuration settings and providers.toml overrides
    Config {
        #[command(subcommand)]
        action: ConfigCmd,
    },
    /// Clean stale backup and cache files
    Clean,
    /// Generate shell completion script
    Completion { shell: CompletionShell },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum LegacySource {
    ClaudeSwap,
    CodexAuth,
    AgyAuth,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CompletionShell {
    Bash,
    Zsh,
    Fish,
    Pwsh,
}

#[derive(Debug, Subcommand)]
pub enum AliasCmd {
    Set { selector: String, alias: String },
    Clear { selector: String },
}

#[derive(Debug, Subcommand)]
pub enum BackupCmd {
    /// Configure a second independent cloud backup endpoint
    Mirror {
        #[arg(long)]
        url: String,
        #[arg(long)]
        pin_env: Option<String>,
    },
    /// List encrypted backup versions for an account
    History {
        selector: String,
        #[arg(long, value_enum, default_value = "primary")]
        source: BackupSource,
    },
    /// Save a specific encrypted backup version without restoring it
    Download {
        selector: String,
        #[arg(long)]
        version: String,
        #[arg(long, value_enum, default_value = "primary")]
        source: BackupSource,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        passphrase_env: Option<String>,
    },
    /// Configure backup endpoint URL, upload PIN, encryption passphrase, and auto-upload
    Init {
        #[arg(long)]
        url: Option<String>,
        #[arg(long)]
        pin: Option<String>,
        #[arg(long = "pin-env")]
        pin_env: Option<String>,
        #[arg(long)]
        passphrase: Option<String>,
        #[arg(long = "passphrase-env")]
        passphrase_env: Option<String>,
        #[arg(long = "auto-upload", default_value_t = true, action = clap::ArgAction::Set)]
        auto_upload: bool,
        #[arg(long = "no-upload")]
        no_upload: bool,
    },
    /// List all account backups stored on the server
    List {
        #[arg(long)]
        url: Option<String>,
        #[arg(long)]
        pin: Option<String>,
        #[arg(long = "pin-env")]
        pin_env: Option<String>,
    },
    /// Delete a backed-up account from the server
    Delete {
        selector: String,
        /// Remove archived versions and queued uploads on this device and both configured clouds
        #[arg(long)]
        purge_history: bool,
        #[arg(long)]
        url: Option<String>,
        #[arg(long)]
        pin: Option<String>,
        #[arg(long = "pin-env")]
        pin_env: Option<String>,
    },
    /// Show online backup configuration and credential status
    Status,
    /// Disable automatic upload and optionally clear stored backup credentials
    Disable {
        #[arg(long = "clear-credentials")]
        clear_credentials: bool,
    },
}

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
pub enum BackupSource {
    Local,
    Primary,
    Mirror,
}

#[derive(Debug, Subcommand)]
pub enum ConfigCmd {
    Get {
        key: String,
    },
    Set {
        key: String,
        value: String,
    },
    List,
    /// Write or refresh <config_dir>/providers.toml with latest embedded defaults
    UpdateDefs,
}

#[derive(Debug, Subcommand)]
pub enum SessionCmd {
    /// Show saved sessions and access token expiration
    List { account: String },
    /// Give a saved session a label
    Label {
        account: String,
        session: String,
        label: String,
    },
    /// Choose the session used by future account operations
    Select { account: String, session: String },
    /// Remove a saved session from the vault
    Remove { account: String, session: String },
}

pub struct AppContext {
    pub store: Arc<RegistryStore>,
    pub vault: Arc<dyn SecretVault>,
    pub usage_store: Arc<UsageStore>,
    pub defs: Arc<ProvidersConfig>,
    pub adapters: HashMap<ProviderId, Arc<dyn ProviderAdapter>>,
    pub sessions: SessionManager,
    pub http: reqwest::Client,
}

impl AppContext {
    pub fn init() -> Result<Self> {
        let config_dir = RegistryStore::default_config_dir()?;
        let store = Arc::new(RegistryStore::new(config_dir.clone()));
        let reg = store.load()?;
        let vault: Arc<dyn SecretVault> = Arc::new(HybridVault::open(&config_dir)?);
        let usage_store = Arc::new(UsageStore::new(&config_dir));
        let defs = Arc::new(ProvidersConfig::load_with_override(&config_dir)?);
        let http = build_http_client(30)?;

        let mut adapters: HashMap<ProviderId, Arc<dyn ProviderAdapter>> = HashMap::new();
        adapters.insert(
            ProviderId::Claude,
            Arc::new(ClaudeAdapter::new(
                http.clone(),
                Arc::new(defs.claude.clone()),
                reg.settings.usage.fable_probe,
            )),
        );
        adapters.insert(
            ProviderId::Codex,
            Arc::new(CodexAdapter::new(http.clone(), Arc::clone(&defs))),
        );

        adapters.insert(
            ProviderId::Antigravity,
            Arc::new(AntigravityAdapter::new(http.clone(), Arc::clone(&defs))),
        );

        let sessions = SessionManager::new(&config_dir);

        Ok(Self {
            store,
            vault,
            usage_store,
            defs,
            adapters,
            sessions,
            http,
        })
    }
}

pub async fn run_cli_from_env() -> i32 {
    let raw_args: Vec<String> = std::env::args().collect();
    // Support `codex-auth -` / `asw -` shortcut
    if raw_args.get(1).map(String::as_str) == Some("-") {
        let mut rewritten = vec![raw_args[0].clone(), "switch".into(), "-".into()];
        rewritten.extend_from_slice(&raw_args[2..]);
        let cli = Cli::parse_from(rewritten);
        return dispatch(cli).await;
    }
    let cli = Cli::parse_from(raw_args);
    dispatch(cli).await
}

async fn dispatch(cli: Cli) -> i32 {
    let json_mode = cli.json;
    let result = if let Some(Commands::Completion { shell }) = cli.command {
        tokio::task::spawn_blocking(move || {
            let mut cmd = Cli::command();
            let shell = match shell {
                CompletionShell::Bash => Shell::Bash,
                CompletionShell::Zsh => Shell::Zsh,
                CompletionShell::Fish => Shell::Fish,
                CompletionShell::Pwsh => Shell::PowerShell,
            };
            generate(shell, &mut cmd, "asw", &mut io::stdout());
            0
        })
        .await
        .map_err(|err| CoreError::Provider(format!("completion generation failed: {err}")))
    } else {
        execute(cli).await
    };
    match result {
        Ok(code) => code,
        Err(err) => {
            if json_mode {
                print_json(&JsonErrorDoc {
                    schema_version: JSON_SCHEMA_VERSION,
                    error: err.to_string(),
                });
            } else {
                eprintln!("Error: {err}");
            }
            1
        }
    }
}

async fn execute(cli: Cli) -> Result<i32> {
    let ctx = AppContext::init()?;
    let provider_filter = cli.provider;

    match cli.command {
        None | Some(Commands::Tui) | Some(Commands::Watch) => {
            run_tui(
                ctx.store,
                ctx.vault,
                ctx.usage_store,
                ctx.adapters,
                ctx.http,
                provider_filter,
            )
            .await?;
            Ok(0)
        }
        Some(Commands::List {
            active,
            api: _,
            skip_api,
            live,
        }) => {
            if live {
                run_tui(
                    ctx.store,
                    ctx.vault,
                    ctx.usage_store,
                    ctx.adapters,
                    ctx.http,
                    provider_filter,
                )
                .await?;
                return Ok(0);
            }
            cmd_list(&ctx, provider_filter, active, skip_api, cli.json).await
        }
        Some(Commands::Add { alias, new_session }) => {
            cmd_add(&ctx, provider_filter, alias, new_session).await
        }
        Some(Commands::Sessions { action }) => {
            cmd_sessions(&ctx, provider_filter, action, cli.json).await
        }
        Some(Commands::Login {
            selector,
            device_auth,
            alias,
        }) => cmd_login(&ctx, provider_filter, selector, device_auth, alias).await,
        Some(Commands::Switch {
            selector,
            strategy,
            no_restart_daemon,
        }) => {
            cmd_switch(
                &ctx,
                provider_filter,
                selector,
                strategy,
                no_restart_daemon,
                cli.json,
            )
            .await
        }
        Some(Commands::Remove { selectors, all }) => {
            cmd_remove(&ctx, provider_filter, selectors, all, cli.json).await
        }
        Some(Commands::Auto {
            threshold,
            weekly_threshold,
            strategy,
            once,
            dry_run,
            model,
            include_api_key_accounts,
        }) => {
            cmd_auto(
                &ctx,
                provider_filter,
                threshold,
                weekly_threshold,
                strategy,
                once,
                dry_run,
                model,
                include_api_key_accounts,
                cli.json,
            )
            .await
        }
        Some(Commands::Run {
            selector,
            no_share,
            no_share_history,
            require_session,
            args,
        }) => {
            cmd_run(
                &ctx,
                provider_filter,
                selector,
                no_share,
                no_share_history,
                require_session,
                args,
            )
            .await
        }
        Some(Commands::Map { selector, dir }) => cmd_map(&ctx, provider_filter, selector, dir),
        Some(Commands::Unmap { dir }) => cmd_unmap(&ctx, dir),
        Some(Commands::Alias { action }) => cmd_alias(&ctx, provider_filter, action),
        Some(Commands::Priority { selector, tier }) => {
            cmd_priority(&ctx, provider_filter, &selector, tier)
        }
        Some(Commands::Threshold { selector, pct }) => {
            cmd_threshold(&ctx, provider_filter, &selector, pct)
        }
        Some(Commands::Enable { selector }) => {
            cmd_set_disabled(&ctx, provider_filter, &selector, false)
        }
        Some(Commands::Disable { selector }) => {
            cmd_set_disabled(&ctx, provider_filter, &selector, true)
        }
        Some(Commands::Reset { selector, credit }) => {
            cmd_reset(
                &ctx,
                provider_filter,
                &selector,
                credit.as_deref(),
                cli.json,
            )
            .await
        }
        Some(Commands::Export {
            path,
            cpa,
            raw,
            i_understand_plaintext,
            passphrase_env,
        }) => cmd_export(
            &ctx,
            provider_filter,
            &path,
            cpa,
            raw,
            i_understand_plaintext,
            passphrase_env.as_deref(),
        ),
        Some(Commands::Import {
            path,
            from,
            cpa,
            alias,
            passphrase_env,
        }) => cmd_import(&ctx, &path, from, cpa, alias, passphrase_env.as_deref()).await,
        Some(Commands::Backup {
            action,
            selector,
            quiet,
            url,
            pin,
            pin_env,
            passphrase,
            passphrase_env,
        }) => {
            cmd_backup(
                &ctx,
                provider_filter,
                action,
                selector.as_deref(),
                quiet,
                url.as_deref(),
                pin.as_deref(),
                pin_env.as_deref(),
                passphrase.as_deref(),
                passphrase_env.as_deref(),
                cli.json,
            )
            .await
        }
        Some(Commands::Restore {
            selector,
            version,
            source,
            url,
            pin,
            pin_env,
            passphrase,
            passphrase_env,
            no_save,
        }) => {
            if let (Some(selector), Some(version)) = (&selector, &version) {
                let source = source.unwrap_or(BackupSource::Primary);
                let endpoint = if url.is_some() || pin.is_some() || pin_env.is_some() {
                    if !matches!(source, BackupSource::Primary) {
                        return Err(CoreError::InvalidArgument(
                            "endpoint overrides require the primary backup source".into(),
                        ));
                    }
                    Some(resolve_url_and_pin(
                        &ctx,
                        url.as_deref(),
                        pin.as_deref(),
                        pin_env.as_deref(),
                        false,
                    )?)
                } else {
                    None
                };
                let (id, bytes) =
                    read_backup_version(&ctx, selector, provider_filter, version, source, endpoint)
                        .await?;
                let passphrase = version_passphrase(&ctx, passphrase, passphrase_env.as_deref())?;
                let bundle = decrypt_account_version(&id, &bytes, &passphrase)?;
                let count = apply_portable_bundle(&ctx, bundle)?;
                println!("Merged {count} account(s) from backup version {version}.");
                return Ok(0);
            }
            cmd_restore(
                &ctx,
                provider_filter,
                selector.as_deref(),
                url.as_deref(),
                pin.as_deref(),
                pin_env.as_deref(),
                passphrase.as_deref(),
                passphrase_env.as_deref(),
                no_save,
            )
            .await
        }
        Some(Commands::Handoff {
            selector,
            url,
            pin,
            pin_env,
            passphrase,
            passphrase_env,
            keep_live,
            yes,
        }) => {
            cmd_handoff(
                &ctx,
                provider_filter,
                selector.as_deref(),
                url.as_deref(),
                pin.as_deref(),
                pin_env.as_deref(),
                passphrase.as_deref(),
                passphrase_env.as_deref(),
                keep_live,
                yes,
            )
            .await
        }
        Some(Commands::Decommission {
            url,
            pin,
            pin_env,
            passphrase,
            passphrase_env,
            skip_backup,
            keep_live,
            keep_binary,
            yes,
        }) => {
            cmd_decommission(
                &ctx,
                url.as_deref(),
                pin.as_deref(),
                pin_env.as_deref(),
                passphrase.as_deref(),
                passphrase_env.as_deref(),
                skip_backup,
                keep_live,
                keep_binary,
                yes,
            )
            .await
        }
        Some(Commands::Config { action }) => cmd_config(&ctx, action),
        Some(Commands::Clean) => cmd_clean(&ctx),
        Some(Commands::Completion { .. }) => unreachable!("handled by dispatch"),
    }
}

pub(crate) struct FetchUsageOutcome {
    pub snapshot: UsageSnapshot,
    pub secret_refreshed: bool,
}

async fn operation_lock(store: &RegistryStore, key: String) -> Result<std::fs::File> {
    let dir = store.config_dir().to_path_buf();
    tokio::task::spawn_blocking(move || {
        auth_switch_core::session::SessionManager::new(&dir).lock_operation(&key)
    })
    .await
    .map_err(|err| CoreError::Provider(format!("lock task failed: {err}")))?
}

pub(crate) async fn fetch_account_usage(
    store: &RegistryStore,
    vault: &dyn SecretVault,
    adapter: &dyn ProviderAdapter,
    account: &AccountSummary,
    skip_api: bool,
) -> Result<Option<FetchUsageOutcome>> {
    let lock = operation_lock(store, format!("refresh-{}", account.id)).await?;
    let sessions = CredentialSessions::load(vault, &account.id)?;
    let Some(session) = sessions.selected().cloned() else {
        return Ok(None);
    };
    let mut secret = session.secret.clone();
    let mut secret_refreshed = false;
    if account.provider == ProviderId::Antigravity && !skip_api {
        if let Some(refreshed) = adapter.refresh_secret(account, &secret).await? {
            let selected = store.update(|registry| {
                let mut current = CredentialSessions::load(vault, &account.id)?;
                let selected = current.selected().map(|s| &s.id) == Some(&session.id);
                current.replace_if_unchanged(&session.id, &session.secret, refreshed.clone())?;
                current.save(vault, &account.id, account.provider)?;
                if let Some(summary) = registry.accounts.iter_mut().find(|a| a.id == account.id) {
                    summary.access_token_expires_at =
                        current.selected().and_then(|s| s.access_token_expires_at);
                }
                Ok(selected)
            })?;
            if !selected {
                return Err(CoreError::Provider(
                    "selected session changed during refresh; retry".into(),
                ));
            }
            secret = refreshed;
            secret_refreshed = true;
        }
    }
    drop(lock);
    let snapshot = adapter.fetch_usage(account, &secret, skip_api).await?;
    Ok(Some(FetchUsageOutcome {
        snapshot,
        secret_refreshed,
    }))
}

async fn cmd_list(
    ctx: &AppContext,
    provider_filter: Option<ProviderId>,
    active_only: bool,
    skip_api: bool,
    json_mode: bool,
) -> Result<i32> {
    let reg = ctx.store.load()?;
    let now = Utc::now().timestamp();
    let mut entries = Vec::new();
    let mut idx = 0usize;
    let mut any_secret_refreshed = false;

    for acc in reg.accounts_for(provider_filter) {
        let is_active = reg
            .active
            .get(&acc.provider)
            .is_some_and(|id| id == &acc.id);
        if active_only && !is_active {
            continue;
        }
        idx += 1;

        let mut snap = ctx.usage_store.get(&acc.id)?;
        if ctx.usage_store.reserve(&acc.id, false, now)? {
            if let Some(adapter) = ctx.adapters.get(&acc.provider) {
                if let Ok(Some(outcome)) = fetch_account_usage(
                    &ctx.store,
                    ctx.vault.as_ref(),
                    adapter.as_ref(),
                    acc,
                    skip_api,
                )
                .await
                {
                    if outcome.secret_refreshed {
                        any_secret_refreshed = true;
                    }
                    let _ = ctx
                        .usage_store
                        .record(&acc.id, outcome.snapshot.clone(), now);
                    snap = Some(outcome.snapshot);
                }
            }
        }
        entries.push(make_account_entry(idx, acc, is_active, snap));
    }

    if any_secret_refreshed {
        maybe_auto_backup(ctx).await;
    }

    if json_mode {
        print_json(&JsonListDoc {
            schema_version: JSON_SCHEMA_VERSION,
            accounts: entries,
        });
        return Ok(0);
    }

    if entries.is_empty() {
        println!(
            "No accounts registered. Run `asw add` or `asw login -p claude|codex|antigravity`."
        );
        return Ok(0);
    }

    println!(
        "{:<3} {:<3} {:<12} {:<28} {:<12} {:<10} {:<10} Credits",
        "#", "Act", "Provider", "Account", "Plan", "5h Used", "7d Used"
    );
    println!("{}", "-".repeat(92));
    for e in entries {
        let act = if e.active { "*" } else { "" };
        let label = match (&e.alias, &e.email) {
            (Some(a), Some(em)) => format!("{a} ({em})"),
            (Some(a), None) => a.clone(),
            (None, Some(em)) => em.clone(),
            (None, None) => e.id.clone(),
        };
        let u5 = e
            .usage
            .as_ref()
            .and_then(|u| u.primary.as_ref())
            .map(|w| format!("{:.0}%", w.used_percent))
            .unwrap_or_else(|| "-".into());
        let u7 = e
            .usage
            .as_ref()
            .and_then(|u| u.secondary.as_ref())
            .map(|w| format!("{:.0}%", w.used_percent))
            .unwrap_or_else(|| "-".into());
        let cr = e
            .usage
            .as_ref()
            .and_then(|u| u.reset_credits_count)
            .map(|c| c.to_string())
            .unwrap_or_else(|| "-".into());

        println!(
            "{:<3} {:<3} {:<12} {:<28} {:<12} {:<10} {:<10} {}",
            e.number,
            act,
            e.provider.display_name(),
            truncate(&label, 27),
            e.plan.as_deref().unwrap_or("-"),
            u5,
            u7,
            cr
        );
    }
    Ok(0)
}

async fn capture_active_accounts(
    ctx: &AppContext,
    provider_filter: Option<ProviderId>,
    alias: Option<String>,
    new_session: bool,
) -> Result<usize> {
    let targets: Vec<ProviderId> = match provider_filter {
        Some(p) => vec![p],
        None => ProviderId::all().to_vec(),
    };
    let mut added = 0usize;
    for pid in targets {
        let Some(adapter) = ctx.adapters.get(&pid) else {
            continue;
        };
        if let Some(mut cap) = adapter.capture_active().await? {
            if let Some(ref al) = alias {
                cap.summary.alias = Some(al.clone());
            }
            let id = cap.summary.id.clone();
            ctx.store.update(|reg| {
                let summary = if pid == ProviderId::Claude || new_session {
                    let mut summary = cap.summary;
                    let mut sessions = CredentialSessions::load(ctx.vault.as_ref(), &id)?;
                    if new_session {
                        sessions
                            .capture_new_session(cap.secret, summary.access_token_expires_at)?;
                    } else {
                        sessions
                            .capture_live_claude(cap.secret, summary.access_token_expires_at)?;
                    }
                    sessions.save(ctx.vault.as_ref(), &id, pid)?;
                    summary.access_token_expires_at =
                        sessions.selected().and_then(|s| s.access_token_expires_at);
                    summary
                } else {
                    save_captured_session(ctx.vault.as_ref(), cap.summary, cap.secret)?
                };
                reg.upsert_account(summary);
                reg.set_active(pid, id.clone());
                Ok(())
            })?;
            println!("Added {} account: {id}", pid.display_name());
            added += 1;
        }
    }
    Ok(added)
}

fn save_captured_session(
    vault: &dyn SecretVault,
    mut account: AccountSummary,
    secret: auth_switch_core::provider::SecretBlob,
) -> Result<AccountSummary> {
    let mut sessions = CredentialSessions::load(vault, &account.id)?;
    sessions.capture(secret, account.access_token_expires_at);
    sessions.save(vault, &account.id, account.provider)?;
    account.access_token_expires_at = sessions
        .selected()
        .and_then(|session| session.access_token_expires_at);
    Ok(account)
}

pub(crate) async fn switch_account(
    store: &RegistryStore,
    vault: &dyn SecretVault,
    adapter: &dyn ProviderAdapter,
    target: &AccountSummary,
    opts: &SwitchOptions,
) -> Result<auth_switch_core::provider::SwitchEffect> {
    let _switch_lock = operation_lock(store, format!("switch-{}", target.provider)).await?;
    let _refresh_lock = operation_lock(store, format!("refresh-{}", target.id)).await?;
    let _run_lock = if target.provider == ProviderId::Claude {
        Some(
            SessionManager::new(store.config_dir())
                .try_lock_account_run(&target.id)?
                .ok_or_else(|| {
                    CoreError::Provider(format!(
                        "a managed Claude session is running for {}; finish it before switching",
                        target.alias.as_deref().unwrap_or(&target.id)
                    ))
                })?,
        )
    } else {
        None
    };
    let active_before = store.load()?.active.get(&target.provider).cloned();
    let mut guarded_opts = opts.clone();
    if target.provider == ProviderId::Claude {
        let active = store.load()?.active.get(&ProviderId::Claude).cloned();
        let captured = adapter.capture_active().await?;
        guarded_opts.expected_live = Some(captured.as_ref().map(|cap| cap.secret.clone()));
        if let Some(cap) = captured {
            let id = active.ok_or_else(|| CoreError::Provider("live Claude credentials have no recorded active account; capture them before switching".into()))?;
            if cap.summary.id != id
                || id.starts_with("claude:rt-")
                || id.starts_with("claude:hash-")
            {
                return Err(CoreError::Provider(
                    "cannot safely identify live Claude credentials; capture them before switching"
                        .into(),
                ));
            }
            store.update(|reg| {
                if reg.active.get(&ProviderId::Claude) != Some(&id) {
                    return Err(CoreError::Provider(
                        "active Claude account changed during switch".into(),
                    ));
                }
                let mut sessions = CredentialSessions::load(vault, &id)?;
                sessions.capture_live_claude(cap.secret, cap.summary.access_token_expires_at)?;
                sessions.save(vault, &id, ProviderId::Claude)?;
                if let Some(account) = reg.accounts.iter_mut().find(|a| a.id == id) {
                    account.access_token_expires_at =
                        sessions.selected().and_then(|s| s.access_token_expires_at);
                }
                Ok(())
            })?;
        }
    }
    let sessions = CredentialSessions::load(vault, &target.id)?;
    let session = sessions
        .selected()
        .cloned()
        .ok_or_else(|| CoreError::Vault(format!("missing secret for {}", target.id)))?;
    let mut secret = session.secret.clone();
    if matches!(
        target.provider,
        ProviderId::Claude | ProviderId::Antigravity
    ) && target.auth_mode == auth_switch_core::provider::AuthMode::OAuth
        && (target.provider != ProviderId::Claude
            || secret
                .payload
                .pointer("/credentials_json/claudeAiOauth")
                .is_some())
        && access_expiry(&secret)
            .or(session.access_token_expires_at)
            .is_some_and(|expiry| expiry <= Utc::now().timestamp())
    {
        let refreshed = adapter
            .refresh_secret(target, &secret)
            .await
            .map_err(|err| {
                let guidance = if matches!(err, CoreError::OAuthRejected(_)) {
                    "The saved login was rejected; capture a fresh login."
                } else {
                    "Retry the switch when the service is available."
                };
                CoreError::Provider(format!("OAuth refresh failed: {err}. {guidance}"))
            })?
            .ok_or_else(|| {
                CoreError::Provider(
                    "Expired login cannot be refreshed; capture a fresh login".into(),
                )
            })?;
        let token = match target.provider {
            ProviderId::Claude => refreshed
                .payload
                .pointer("/credentials_json/claudeAiOauth/accessToken"),
            ProviderId::Antigravity => refreshed.payload.pointer("/token_file/token/access_token"),
            _ => None,
        }
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty());
        if token.is_none()
            || !access_expiry(&refreshed).is_some_and(|expiry| expiry > Utc::now().timestamp())
        {
            return Err(CoreError::Provider(
                "OAuth refresh returned an unusable token; retry or capture a fresh login".into(),
            ));
        }
        let selected = store.update(|reg| {
            let mut current = CredentialSessions::load(vault, &target.id)?;
            let selected = current.selected().map(|s| &s.id) == Some(&session.id);
            current.replace_if_unchanged(&session.id, &session.secret, refreshed.clone())?;
            current.save(vault, &target.id, target.provider)?;
            if let Some(account) = reg.accounts.iter_mut().find(|a| a.id == target.id) {
                account.access_token_expires_at =
                    current.selected().and_then(|s| s.access_token_expires_at);
            }
            Ok(selected)
        })?;
        if !selected {
            return Err(CoreError::Provider(
                "selected session changed during refresh; retry".into(),
            ));
        }
        secret = refreshed;
    }
    if store.load()?.active.get(&target.provider).cloned() != active_before {
        return Err(CoreError::Provider(
            "active account changed during switch; retry".into(),
        ));
    }
    let current = CredentialSessions::load(vault, &target.id)?;
    if !current
        .selected()
        .is_some_and(|s| s.id == session.id && s.secret.payload == secret.payload)
    {
        return Err(CoreError::Provider(
            "selected credentials changed during switch; retry".into(),
        ));
    }
    let effect = adapter.apply_active(target, &secret, &guarded_opts).await?;
    store.update(|reg| {
        reg.set_active(target.provider, target.id.clone());
        Ok(())
    })?;
    Ok(effect)
}

async fn cmd_sessions(
    ctx: &AppContext,
    provider: Option<ProviderId>,
    action: SessionCmd,
    json: bool,
) -> Result<i32> {
    let selector = match &action {
        SessionCmd::List { account }
        | SessionCmd::Label { account, .. }
        | SessionCmd::Select { account, .. }
        | SessionCmd::Remove { account, .. } => account,
    };
    if matches!(action, SessionCmd::List { .. }) {
        let registry = ctx.store.load()?;
        let account = registry.resolve_selector(selector, provider)?;
        let sessions = CredentialSessions::load(ctx.vault.as_ref(), &account.id)?;
        let now = Utc::now().timestamp();
        if json {
            let rows: Vec<_> = sessions.sessions().iter().map(|session| {
                serde_json::json!({
                    "id": session.id,
                    "label": session.label,
                    "selected": sessions.selected().is_some_and(|selected| selected.id == session.id),
                    "access_token_expires_at": session.access_token_expires_at,
                    "access_token_expired": session.access_token_expires_at.map(|expiry| expiry <= now)
                })
            }).collect();
            print_json(&rows);
        } else if sessions.sessions().is_empty() {
            println!("No saved sessions.");
        } else {
            for session in sessions.sessions() {
                let selected = sessions
                    .selected()
                    .is_some_and(|selected| selected.id == session.id);
                let expiry = session
                    .access_token_expires_at
                    .and_then(|time| chrono::DateTime::from_timestamp(time, 0))
                    .map(|time| {
                        let status = if time.timestamp() <= now {
                            " (expired)"
                        } else {
                            ""
                        };
                        format!("{}{status}", time.to_rfc3339())
                    })
                    .unwrap_or_else(|| "unknown".into());
                println!(
                    "{} {}  {}  Access token expiry: {expiry}",
                    if selected { "*" } else { " " },
                    session.id,
                    session.label.as_deref().unwrap_or("(unlabeled)")
                );
            }
        }
        return Ok(0);
    }
    let account_id = ctx
        .store
        .load()?
        .resolve_selector(selector, provider)?
        .id
        .clone();
    let _lock = operation_lock(&ctx.store, format!("refresh-{account_id}")).await?;
    ctx.store.update(|registry| {
        let account = registry.resolve_selector(selector, provider)?;
        if account.id != account_id {
            return Err(CoreError::Provider(
                "account changed while waiting for session lock; retry".into(),
            ));
        }
        let id = account.id.clone();
        let provider = account.provider;
        let mut sessions = CredentialSessions::load(ctx.vault.as_ref(), &id)?;
        match &action {
            SessionCmd::Label { session, label, .. } => sessions.rename(session, label)?,
            SessionCmd::Select { session, .. } => sessions.select(session)?,
            SessionCmd::Remove { session, .. } => sessions.remove(session)?,
            SessionCmd::List { .. } => unreachable!(),
        }
        sessions.save(ctx.vault.as_ref(), &id, provider)?;
        if let Some(summary) = registry.accounts.iter_mut().find(|a| a.id == id) {
            summary.access_token_expires_at = sessions
                .selected()
                .and_then(|selected| selected.access_token_expires_at);
        }
        Ok(())
    })?;
    maybe_auto_backup(ctx).await;
    Ok(0)
}

async fn cmd_add(
    ctx: &AppContext,
    provider_filter: Option<ProviderId>,
    alias: Option<String>,
    new_session: bool,
) -> Result<i32> {
    let added = capture_active_accounts(ctx, provider_filter, alias, new_session).await?;
    if added == 0 {
        println!("No active Claude Code, Codex, or Antigravity logins found to add.");
    } else {
        maybe_auto_backup(ctx).await;
    }
    Ok(0)
}

async fn cmd_login(
    ctx: &AppContext,
    provider_filter: Option<ProviderId>,
    selector: Option<String>,
    device_auth: bool,
    alias: Option<String>,
) -> Result<i32> {
    let pid = if let Some(p) = provider_filter {
        p
    } else if let Some(ref sel) = selector {
        let reg = ctx.store.load()?;
        reg.resolve_selector(sel, None)?.provider
    } else {
        return Err(CoreError::InvalidArgument(
            "specify `-p claude`, `-p codex`, or `-p antigravity` for login".into(),
        ));
    };

    let adapter = ctx
        .adapters
        .get(&pid)
        .ok_or_else(|| CoreError::Unsupported(pid.to_string()))?;

    let cap = adapter.login(&LoginOptions { device_auth, alias }).await?;
    let id = cap.summary.id.clone();
    ctx.store.update(|reg| {
        let summary = save_captured_session(ctx.vault.as_ref(), cap.summary, cap.secret)?;
        reg.upsert_account(summary);
        Ok(())
    })?;
    println!("Logged in and saved {} account: {id}", pid.display_name());
    maybe_auto_backup(ctx).await;
    Ok(0)
}

async fn cmd_switch(
    ctx: &AppContext,
    provider_filter: Option<ProviderId>,
    selector: Option<String>,
    strategy: Option<AutoSwitchStrategy>,
    no_restart_daemon: bool,
    json_mode: bool,
) -> Result<i32> {
    let reg = ctx.store.load()?;
    let target = if selector.as_deref() == Some("-") {
        let pid = provider_filter.ok_or_else(|| {
            CoreError::InvalidArgument(
                "specify `-p claude|codex|antigravity` with `switch -`".into(),
            )
        })?;
        let prev_id = reg
            .previous_active
            .get(&pid)
            .ok_or_else(|| CoreError::AccountNotFound("no previous active account".into()))?;
        reg.resolve_selector(prev_id, Some(pid))?.clone()
    } else if let Some(sel) = selector {
        reg.resolve_selector(&sel, provider_filter)?.clone()
    } else if let Some(strat) = strategy {
        let pid = provider_filter.unwrap_or(ProviderId::Claude);
        let usage_map = ctx.usage_store.load_all()?;
        let accounts = reg.accounts_for(Some(pid));
        let cands: Vec<AccountCandidate<'_>> = accounts
            .iter()
            .map(|a| AccountCandidate {
                summary: a,
                usage: usage_map.get(&a.id).map(|u| &u.snapshot),
            })
            .collect();
        let cfg = AutoSwitchConfig {
            strategy: strat,
            threshold_pct: reg.settings.autoswitch.threshold_pct,
            weekly_threshold_pct: reg.settings.autoswitch.weekly_threshold_pct,
            hysteresis_pct: reg.settings.autoswitch.hysteresis_pct,
            cooldown_secs: 0,
            include_api_key_accounts: false,
            scoped_model: None,
        };
        match evaluate_provider(
            pid,
            reg.active.get(&pid).map(String::as_str),
            &cands,
            &cfg,
            &AutoSwitchState::default(),
            Utc::now().timestamp(),
        ) {
            AutoSwitchDecision::Switch { to_id, .. } => {
                reg.resolve_selector(&to_id, Some(pid))?.clone()
            }
            _ => {
                return Err(CoreError::AccountNotFound(
                    "no better account found for strategy".into(),
                ))
            }
        }
    } else {
        return Err(CoreError::InvalidArgument(
            "provide an account selector, `-`, or `--strategy`".into(),
        ));
    };

    let adapter = ctx
        .adapters
        .get(&target.provider)
        .ok_or_else(|| CoreError::Unsupported(target.provider.to_string()))?;

    let effect = switch_account(
        &ctx.store,
        ctx.vault.as_ref(),
        adapter.as_ref(),
        &target,
        &SwitchOptions {
            no_restart_daemon,
            ..Default::default()
        },
    )
    .await?;

    if let Some(message) = &effect.message {
        eprintln!("{message}");
    }

    maybe_auto_backup(ctx).await;

    if json_mode {
        print_json(&JsonSwitchDoc {
            schema_version: JSON_SCHEMA_VERSION,
            provider: target.provider,
            account_id: target.id,
            email: target.email,
            alias: target.alias,
            daemon_restarted: effect.daemon_restarted,
            daemon_reloaded: effect.daemon_reloaded,
        });
    } else {
        println!(
            "Switched {} to {}",
            target.provider.display_name(),
            target
                .alias
                .as_deref()
                .or(target.email.as_deref())
                .unwrap_or(&target.id)
        );
    }
    Ok(0)
}

async fn cmd_remove(
    ctx: &AppContext,
    provider_filter: Option<ProviderId>,
    selectors: Vec<String>,
    all: bool,
    json_mode: bool,
) -> Result<i32> {
    let reg = ctx.store.load()?;
    let to_remove: Vec<String> = if all {
        reg.accounts_for(provider_filter)
            .into_iter()
            .map(|a| a.id.clone())
            .collect()
    } else {
        let mut ids = Vec::new();
        for s in selectors {
            ids.push(reg.resolve_selector(&s, provider_filter)?.id.clone());
        }
        ids
    };

    for id in &to_remove {
        let sess_dir = ctx.sessions.session_dir_for(id);
        if sess_dir.exists() {
            let _ = std::fs::remove_dir_all(&sess_dir);
        }
    }

    ctx.store.update(|r| {
        for id in &to_remove {
            ctx.vault.delete_secret(id)?;
        }
        r.accounts.retain(|a| !to_remove.contains(&a.id));
        r.active.retain(|_, id| !to_remove.contains(id));
        r.previous_active.retain(|_, id| !to_remove.contains(id));
        r.directory_mappings.retain(|_, id| !to_remove.contains(id));
        Ok(())
    })?;

    let removed_count = to_remove.len();
    if json_mode {
        print_json(&JsonRemoveDoc {
            schema_version: JSON_SCHEMA_VERSION,
            removed_ids: to_remove,
        });
    } else {
        println!("Removed {removed_count} account(s).");
    }
    if removed_count > 0 {
        maybe_auto_backup(ctx).await;
    }
    Ok(0)
}

#[allow(clippy::too_many_arguments)]
async fn cmd_auto(
    ctx: &AppContext,
    provider_filter: Option<ProviderId>,
    threshold: Option<f64>,
    weekly_threshold: Option<f64>,
    strategy: Option<AutoSwitchStrategy>,
    once: bool,
    dry_run: bool,
    model: Option<String>,
    include_api_key_accounts: bool,
    json_mode: bool,
) -> Result<i32> {
    let providers: Vec<ProviderId> = match provider_filter {
        Some(p) => vec![p],
        None => ProviderId::all().to_vec(),
    };
    let mut state = AutoSwitchState::default();

    loop {
        let reg = ctx.store.load()?;
        let now = Utc::now().timestamp();
        let cfg = AutoSwitchConfig {
            strategy: strategy.unwrap_or_else(|| {
                reg.settings
                    .autoswitch
                    .strategy
                    .parse()
                    .unwrap_or(AutoSwitchStrategy::Best)
            }),
            threshold_pct: threshold.unwrap_or(reg.settings.autoswitch.threshold_pct),
            weekly_threshold_pct: weekly_threshold
                .unwrap_or(reg.settings.autoswitch.weekly_threshold_pct),
            hysteresis_pct: reg.settings.autoswitch.hysteresis_pct,
            cooldown_secs: reg.settings.autoswitch.cooldown_secs,
            include_api_key_accounts,
            scoped_model: model.clone(),
        };

        let mut exit_code = 2;
        let mut should_backup = false;
        for &pid in &providers {
            let accounts = reg.accounts_for(Some(pid));
            if accounts.is_empty() {
                continue;
            }
            for acc in &accounts {
                if ctx.usage_store.reserve(&acc.id, false, now)? {
                    if let Some(adapter) = ctx.adapters.get(&pid) {
                        if let Ok(Some(outcome)) = fetch_account_usage(
                            &ctx.store,
                            ctx.vault.as_ref(),
                            adapter.as_ref(),
                            acc,
                            false,
                        )
                        .await
                        {
                            if outcome.secret_refreshed {
                                should_backup = true;
                            }
                            let _ = ctx.usage_store.record(&acc.id, outcome.snapshot, now);
                        }
                    }
                }
            }

            let usage_map = ctx.usage_store.load_all()?;
            let cands: Vec<AccountCandidate<'_>> = accounts
                .iter()
                .map(|a| AccountCandidate {
                    summary: a,
                    usage: usage_map.get(&a.id).map(|u| &u.snapshot),
                })
                .collect();

            let decision = evaluate_provider(
                pid,
                reg.active.get(&pid).map(String::as_str),
                &cands,
                &cfg,
                &state,
                now,
            );

            if let AutoSwitchDecision::Switch { ref to_id, .. } = decision {
                exit_code = 0;
                if !dry_run {
                    if let Some(adapter) = ctx.adapters.get(&pid) {
                        let target = reg.resolve_selector(to_id, Some(pid))?;
                        let effect = switch_account(
                            &ctx.store,
                            ctx.vault.as_ref(),
                            adapter.as_ref(),
                            target,
                            &SwitchOptions::default(),
                        )
                        .await?;
                        if let Some(message) = &effect.message {
                            eprintln!("{message}");
                        }
                        state.last_switch_at.insert(pid, now);
                        should_backup = true;
                    }
                }
            } else if matches!(decision, AutoSwitchDecision::Blocked { .. }) && exit_code != 0 {
                exit_code = 3;
            }

            if json_mode {
                print_json(&decision);
            } else {
                eprintln!("[auto:{pid}] {decision:?}");
            }
        }

        if should_backup {
            maybe_auto_backup(ctx).await;
        }

        if once {
            return Ok(exit_code);
        }
        tokio::time::sleep(std::time::Duration::from_secs(
            reg.settings.autoswitch.poll_interval_secs.max(10),
        ))
        .await;
    }
}

async fn cmd_run(
    ctx: &AppContext,
    provider_filter: Option<ProviderId>,
    selector: Option<String>,
    no_share: bool,
    no_share_history: bool,
    require_session: bool,
    args: Vec<String>,
) -> Result<i32> {
    let reg = ctx.store.load()?;
    let cwd = std::env::current_dir()?;

    let target_id = if let Some(sel) = selector {
        reg.resolve_selector(&sel, provider_filter)?.id.clone()
    } else if let Some(mapped) = SessionManager::resolve_mapped_account(&reg, &cwd) {
        mapped
    } else if require_session {
        return Err(CoreError::AccountNotFound(
            "no directory mapping found and --require-session was specified".into(),
        ));
    } else {
        let pid = provider_filter.unwrap_or(ProviderId::Claude);
        let bin = match pid {
            ProviderId::Claude => "claude",
            ProviderId::Codex => "codex",
            ProviderId::Antigravity => "agy",
        };
        let status = std::process::Command::new(bin).args(&args).status()?;
        return Ok(status.code().unwrap_or(1));
    };

    let acc = reg.resolve_selector(&target_id, None)?;
    let _run_lock = if acc.provider == ProviderId::Claude {
        Some(ctx.sessions.lock_account_run(&acc.id)?)
    } else {
        None
    };
    let sessions = CredentialSessions::load(ctx.vault.as_ref(), &acc.id)?;
    let selected = sessions
        .selected()
        .ok_or_else(|| CoreError::Vault(format!("missing secret for {}", acc.id)))?
        .clone();
    let secret = selected.secret.clone();
    let adapter = ctx
        .adapters
        .get(&acc.provider)
        .ok_or_else(|| CoreError::Unsupported(acc.provider.to_string()))?;

    let base_dir = ctx.sessions.session_dir_for(&acc.id);
    std::fs::create_dir_all(&base_dir)?;
    // Retain the directory on failure so the child's rotated token remains recoverable.
    let session_dir = if acc.provider == ProviderId::Claude {
        tempfile::tempdir_in(&base_dir)?.keep()
    } else {
        base_dir.clone()
    };
    let opts = SessionOptions {
        share_config: !no_share && reg.settings.run.share_config,
        share_history: !no_share_history && reg.settings.run.share_history,
    };
    let prepared = adapter
        .prepare_session(acc, &secret, &session_dir, &opts)
        .await?;
    if acc.provider == ProviderId::Claude && !opts.share_history {
        auth_switch_claude::session::prepare_private_history(&base_dir, &session_dir)?;
    }
    let exit = SessionManager::spawn_prepared(&prepared, &args)?;
    if acc.provider == ProviderId::Claude {
        let captured =
            ClaudeAdapter::capture_from_dir(&session_dir, &session_dir.join(".claude.json"))?
                .ok_or_else(|| {
                    CoreError::Provider("Claude session finished without credentials".into())
                })?;
        if captured.summary.id != acc.id
            || acc.id.starts_with("claude:rt-")
            || acc.id.starts_with("claude:hash-")
        {
            return Err(CoreError::Provider(
                "cannot identify Claude session credentials after run".into(),
            ));
        }
        ctx.store.update(|registry| {
            let mut current = CredentialSessions::load(ctx.vault.as_ref(), &acc.id)?;
            current.replace_if_unchanged(&selected.id, &secret, captured.secret)?;
            current.save(ctx.vault.as_ref(), &acc.id, acc.provider)?;
            if let Some(summary) = registry.accounts.iter_mut().find(|a| a.id == acc.id) {
                summary.access_token_expires_at =
                    current.selected().and_then(|s| s.access_token_expires_at);
            }
            Ok(())
        })?;
        maybe_auto_backup(ctx).await;
        if !opts.share_history {
            auth_switch_claude::session::save_private_history(&base_dir, &session_dir)?;
        }
    }
    Ok(exit)
}

fn cmd_map(
    ctx: &AppContext,
    provider_filter: Option<ProviderId>,
    selector: Option<String>,
    dir: Option<PathBuf>,
) -> Result<i32> {
    let reg = ctx.store.load()?;
    let Some(sel) = selector else {
        if reg.directory_mappings.is_empty() {
            println!("No directory mappings.");
        } else {
            for (d, id) in &reg.directory_mappings {
                println!("{d} -> {id}");
            }
        }
        return Ok(0);
    };
    let acc = reg.resolve_selector(&sel, provider_filter)?.clone();
    let target_dir = dir.unwrap_or(std::env::current_dir()?);
    let key = SessionManager::normalize_dir_key(&target_dir);
    ctx.store.update(|r| {
        r.directory_mappings.insert(key.clone(), acc.id.clone());
        Ok(())
    })?;
    println!("Mapped {key} -> {}", acc.id);
    Ok(0)
}

fn cmd_unmap(ctx: &AppContext, dir: Option<PathBuf>) -> Result<i32> {
    let target_dir = dir.unwrap_or(std::env::current_dir()?);
    let key = SessionManager::normalize_dir_key(&target_dir);
    ctx.store.update(|r| {
        r.directory_mappings.remove(&key);
        Ok(())
    })?;
    println!("Unmapped {key}");
    Ok(0)
}

fn cmd_alias(
    ctx: &AppContext,
    provider_filter: Option<ProviderId>,
    action: AliasCmd,
) -> Result<i32> {
    ctx.store.update(|reg| match &action {
        AliasCmd::Set { selector, alias } => {
            let id = reg.resolve_selector(selector, provider_filter)?.id.clone();
            if let Some(a) = reg.accounts.iter_mut().find(|a| a.id == id) {
                a.alias = Some(alias.clone());
            }
            println!("Set alias '{alias}' for {id}");
            Ok(())
        }
        AliasCmd::Clear { selector } => {
            let id = reg.resolve_selector(selector, provider_filter)?.id.clone();
            if let Some(a) = reg.accounts.iter_mut().find(|a| a.id == id) {
                a.alias = None;
            }
            println!("Cleared alias for {id}");
            Ok(())
        }
    })?;
    Ok(0)
}

fn cmd_priority(
    ctx: &AppContext,
    provider_filter: Option<ProviderId>,
    selector: &str,
    tier: Option<u32>,
) -> Result<i32> {
    ctx.store.update(|reg| {
        let id = reg.resolve_selector(selector, provider_filter)?.id.clone();
        if let Some(a) = reg.accounts.iter_mut().find(|a| a.id == id) {
            a.priority = tier;
        }
        Ok(())
    })?;
    Ok(0)
}

fn cmd_threshold(
    ctx: &AppContext,
    provider_filter: Option<ProviderId>,
    selector: &str,
    pct: Option<f64>,
) -> Result<i32> {
    if let Some(v) = pct {
        if !(40.0..=99.9).contains(&v) {
            return Err(CoreError::InvalidArgument(
                "threshold must be between 40.0 and 99.9".into(),
            ));
        }
    }
    ctx.store.update(|reg| {
        let id = reg.resolve_selector(selector, provider_filter)?.id.clone();
        if let Some(a) = reg.accounts.iter_mut().find(|a| a.id == id) {
            a.threshold_override = pct;
        }
        Ok(())
    })?;
    Ok(0)
}

fn cmd_set_disabled(
    ctx: &AppContext,
    provider_filter: Option<ProviderId>,
    selector: &str,
    disabled: bool,
) -> Result<i32> {
    ctx.store.update(|reg| {
        let id = reg.resolve_selector(selector, provider_filter)?.id.clone();
        if let Some(a) = reg.accounts.iter_mut().find(|a| a.id == id) {
            a.disabled = disabled;
        }
        Ok(())
    })?;
    Ok(0)
}

async fn cmd_reset(
    ctx: &AppContext,
    provider_filter: Option<ProviderId>,
    selector: &str,
    credit_id: Option<&str>,
    json_mode: bool,
) -> Result<i32> {
    let reg = ctx.store.load()?;
    let acc = reg.resolve_selector(selector, provider_filter)?.clone();
    let secret = selected_secret(ctx.vault.as_ref(), &acc.id)?
        .ok_or_else(|| CoreError::Vault(format!("missing secret for {}", acc.id)))?;
    let adapter = ctx
        .adapters
        .get(&acc.provider)
        .ok_or_else(|| CoreError::Unsupported(acc.provider.to_string()))?;

    let res = adapter
        .redeem_reset_credit(&acc, &secret, credit_id)
        .await?;
    if json_mode {
        print_json(&JsonResetDoc {
            schema_version: JSON_SCHEMA_VERSION,
            account_id: acc.id,
            result: res,
        });
    } else {
        println!("{} ({})", res.message, res.credit_id);
    }
    Ok(0)
}

fn cmd_export(
    ctx: &AppContext,
    provider_filter: Option<ProviderId>,
    path: &PathBuf,
    cpa: bool,
    raw: bool,
    i_understand_plaintext: bool,
    passphrase_env: Option<&str>,
) -> Result<i32> {
    let reg = ctx.store.load()?;
    let accounts = reg.accounts_for(provider_filter);

    if cpa {
        std::fs::create_dir_all(path)?;
        let mut count = 0usize;
        for acc in accounts {
            if acc.provider != ProviderId::Codex {
                continue;
            }
            if let Some(sec) = selected_secret(ctx.vault.as_ref(), &acc.id)? {
                let name = acc
                    .alias
                    .as_deref()
                    .or(acc.email.as_deref())
                    .unwrap_or(&acc.id)
                    .replace([':', '/', '\\'], "_");
                export_cpa_file(&path.join(format!("{name}.json")), &sec.payload)?;
                count += 1;
            }
        }
        println!("Exported {count} Codex CPA file(s) to {}", path.display());
        return Ok(0);
    }

    let payload = build_portable_bundle(&reg, ctx.vault.as_ref(), provider_filter)?;

    if raw {
        if !i_understand_plaintext {
            return Err(CoreError::InvalidArgument(
                "raw plaintext export requires --i-understand-plaintext".into(),
            ));
        }
        let json = serde_json::to_string_pretty(&payload)?;
        write_private_file(path, json.as_bytes())?;
        println!("Exported plaintext JSON to {}", path.display());
        return Ok(0);
    }

    let pass = resolve_passphrase(passphrase_env, true)?;
    export_bundle(path, &payload, &pass)?;
    println!(
        "Exported {} account(s) into encrypted bundle {}",
        payload.accounts.len(),
        path.display()
    );
    Ok(0)
}

async fn cmd_import(
    ctx: &AppContext,
    path: &Path,
    from: Option<LegacySource>,
    cpa: bool,
    alias: Option<String>,
    passphrase_env: Option<&str>,
) -> Result<i32> {
    if let Some(src) = from {
        let caps = match src {
            LegacySource::ClaudeSwap => import_from_claude_swap(path)?,
            LegacySource::CodexAuth => import_from_codex_auth(path, &ctx.defs)?,
            LegacySource::AgyAuth => import_from_agy_auth(path, &ctx.defs)?,
        };
        let n = caps.len();
        for cap in caps {
            ctx.store.update(|r| {
                let summary = save_captured_session(ctx.vault.as_ref(), cap.summary, cap.secret)?;
                r.upsert_account(summary);
                Ok(())
            })?;
        }
        println!("Migrated {n} account(s).");
        if n > 0 {
            maybe_auto_backup(ctx).await;
        }
        return Ok(0);
    }

    if cpa {
        let mut cap = import_cpa_file(path, &ctx.defs)?;
        if let Some(al) = alias {
            cap.summary.alias = Some(al);
        }
        let id = cap.summary.id.clone();
        ctx.store.update(|r| {
            let summary = save_captured_session(ctx.vault.as_ref(), cap.summary, cap.secret)?;
            r.upsert_account(summary);
            Ok(())
        })?;
        println!("Imported CPA account: {id}");
        maybe_auto_backup(ctx).await;
        return Ok(0);
    }

    if path.is_dir() || path.extension().and_then(|e| e.to_str()) == Some("json") {
        let caps = import_auth_folder(path, &ctx.defs)?;
        let n = caps.len();
        for mut cap in caps {
            if n == 1 {
                if let Some(ref al) = alias {
                    cap.summary.alias = Some(al.clone());
                }
            }
            ctx.store.update(|r| {
                let summary = save_captured_session(ctx.vault.as_ref(), cap.summary, cap.secret)?;
                r.upsert_account(summary);
                Ok(())
            })?;
        }
        println!("Imported {n} Codex auth file(s).");
        if n > 0 {
            maybe_auto_backup(ctx).await;
        }
        return Ok(0);
    }

    let pass = resolve_passphrase(passphrase_env, false)?;
    let bundle = import_bundle(path, &pass)?;
    let n = apply_portable_bundle(ctx, bundle)?;
    println!("Imported {n} account(s) from encrypted bundle.");
    if n > 0 {
        maybe_auto_backup(ctx).await;
    }
    Ok(0)
}

fn build_portable_bundle(
    reg: &Registry,
    vault: &dyn SecretVault,
    provider_filter: Option<ProviderId>,
) -> Result<PortableBundlePayload> {
    let mut entries = Vec::new();
    for acc in reg.accounts_for(provider_filter) {
        if let Some(sec) = vault.get_secret(&acc.id)? {
            entries.push(ExportedAccountEntry::from_vault_secret(acc.clone(), sec)?);
        }
    }
    Ok(PortableBundlePayload {
        exported_at: Utc::now().timestamp(),
        accounts: entries,
    })
}

fn apply_portable_bundle(ctx: &AppContext, bundle: PortableBundlePayload) -> Result<usize> {
    let n = bundle.accounts.len();
    for entry in bundle.accounts {
        let incoming = match entry.credential_sessions {
            Some(sessions) => sessions,
            None => CredentialSessions::decode(entry.secret)?,
        };
        ctx.store.update(|r| {
            let mut summary = entry.summary;
            let id = &summary.id;
            let mut local = CredentialSessions::load(ctx.vault.as_ref(), id)?;
            local.merge(incoming);
            local.save(ctx.vault.as_ref(), id, summary.provider)?;
            summary.access_token_expires_at = local
                .selected()
                .and_then(|selected| selected.access_token_expires_at);
            r.upsert_account(summary);
            Ok(())
        })?;
    }
    Ok(n)
}

#[allow(clippy::too_many_arguments)]
async fn upload_accounts_individually(
    store: &RegistryStore,
    accounts: &[&AccountSummary],
    vault: &dyn SecretVault,
    http: &reqwest::Client,
    url: &str,
    pin: &str,
    passphrase: &str,
    force: bool,
) -> Result<usize> {
    let mut pairs = Vec::with_capacity(accounts.len());
    for acc in accounts {
        if let Some(secret) = vault.get_secret(&acc.id)? {
            pairs.push(((*acc).clone(), secret));
        }
    }
    let settings = store.load()?.settings.backup;
    let mut destinations = vec![(url.to_owned(), pin.to_owned())];
    if settings.url.as_deref() == Some(url) {
        if let Some(mirror) = settings.mirror_url {
            destinations.push((mirror, mirror_pin(vault)?));
        }
    }
    auth_switch_core::backup::upload_versioned_accounts(
        http,
        store.config_dir(),
        &destinations,
        passphrase,
        &pairs,
        force,
    )
    .await
}

pub(crate) async fn upload_configured_backup(
    store: &RegistryStore,
    vault: &dyn SecretVault,
    http: &reqwest::Client,
) -> Result<usize> {
    let reg = store.load()?;
    let url = reg.settings.backup.url.as_deref().ok_or_else(|| {
        CoreError::InvalidArgument("backup URL is not configured (run `asw backup init`)".into())
    })?;
    let creds = get_backup_credentials(vault)?.ok_or_else(|| {
        CoreError::InvalidArgument(
            "backup credentials are not stored (run `asw backup init`)".into(),
        )
    })?;
    let accounts = reg.accounts_for(None);
    upload_accounts_individually(
        store,
        &accounts,
        vault,
        http,
        url,
        &creds.pin,
        &creds.passphrase,
        false,
    )
    .await
}

pub(crate) async fn maybe_auto_backup_with(
    store: &RegistryStore,
    vault: &dyn SecretVault,
    http: &reqwest::Client,
) {
    if let Some(Err(err)) = maybe_auto_backup_result(store, vault, http).await {
        eprintln!("Warning: auto-backup failed: {err}");
    }
}

pub(crate) async fn maybe_auto_backup_result(
    store: &RegistryStore,
    vault: &dyn SecretVault,
    http: &reqwest::Client,
) -> Option<Result<usize>> {
    let reg = match store.load() {
        Ok(reg) => reg,
        Err(err) => return Some(Err(err)),
    };
    if !reg.settings.backup.auto_upload || reg.settings.backup.url.is_none() {
        return None;
    }
    match get_backup_credentials(vault) {
        Ok(Some(_)) => Some(upload_configured_backup(store, vault, http).await),
        Ok(None) => None,
        Err(err) => Some(Err(err)),
    }
}

async fn maybe_auto_backup(ctx: &AppContext) {
    maybe_auto_backup_with(&ctx.store, ctx.vault.as_ref(), &ctx.http).await;
}

#[allow(clippy::too_many_arguments)]
async fn cmd_backup(
    ctx: &AppContext,
    provider_filter: Option<ProviderId>,
    action: Option<BackupCmd>,
    selector: Option<&str>,
    quiet: bool,
    url_override: Option<&str>,
    pin_override: Option<&str>,
    pin_env: Option<&str>,
    passphrase_override: Option<&str>,
    passphrase_env: Option<&str>,
    json_mode: bool,
) -> Result<i32> {
    match action {
        Some(BackupCmd::Mirror { url, pin_env }) => {
            let url = validate_backup_url(&url)?.to_string();
            let settings = ctx.store.load()?.settings.backup;
            let primary = settings.url.ok_or_else(|| {
                CoreError::InvalidArgument(
                    "configure a primary endpoint with backup init first".into(),
                )
            })?;
            if url.trim_end_matches('/') == primary.trim_end_matches('/') {
                return Err(CoreError::InvalidArgument(
                    "mirror must use a different endpoint".into(),
                ));
            }
            let pin = resolve_secret_input(pin_env.as_deref(), "Mirror upload PIN: ", false)?;
            list_remote_accounts(&ctx.http, &url, &pin).await?;
            ctx.vault.set_secret(
                MIRROR_PIN_KEY,
                &auth_switch_core::provider::SecretBlob {
                    provider: ProviderId::Claude,
                    payload: serde_json::Value::String(pin),
                },
            )?;
            ctx.store.update(|registry| {
                registry.settings.backup.mirror_url = Some(url);
                Ok(())
            })?;
            let count = upload_configured_backup(&ctx.store, ctx.vault.as_ref(), &ctx.http).await?;
            println!("Configured mirror for {count} account(s).");
            Ok(0)
        }
        Some(BackupCmd::History { selector, source }) => {
            show_backup_history(ctx, &selector, provider_filter, source).await?;
            Ok(0)
        }
        Some(BackupCmd::Download {
            selector,
            version,
            source,
            out,
            passphrase_env,
        }) => {
            let (id, bytes) =
                read_backup_version(ctx, &selector, provider_filter, &version, source, None)
                    .await?;
            let passphrase = version_passphrase(ctx, None, passphrase_env.as_deref())?;
            let bundle = decrypt_account_version(&id, &bytes, &passphrase)?;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&out)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            println!("Saved encrypted backup to {}", out.display());
            for entry in bundle.accounts {
                let sessions = match entry.credential_sessions {
                    Some(sessions) => sessions,
                    None => CredentialSessions::decode(entry.secret)?,
                };
                for session in sessions.sessions() {
                    let expiry = session
                        .access_token_expires_at
                        .and_then(|value| chrono::DateTime::from_timestamp(value, 0))
                        .map(|value| value.to_rfc3339());
                    println!(
                        "{} access token expiry {}",
                        entry.summary.id,
                        expiry.as_deref().unwrap_or("unknown")
                    );
                }
            }
            Ok(0)
        }
        Some(BackupCmd::Init {
            url,
            pin,
            pin_env,
            passphrase,
            passphrase_env,
            auto_upload,
            no_upload,
        }) => {
            let resolved_url = match url {
                Some(u) => validate_backup_url(&u)?.to_string(),
                None => {
                    let raw = prompt_line("Backup endpoint URL: ")?;
                    validate_backup_url(&raw)?.to_string()
                }
            };
            let resolved_pin = match pin {
                Some(p) => p,
                None => resolve_secret_input(pin_env.as_deref(), "Upload PIN: ", false)?,
            };
            let resolved_passphrase = match (passphrase, passphrase_env) {
                (Some(p), _) => p,
                (None, Some(var)) => resolve_passphrase(Some(&var), false)?,
                (None, None) => {
                    let raw = resolve_secret_input(
                        None,
                        "Encryption passphrase (Enter to reuse PIN): ",
                        false,
                    )?;
                    if raw.is_empty() {
                        resolved_pin.clone()
                    } else {
                        let confirm = resolve_secret_input(None, "Confirm passphrase: ", false)?;
                        if raw != confirm {
                            return Err(CoreError::InvalidArgument(
                                "passphrases do not match".into(),
                            ));
                        }
                        raw
                    }
                }
            };
            set_backup_credentials(
                ctx.vault.as_ref(),
                &BackupCredentials {
                    pin: resolved_pin,
                    passphrase: resolved_passphrase,
                },
            )?;
            ctx.store.update(|r| {
                r.settings.backup.url = Some(resolved_url.clone());
                r.settings.backup.auto_upload = auto_upload;
                Ok(())
            })?;
            println!(
                "Configured online backup -> {resolved_url} (auto-upload: {})",
                if auto_upload { "enabled" } else { "disabled" }
            );
            if ctx.store.load()?.accounts.is_empty() {
                let captured = capture_active_accounts(ctx, None, None, false).await?;
                if captured == 0 {
                    println!(
                        "No active logins found yet; run `asw add` or `asw login` when ready."
                    );
                }
            }
            if !no_upload {
                let reg = ctx.store.load()?;
                if !reg.accounts.is_empty() {
                    let count =
                        upload_configured_backup(&ctx.store, ctx.vault.as_ref(), &ctx.http).await?;
                    println!("Uploaded encrypted backup ({count} account(s)) to {resolved_url}");
                }
            }
            Ok(0)
        }
        Some(BackupCmd::List { url, pin, pin_env }) => {
            let (url, pin) = resolve_url_and_pin(
                ctx,
                url.as_deref(),
                pin.as_deref(),
                pin_env.as_deref(),
                true,
            )?;
            let mut remotes = list_remote_accounts(&ctx.http, &url, &pin).await?;
            if let Some(pid) = provider_filter {
                let want = pid.to_string();
                remotes.retain(|r| r.provider.as_deref() == Some(want.as_str()));
            }
            if json_mode {
                print_json(&serde_json::json!({
                    "schema_version": JSON_SCHEMA_VERSION,
                    "accounts": remotes,
                }));
                return Ok(0);
            }
            if remotes.is_empty() {
                println!("No account backups found on {url}");
                return Ok(0);
            }
            println!(
                "{:<12} {:<26} {:<16} {:<28} Size",
                "Provider", "Account ID", "Alias", "Email"
            );
            println!("{}", "-".repeat(92));
            for r in remotes {
                println!(
                    "{:<12} {:<26} {:<16} {:<28} {}",
                    r.provider.as_deref().unwrap_or("-"),
                    truncate(&r.id, 25),
                    truncate(r.alias.as_deref().unwrap_or("-"), 15),
                    truncate(r.email.as_deref().unwrap_or("-"), 27),
                    r.size
                        .map(|s| format!("{s} B"))
                        .unwrap_or_else(|| "-".into())
                );
            }
            Ok(0)
        }
        Some(BackupCmd::Delete {
            selector,
            purge_history,
            url,
            pin,
            pin_env,
        }) => {
            let (url, pin) = resolve_url_and_pin(
                ctx,
                url.as_deref(),
                pin.as_deref(),
                pin_env.as_deref(),
                true,
            )?;
            let remotes = list_remote_accounts(&ctx.http, &url, &pin).await?;
            let id = match resolve_remote_selector(&remotes, &selector, provider_filter) {
                Ok(target) => target.id.clone(),
                Err(_) if purge_history => local_version_account(ctx, &selector, provider_filter)?,
                Err(err) => return Err(err),
            };
            if purge_history {
                use auth_switch_core::{
                    backup::delete_account_backup_versions,
                    backup_archive::{BackupUploadQueue, LocalBackupArchive},
                };
                let settings = ctx.store.load()?.settings.backup;
                if settings.url.as_deref() != Some(url.as_str()) {
                    return Err(CoreError::InvalidArgument(
                        "purge history requires the configured primary endpoint".into(),
                    ));
                }
                let mirror = settings
                    .mirror_url
                    .map(|endpoint| mirror_pin(ctx.vault.as_ref()).map(|pin| (endpoint, pin)))
                    .transpose()?;
                let queue =
                    BackupUploadQueue::new(ctx.store.config_dir().join("backup-uploads.json"));
                queue.purge_account(&id)?;
                delete_remote_account(&ctx.http, &url, &pin, &id).await?;
                delete_account_backup_versions(&ctx.http, &url, &pin, &id).await?;
                if let Some((mirror, pin)) = mirror {
                    delete_remote_account(&ctx.http, &mirror, &pin, &id).await?;
                    delete_account_backup_versions(&ctx.http, &mirror, &pin, &id).await?;
                }
                LocalBackupArchive::new(ctx.store.config_dir().join("backup-history"))?
                    .purge(&id)?;
                println!("Purged archived backups for {id}");
            } else {
                delete_remote_account(&ctx.http, &url, &pin, &id).await?;
                println!("Deleted latest remote backup for {id}");
            }
            Ok(0)
        }
        Some(BackupCmd::Status) => {
            let reg = ctx.store.load()?;
            let has_creds = get_backup_credentials(ctx.vault.as_ref())?.is_some();
            println!(
                "URL: {}\nAuto-upload: {}\nCredentials stored: {}",
                reg.settings.backup.url.as_deref().unwrap_or("<not set>"),
                reg.settings.backup.auto_upload,
                has_creds
            );
            let archive = ctx.store.config_dir().join("backup-history");
            let queue = auth_switch_core::backup_archive::BackupUploadQueue::new(
                ctx.store.config_dir().join("backup-uploads.json"),
            );
            let pending = queue.pending()?;
            println!(
                "Local history: {} ({})",
                archive.display(),
                if archive.is_dir() { "present" } else { "empty" }
            );
            for (label, endpoint) in [
                ("Primary", reg.settings.backup.url.as_deref()),
                ("Mirror", reg.settings.backup.mirror_url.as_deref()),
            ] {
                if let Some(endpoint) = endpoint {
                    let uploads = pending
                        .iter()
                        .filter(|upload| upload.endpoint == endpoint)
                        .count();
                    println!("{label}: {endpoint} ({uploads} pending)");
                } else {
                    println!("{label}: <not set>");
                }
            }
            Ok(0)
        }
        Some(BackupCmd::Disable { clear_credentials }) => {
            ctx.store.update(|r| {
                r.settings.backup.auto_upload = false;
                Ok(())
            })?;
            if clear_credentials {
                delete_backup_credentials(ctx.vault.as_ref())?;
                ctx.vault.delete_secret(MIRROR_PIN_KEY)?;
            }
            println!("Disabled automatic online backup.");
            Ok(0)
        }
        None => {
            let (url, pin, passphrase) = resolve_backup_params(
                ctx,
                url_override,
                pin_override,
                pin_env,
                passphrase_override,
                passphrase_env,
                false,
            )?;
            let reg = ctx.store.load()?;
            let selected: Vec<&AccountSummary> = if let Some(sel) = selector {
                vec![reg.resolve_selector(sel, provider_filter)?]
            } else {
                reg.accounts_for(provider_filter)
            };
            let count = upload_accounts_individually(
                &ctx.store,
                &selected,
                ctx.vault.as_ref(),
                &ctx.http,
                &url,
                &pin,
                &passphrase,
                true,
            )
            .await?;
            if !quiet {
                println!("Uploaded encrypted backup ({count} account(s)) to {url}");
            }
            Ok(0)
        }
    }
}

fn resolve_url_and_pin(
    ctx: &AppContext,
    url_override: Option<&str>,
    pin_override: Option<&str>,
    pin_env: Option<&str>,
    prompt_url_if_missing: bool,
) -> Result<(String, String)> {
    let reg = ctx.store.load()?;
    let url = match url_override.or(reg.settings.backup.url.as_deref()) {
        Some(u) => validate_backup_url(u)?.to_string(),
        None if prompt_url_if_missing => {
            let raw = prompt_line("Backup endpoint URL: ")?;
            validate_backup_url(&raw)?.to_string()
        }
        None => {
            return Err(CoreError::InvalidArgument(
                "backup URL not configured; run `asw backup init` or pass --url".into(),
            ));
        }
    };
    let stored = get_backup_credentials(ctx.vault.as_ref())?;
    let pin = match (pin_override, pin_env) {
        (Some(p), _) => p.to_string(),
        (None, Some(var)) => resolve_secret_input(Some(var), "Upload PIN: ", false)?,
        (None, None) => match stored.as_ref() {
            Some(c) => c.pin.clone(),
            None => resolve_secret_input(None, "Upload PIN: ", false)?,
        },
    };
    Ok((url, pin))
}

fn resolve_backup_params(
    ctx: &AppContext,
    url_override: Option<&str>,
    pin_override: Option<&str>,
    pin_env: Option<&str>,
    passphrase_override: Option<&str>,
    passphrase_env: Option<&str>,
    prompt_url_if_missing: bool,
) -> Result<(String, String, String)> {
    let (url, pin) = resolve_url_and_pin(
        ctx,
        url_override,
        pin_override,
        pin_env,
        prompt_url_if_missing,
    )?;
    let stored = get_backup_credentials(ctx.vault.as_ref())?;
    let passphrase = match (passphrase_override, passphrase_env) {
        (Some(p), _) => p.to_string(),
        (None, Some(var)) => resolve_passphrase(Some(var), false)?,
        (None, None) => match stored {
            Some(c) => c.passphrase,
            None => {
                let raw = resolve_secret_input(
                    None,
                    "Encryption passphrase (Enter if same as PIN): ",
                    false,
                )?;
                if raw.is_empty() {
                    pin.clone()
                } else {
                    raw
                }
            }
        },
    };
    Ok((url, pin, passphrase))
}

fn resolve_remote_selector<'a>(
    remotes: &'a [RemoteAccountBackup],
    selector: &str,
    provider_filter: Option<ProviderId>,
) -> Result<&'a RemoteAccountBackup> {
    let provider_str = provider_filter.map(|p| p.to_string());
    let pool: Vec<&RemoteAccountBackup> = remotes
        .iter()
        .filter(|r| {
            provider_str
                .as_deref()
                .is_none_or(|p| r.provider.as_deref() == Some(p))
        })
        .collect();

    let exact: Vec<&RemoteAccountBackup> = pool
        .iter()
        .copied()
        .filter(|r| {
            r.id == selector
                || r.alias.as_deref() == Some(selector)
                || r.email.as_deref() == Some(selector)
        })
        .collect();
    if exact.len() == 1 {
        return Ok(exact[0]);
    }
    if exact.len() > 1 {
        return Err(CoreError::AmbiguousSelector(selector.to_string()));
    }

    let q_lower = selector.to_ascii_lowercase();
    let partial: Vec<&RemoteAccountBackup> = pool
        .into_iter()
        .filter(|r| {
            r.alias
                .as_deref()
                .is_some_and(|a| a.to_ascii_lowercase().contains(&q_lower))
                || r.email
                    .as_deref()
                    .is_some_and(|e| e.to_ascii_lowercase().contains(&q_lower))
                || r.id.to_ascii_lowercase().contains(&q_lower)
        })
        .collect();
    match partial.len() {
        1 => Ok(partial[0]),
        0 => Err(CoreError::AccountNotFound(selector.to_string())),
        _ => Err(CoreError::AmbiguousSelector(selector.to_string())),
    }
}

fn version_passphrase(
    ctx: &AppContext,
    explicit: Option<String>,
    env: Option<&str>,
) -> Result<String> {
    if let Some(passphrase) = explicit {
        return Ok(passphrase);
    }
    if let Some(env) = env {
        return resolve_passphrase(Some(env), false);
    }
    if let Some(credentials) = get_backup_credentials(ctx.vault.as_ref())? {
        return Ok(credentials.passphrase);
    }
    resolve_passphrase(None, false)
}

fn mirror_pin(vault: &dyn SecretVault) -> Result<String> {
    vault
        .get_secret(MIRROR_PIN_KEY)?
        .and_then(|entry| entry.payload.as_str().map(str::to_owned))
        .ok_or_else(|| CoreError::InvalidArgument("mirror PIN is not configured".into()))
}

fn version_endpoint(ctx: &AppContext, source: BackupSource) -> Result<(String, String)> {
    match source {
        BackupSource::Primary => resolve_url_and_pin(ctx, None, None, None, false),
        BackupSource::Mirror => {
            let url = ctx
                .store
                .load()?
                .settings
                .backup
                .mirror_url
                .ok_or_else(|| {
                    CoreError::InvalidArgument("backup mirror is not configured".into())
                })?;
            Ok((url, mirror_pin(ctx.vault.as_ref())?))
        }
        BackupSource::Local => unreachable!("local archive has no endpoint"),
    }
}

fn local_version_account(
    ctx: &AppContext,
    selector: &str,
    provider: Option<ProviderId>,
) -> Result<String> {
    if let Ok(account) = ctx.store.load()?.resolve_selector(selector, provider) {
        return Ok(account.id.clone());
    }
    if let Some((prefix, id)) = selector.split_once(':') {
        if !id.is_empty() && provider.is_none_or(|provider| provider.to_string() == prefix) {
            return Ok(selector.to_owned());
        }
    }
    Err(CoreError::InvalidArgument(
        "local history requires a registered account or its full account ID".into(),
    ))
}

async fn show_backup_history(
    ctx: &AppContext,
    selector: &str,
    provider: Option<ProviderId>,
    source: BackupSource,
) -> Result<()> {
    use auth_switch_core::{
        backup::list_account_backup_versions, backup_archive::LocalBackupArchive,
    };
    if matches!(source, BackupSource::Local) {
        let id = local_version_account(ctx, selector, provider)?;
        print_json(
            &LocalBackupArchive::new(ctx.store.config_dir().join("backup-history"))?.list(&id)?,
        );
    } else {
        let (url, pin) = version_endpoint(ctx, source)?;
        let accounts = list_remote_accounts(&ctx.http, &url, &pin).await?;
        let id = resolve_version_account(ctx, &accounts, selector, provider)?;
        print_json(&list_account_backup_versions(&ctx.http, &url, &pin, &id).await?);
    }
    Ok(())
}

async fn read_backup_version(
    ctx: &AppContext,
    selector: &str,
    provider: Option<ProviderId>,
    version: &str,
    source: BackupSource,
    endpoint: Option<(String, String)>,
) -> Result<(String, Vec<u8>)> {
    use auth_switch_core::{
        backup::download_account_backup_version, backup_archive::LocalBackupArchive,
    };
    if matches!(source, BackupSource::Local) {
        let id = local_version_account(ctx, selector, provider)?;
        let bytes = LocalBackupArchive::new(ctx.store.config_dir().join("backup-history"))?
            .read(&id, version)?;
        return Ok((id, bytes));
    }
    let (url, pin) = match endpoint {
        Some(endpoint) => endpoint,
        None => version_endpoint(ctx, source)?,
    };
    let accounts = list_remote_accounts(&ctx.http, &url, &pin).await?;
    let id = resolve_version_account(ctx, &accounts, selector, provider)?;
    let bytes = download_account_backup_version(&ctx.http, &url, &pin, &id, version).await?;
    Ok((id, bytes))
}

fn decrypt_account_version(
    id: &str,
    bytes: &[u8],
    passphrase: &str,
) -> Result<PortableBundlePayload> {
    let raw = std::str::from_utf8(bytes)
        .map_err(|_| CoreError::InvalidArgument("backup bundle is not UTF-8".into()))?;
    let bundle = decrypt_bundle_bytes(raw, passphrase)?;
    if bundle.accounts.len() != 1 || bundle.accounts[0].summary.id != id {
        return Err(CoreError::InvalidArgument(
            "backup version belongs to a different account".into(),
        ));
    }
    Ok(bundle)
}

fn resolve_version_account(
    ctx: &AppContext,
    accounts: &[RemoteAccountBackup],
    selector: &str,
    provider: Option<ProviderId>,
) -> Result<String> {
    match resolve_remote_selector(accounts, selector, provider) {
        Ok(account) => Ok(account.id.clone()),
        Err(error) => local_version_account(ctx, selector, provider).map_err(|_| error),
    }
}

#[allow(clippy::too_many_arguments)]
async fn cmd_restore(
    ctx: &AppContext,
    provider_filter: Option<ProviderId>,
    selector: Option<&str>,
    url_override: Option<&str>,
    pin_override: Option<&str>,
    pin_env: Option<&str>,
    passphrase_override: Option<&str>,
    passphrase_env: Option<&str>,
    no_save: bool,
) -> Result<i32> {
    let (url, pin, passphrase) = resolve_backup_params(
        ctx,
        url_override,
        pin_override,
        pin_env,
        passphrase_override,
        passphrase_env,
        true,
    )?;

    let mut total_restored = 0usize;
    match list_remote_accounts(&ctx.http, &url, &pin).await {
        Ok(remotes) => {
            let targets: Vec<&RemoteAccountBackup> = if let Some(sel) = selector {
                vec![resolve_remote_selector(&remotes, sel, provider_filter)?]
            } else if let Some(pid) = provider_filter {
                let want = pid.to_string();
                remotes
                    .iter()
                    .filter(|r| r.provider.as_deref() == Some(want.as_str()))
                    .collect()
            } else {
                remotes.iter().collect()
            };

            for target in targets {
                let raw = download_account_backup(&ctx.http, &url, &pin, &target.id).await?;
                let bundle = decrypt_bundle_bytes(&raw, &passphrase)?;
                total_restored += apply_portable_bundle(ctx, bundle)?;
            }
        }
        Err(err) if selector.is_none() && err.to_string().contains("404") => {
            let raw = download_backup(&ctx.http, &url, &pin).await?;
            let bundle = decrypt_bundle_bytes(&raw, &passphrase)?;
            total_restored = apply_portable_bundle(ctx, bundle)?;
        }
        Err(err) => return Err(err),
    }

    if !no_save {
        set_backup_credentials(ctx.vault.as_ref(), &BackupCredentials { pin, passphrase })?;
        ctx.store.update(|r| {
            r.settings.backup.url = Some(url.clone());
            r.settings.backup.auto_upload = true;
            Ok(())
        })?;
    }
    println!("Restored {total_restored} account(s) from online backup.");
    Ok(0)
}

#[allow(clippy::too_many_arguments)]
async fn cmd_handoff(
    ctx: &AppContext,
    provider_filter: Option<ProviderId>,
    selector: Option<&str>,
    url_override: Option<&str>,
    pin_override: Option<&str>,
    pin_env: Option<&str>,
    passphrase_override: Option<&str>,
    passphrase_env: Option<&str>,
    keep_live: bool,
    yes: bool,
) -> Result<i32> {
    let (url, pin, passphrase) = resolve_backup_params(
        ctx,
        url_override,
        pin_override,
        pin_env,
        passphrase_override,
        passphrase_env,
        true,
    )?;

    if selector.is_none() && ctx.store.load()?.accounts.is_empty() {
        let _ = capture_active_accounts(ctx, provider_filter, None, false).await?;
    }
    let reg = ctx.store.load()?;
    let selected: Vec<AccountSummary> = if let Some(sel) = selector {
        vec![reg.resolve_selector(sel, provider_filter)?.clone()]
    } else {
        reg.accounts_for(provider_filter)
            .into_iter()
            .cloned()
            .collect()
    };
    if selected.is_empty() {
        return Err(CoreError::InvalidArgument(
            "no accounts registered or active to hand off".into(),
        ));
    }

    let count = selected.len();
    if !yes && io::stdin().is_terminal() {
        let scope = if keep_live {
            "asw accounts"
        } else {
            "asw accounts and active CLI credentials"
        };
        let answer = prompt_line(&format!(
            "Upload {count} account(s) to {url} and delete local {scope}? [y/N]: "
        ))?;
        if !matches!(answer.to_ascii_lowercase().as_str(), "y" | "yes") {
            println!("Aborted.");
            return Ok(1);
        }
    }

    // Upload per-account bundles before deleting anything locally.
    let refs: Vec<&AccountSummary> = selected.iter().collect();
    let uploaded = upload_accounts_individually(
        &ctx.store,
        &refs,
        ctx.vault.as_ref(),
        &ctx.http,
        &url,
        &pin,
        &passphrase,
        false,
    )
    .await?;
    if uploaded == 0 {
        return Err(CoreError::InvalidArgument(
            "no account secrets found to hand off".into(),
        ));
    }

    let ids: Vec<String> = selected.iter().map(|a| a.id.clone()).collect();
    let mut providers_to_clear = Vec::new();
    for acc in &selected {
        let sess_dir = ctx.sessions.session_dir_for(&acc.id);
        if sess_dir.exists() {
            let _ = std::fs::remove_dir_all(&sess_dir);
        }
        if reg.active.get(&acc.provider) == Some(&acc.id)
            && !providers_to_clear.contains(&acc.provider)
        {
            providers_to_clear.push(acc.provider);
        }
    }

    let full_wipe = selector.is_none() && provider_filter.is_none();
    ctx.store.update(|r| {
        for id in &ids {
            ctx.vault.delete_secret(id)?;
        }
        r.accounts.retain(|a| !ids.contains(&a.id));
        r.active.retain(|_, id| !ids.contains(id));
        r.previous_active.retain(|_, id| !ids.contains(id));
        r.directory_mappings.retain(|_, id| !ids.contains(id));
        if full_wipe {
            r.settings.backup.auto_upload = false;
        }
        Ok(())
    })?;
    if full_wipe {
        let _ = clean_cache_files(ctx.store.config_dir());
    }

    if !keep_live {
        if full_wipe {
            for adapter in ctx.adapters.values() {
                adapter.clear_active().await?;
            }
        } else {
            for pid in providers_to_clear {
                if let Some(adapter) = ctx.adapters.get(&pid) {
                    adapter.clear_active().await?;
                }
            }
        }
    }

    println!(
        "Backed up {uploaded} account(s) to {url} and cleared local credentials. Run `asw restore --url {url}` on your next device."
    );
    Ok(0)
}

#[allow(clippy::too_many_arguments)]
async fn cmd_decommission(
    ctx: &AppContext,
    url_override: Option<&str>,
    pin_override: Option<&str>,
    pin_env: Option<&str>,
    passphrase_override: Option<&str>,
    passphrase_env: Option<&str>,
    skip_backup: bool,
    keep_live: bool,
    keep_binary: bool,
    yes: bool,
) -> Result<i32> {
    let mut backup_params = None;
    if !skip_backup {
        backup_params = Some(resolve_backup_params(
            ctx,
            url_override,
            pin_override,
            pin_env,
            passphrase_override,
            passphrase_env,
            true,
        )?);
        if ctx.store.load()?.accounts.is_empty() {
            let _ = capture_active_accounts(ctx, None, None, false).await?;
        }
    }

    let reg = ctx.store.load()?;
    let accounts = reg.accounts_for(None);
    if !skip_backup && accounts.is_empty() {
        return Err(CoreError::InvalidArgument(
            "no accounts registered or active to back up (pass --skip-backup to wipe anyway)"
                .into(),
        ));
    }

    if !yes && io::stdin().is_terminal() {
        let prompt = if let Some((ref url, _, _)) = backup_params {
            format!(
                "Upload {} account(s) to {url} and permanently remove local credentials, backup history, config, and auth-switch? Cloud history is retained. [y/N]: ",
                accounts.len()
            )
        } else {
            "Permanently remove local credentials, backup history, config, and auth-switch without uploading? Cloud history is retained. [y/N]: "
                .to_string()
        };
        let answer = prompt_line(&prompt)?;
        if !matches!(answer.to_ascii_lowercase().as_str(), "y" | "yes") {
            println!("Aborted.");
            return Ok(1);
        }
    }

    if let Some((url, pin, passphrase)) = backup_params {
        let uploaded = upload_accounts_individually(
            &ctx.store,
            &accounts,
            ctx.vault.as_ref(),
            &ctx.http,
            &url,
            &pin,
            &passphrase,
            false,
        )
        .await?;
        if uploaded == 0 {
            return Err(CoreError::InvalidArgument(
                "no account secrets found to back up".into(),
            ));
        }
        println!("Backed up {uploaded} account(s) to {url}.");
    }

    for acc in &accounts {
        let _ = ctx.vault.delete_secret(&acc.id);
    }
    let _ = delete_backup_credentials(ctx.vault.as_ref());
    let _ = ctx.vault.delete_secret(MIRROR_PIN_KEY);
    let _ = delete_keyring_probe();

    if !keep_live {
        for adapter in ctx.adapters.values() {
            adapter.clear_active().await?;
        }
    }

    wipe_config_dirs(ctx.store.config_dir())?;

    if !keep_binary {
        uninstall_self_binaries()?;
    }

    println!("Decommissioned this device. All local auth-switch credentials, config, and traces removed.");
    Ok(0)
}

fn uninstall_self_binaries() -> Result<()> {
    let Ok(exe) = std::env::current_exe() else {
        return Ok(());
    };
    let stem = exe
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if stem != "asw" && stem != "auth-switch" {
        return Ok(());
    }
    let Some(bin_dir) = exe.parent() else {
        return Ok(());
    };
    let is_dedicated_install_dir = bin_dir.file_name() == Some(std::ffi::OsStr::new("bin"))
        && bin_dir
            .parent()
            .and_then(|p| p.file_name())
            .is_some_and(|n| n == std::ffi::OsStr::new("auth-switch"));

    #[cfg(not(windows))]
    {
        for name in ["asw", "auth-switch"] {
            let p = bin_dir.join(name);
            if p.exists() {
                let _ = std::fs::remove_file(p);
            }
        }
        if is_dedicated_install_dir {
            let _ = std::fs::remove_dir(bin_dir);
            if let Some(parent) = bin_dir.parent() {
                let _ = std::fs::remove_dir(parent);
            }
        }
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        if is_dedicated_install_dir && std::env::var_os("AUTH_SWITCH_HOME").is_none() {
            remove_dir_from_user_path_windows(bin_dir);
        }

        let asw_exe = bin_dir.join("asw.exe");
        let auth_switch_exe = bin_dir.join("auth-switch.exe");
        let mut inner = format!(
            "ping 127.0.0.1 -n 2 >NUL & del /F /Q \"{}\" \"{}\" 2>NUL",
            asw_exe.display(),
            auth_switch_exe.display(),
        );
        if is_dedicated_install_dir {
            if let Some(parent) = bin_dir.parent() {
                inner.push_str(&format!(
                    " & rmdir /S /Q \"{}\" 2>NUL & rmdir \"{}\" 2>NUL",
                    bin_dir.display(),
                    parent.display()
                ));
            }
        }
        let _ = std::process::Command::new("cmd.exe")
            .current_dir(std::env::temp_dir())
            .raw_arg(format!("/C \"{inner}\""))
            .creation_flags(CREATE_NO_WINDOW)
            .spawn();
    }

    Ok(())
}

#[cfg(windows)]
fn remove_dir_from_user_path_windows(dir: &Path) {
    let dir_str = dir.to_string_lossy().replace('\'', "''");
    let ps = format!(
        "$p=[Environment]::GetEnvironmentVariable('Path','User'); if($p){{$n=($p -split ';' | Where-Object {{ $_ -ne '' -and $_ -ne '{dir_str}' }}) -join ';'; [Environment]::SetEnvironmentVariable('Path',$n,'User')}}"
    );
    let _ = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &ps])
        .output();
}

fn cmd_config(ctx: &AppContext, action: ConfigCmd) -> Result<i32> {
    match action {
        ConfigCmd::Get { key } => {
            let reg = ctx.store.load()?;
            match reg.get_setting(&key) {
                Some(v) => println!("{v}"),
                None => return Err(CoreError::InvalidArgument(format!("unknown key '{key}'"))),
            }
        }
        ConfigCmd::Set { key, value } => {
            ctx.store.update(|r| r.set_setting(&key, &value))?;
            println!("Updated {key} = {value}");
        }
        ConfigCmd::List => {
            let reg: Registry = ctx.store.load()?;
            println!("{}", serde_json::to_string_pretty(&reg.settings)?);
        }
        ConfigCmd::UpdateDefs => {
            let dst = ctx.store.config_dir().join("providers.toml");
            let content = include_str!("../../auth-switch-core/providers.toml");
            write_private_file(&dst, content.as_bytes())?;
            println!("Wrote latest providers.toml to {}", dst.display());
        }
    }
    Ok(0)
}

fn clean_cache_files(dir: &Path) -> usize {
    let mut removed = 0usize;
    for file in ["registry.json.bak", "cache/usage.json"] {
        let p = dir.join(file);
        if p.exists() && std::fs::remove_file(&p).is_ok() {
            removed += 1;
        }
    }
    removed
}

fn cmd_clean(ctx: &AppContext) -> Result<i32> {
    let removed = clean_cache_files(ctx.store.config_dir());
    println!("Cleaned {removed} cached/backup file(s).");
    Ok(0)
}

fn prompt_line(prompt: &str) -> Result<String> {
    eprint!("{prompt}");
    io::stderr().flush()?;
    let mut buf = String::new();
    io::stdin().read_line(&mut buf)?;
    Ok(buf.trim().to_string())
}

fn read_masked_secret(prompt: &str) -> Result<String> {
    eprint!("{prompt}");
    io::stderr().flush()?;

    if !io::stdin().is_terminal() {
        let mut buf = String::new();
        io::stdin().read_line(&mut buf)?;
        return Ok(buf.trim_end_matches(&['\r', '\n'][..]).to_string());
    }

    struct RawModeGuard;
    impl Drop for RawModeGuard {
        fn drop(&mut self) {
            let _ = disable_raw_mode();
        }
    }

    if enable_raw_mode().is_err() {
        return Ok(rpassword::read_password()?);
    }
    let _guard = RawModeGuard;

    let mut buf = String::new();
    loop {
        if let Event::Key(key) = event::read()? {
            if key.kind != KeyEventKind::Press {
                continue;
            }
            match key.code {
                KeyCode::Enter => {
                    eprint!("\r\n");
                    io::stderr().flush()?;
                    break;
                }
                KeyCode::Backspace => {
                    if buf.pop().is_some() {
                        eprint!("\x08 \x08");
                        io::stderr().flush()?;
                    }
                }
                KeyCode::Esc => {
                    eprint!("\r\n");
                    io::stderr().flush()?;
                    return Err(CoreError::Io(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "input cancelled",
                    )));
                }
                KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    eprint!("\r\n");
                    io::stderr().flush()?;
                    return Err(CoreError::Io(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "input cancelled",
                    )));
                }
                KeyCode::Char(c)
                    if !key.modifiers.contains(KeyModifiers::CONTROL)
                        && !key.modifiers.contains(KeyModifiers::ALT) =>
                {
                    buf.push(c);
                    eprint!("*");
                    io::stderr().flush()?;
                }
                _ => {}
            }
        }
    }
    Ok(buf)
}

fn resolve_secret_input(env_name: Option<&str>, prompt: &str, confirm: bool) -> Result<String> {
    if let Some(var) = env_name {
        return std::env::var(var).map_err(|_| {
            CoreError::InvalidArgument(format!("environment variable '{var}' is not set"))
        });
    }
    let pass = read_masked_secret(prompt)?;
    if confirm {
        let pass2 = read_masked_secret("Confirm: ")?;
        if pass != pass2 {
            return Err(CoreError::InvalidArgument("inputs do not match".into()));
        }
    }
    Ok(pass)
}

fn resolve_passphrase(env_name: Option<&str>, confirm: bool) -> Result<String> {
    resolve_secret_input(env_name, "Passphrase: ", confirm)
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}
