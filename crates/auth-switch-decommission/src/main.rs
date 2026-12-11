use std::collections::HashMap;
use std::io::{self, IsTerminal, Write};
use std::sync::Arc;

use auth_switch_antigravity::adapter::AntigravityAdapter;
use auth_switch_claude::adapter::ClaudeAdapter;
use auth_switch_codex::adapter::CodexAdapter;
use auth_switch_core::backup::{
    upload_captured_accounts, upload_versioned_accounts, validate_backup_url,
};
use auth_switch_core::credential_sessions::CredentialSessions;
use auth_switch_core::error::{CoreError, Result};
use auth_switch_core::http::build_http_client;
use auth_switch_core::provider::{AccountSummary, ProviderAdapter, ProviderId, SecretBlob};
use auth_switch_core::providers_config::ProvidersConfig;
use auth_switch_core::registry::RegistryStore;
use auth_switch_core::vault::{
    delete_backup_credentials, delete_keyring_probe, get_backup_credentials, wipe_config_dirs,
    HybridVault, SecretVault, BACKUP_MIRROR_PIN_KEY,
};
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::terminal::{disable_raw_mode, enable_raw_mode};

#[derive(Default)]
struct Opts {
    url: Option<String>,
    pin: Option<String>,
    pin_env: Option<String>,
    passphrase: Option<String>,
    passphrase_env: Option<String>,
    same_passphrase: bool,
    skip_backup: bool,
    keep_live: bool,
    yes: bool,
}

fn parse_args() -> Result<Option<Opts>> {
    let mut opts = Opts::default();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print_help();
                return Ok(None);
            }
            "-V" | "--version" => {
                println!("asw-decommission {}", env!("CARGO_PKG_VERSION"));
                return Ok(None);
            }
            "--url" => opts.url = Some(next_val(&mut args, "--url")?),
            "--pin" => opts.pin = Some(next_val(&mut args, "--pin")?),
            "--pin-env" => opts.pin_env = Some(next_val(&mut args, "--pin-env")?),
            "--passphrase" => opts.passphrase = Some(next_val(&mut args, "--passphrase")?),
            "--passphrase-env" => {
                opts.passphrase_env = Some(next_val(&mut args, "--passphrase-env")?)
            }
            "--same-passphrase" => opts.same_passphrase = true,
            "--skip-backup" => opts.skip_backup = true,
            "--keep-live" => opts.keep_live = true,
            "-y" | "--yes" => opts.yes = true,
            other => {
                return Err(CoreError::InvalidArgument(format!(
                    "unknown argument '{other}' (run with --help)"
                )));
            }
        }
    }
    Ok(Some(opts))
}

fn next_val(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String> {
    args.next()
        .ok_or_else(|| CoreError::InvalidArgument(format!("missing value for {flag}")))
}

fn print_help() {
    println!(
        "asw-decommission {}\n\
         Back up active Claude Code, Codex, and Antigravity logins, then wipe all local credentials.\n\n\
         USAGE:\n  asw-decommission [OPTIONS]\n\n\
         OPTIONS:\n  \
           --url <URL>               Backup endpoint URL\n  \
           --pin <PIN>               Upload PIN\n  \
           --pin-env <VAR>           Read upload PIN from env var\n  \
           --passphrase <PASS>       Encryption passphrase\n  \
           --passphrase-env <VAR>    Read passphrase from env var\n  \
           --same-passphrase         Reuse upload PIN as encryption passphrase\n  \
           --skip-backup             Wipe local credentials without uploading\n  \
           --keep-live               Keep active CLI logins on disk\n  \
           -y, --yes                 Skip confirmation (also reuses --pin if no passphrase given)\n  \
           -h, --help                Print help",
        env!("CARGO_PKG_VERSION")
    );
}

#[tokio::main]
async fn main() {
    let code = match run().await {
        Ok(c) => c,
        Err(err) => {
            eprintln!("Error: {err}");
            1
        }
    };
    std::process::exit(code);
}

async fn run() -> Result<i32> {
    let Some(opts) = parse_args()? else {
        return Ok(0);
    };

    let config_dir = RegistryStore::default_config_dir()?;
    let has_existing_reg = config_dir.join("registry.json").exists();

    let defs = Arc::new(ProvidersConfig::load_with_override(&config_dir)?);
    let http = build_http_client(30)?;

    let adapters: Vec<Arc<dyn ProviderAdapter>> = vec![
        Arc::new(ClaudeAdapter::new(
            http.clone(),
            Arc::new(defs.claude.clone()),
            false,
        )),
        Arc::new(CodexAdapter::new(http.clone(), Arc::clone(&defs))),
        Arc::new(AntigravityAdapter::new(http.clone(), Arc::clone(&defs))),
    ];

    // Load existing asw config/vault only if already present on disk.
    let mut existing_url: Option<String> = None;
    let mut mirror_url: Option<String> = None;
    let mut existing_creds = None;
    let mut existing_vault: Option<HybridVault> = None;
    let mut merged: HashMap<String, (AccountSummary, SecretBlob)> = HashMap::new();

    if has_existing_reg {
        let store = RegistryStore::new(config_dir.clone());
        let reg = store.load()?;
        existing_url = reg.settings.backup.url.clone();
        mirror_url = reg.settings.backup.mirror_url.clone();
        let vault = HybridVault::open(&config_dir)?;
        existing_creds = get_backup_credentials(&vault)?;
        for acc in reg.accounts {
            if let Some(sec) = vault.get_secret(&acc.id)? {
                merged.insert(acc.id.clone(), (acc, sec));
            }
        }
        existing_vault = Some(vault);
    }

    // Resolve backup URL & credentials before wiping.
    let backup_params = if !opts.skip_backup {
        let url = match opts.url.as_deref().or(existing_url.as_deref()) {
            Some(u) => validate_backup_url(u)?.to_string(),
            None => {
                let raw = prompt_line("Backup endpoint URL: ")?;
                validate_backup_url(&raw)?.to_string()
            }
        };
        let pin = match (opts.pin.as_deref(), opts.pin_env.as_deref()) {
            (Some(p), _) => p.to_string(),
            (None, Some(var)) => read_env_secret(var)?,
            (None, None) => match existing_creds.as_ref() {
                Some(c) => c.pin.clone(),
                None => read_masked_secret("Upload PIN: ")?,
            },
        };
        let passphrase = match (opts.passphrase.as_deref(), opts.passphrase_env.as_deref()) {
            (Some(p), _) => p.to_string(),
            (None, Some(var)) => read_env_secret(var)?,
            (None, None) if opts.same_passphrase || (opts.yes && opts.pin.is_some()) => pin.clone(),
            (None, None) => match existing_creds {
                Some(c) => c.passphrase,
                None => {
                    let raw = read_masked_secret("Encryption passphrase (Enter to reuse PIN): ")?;
                    if raw.is_empty() {
                        pin.clone()
                    } else {
                        raw
                    }
                }
            },
        };
        Some((url, pin, passphrase))
    } else {
        None
    };

    // Reconcile live Claude credentials before disposing of the original vault.
    for adapter in &adapters {
        if let Some(cap) = adapter.capture_active().await? {
            if cap.summary.provider == ProviderId::Claude && !opts.skip_backup {
                if let Some((summary, secret)) = merged.get_mut(&cap.summary.id) {
                    let mut sessions = CredentialSessions::decode(secret.clone())?;
                    sessions
                        .capture_live_claude(cap.secret, cap.summary.access_token_expires_at)?;
                    summary.access_token_expires_at =
                        sessions.selected().and_then(|s| s.access_token_expires_at);
                    *secret = sessions.to_secret(ProviderId::Claude)?;
                    continue;
                }
            }
            merged.insert(cap.summary.id.clone(), (cap.summary, cap.secret));
        }
    }

    let accounts: Vec<(AccountSummary, SecretBlob)> = merged.into_values().collect();
    if !opts.skip_backup && accounts.is_empty() {
        return Err(CoreError::InvalidArgument(
            "no accounts registered or active to back up (pass --skip-backup to wipe anyway)"
                .into(),
        ));
    }

    if !opts.yes && io::stdin().is_terminal() {
        let prompt = match &backup_params {
            Some((url, _, _)) => format!(
                "Upload {} account(s) to {url} and PERMANENTLY wipe all local credentials? [y/N]: ",
                accounts.len()
            ),
            None => {
                "PERMANENTLY wipe all local credentials WITHOUT backing up? [y/N]: ".to_string()
            }
        };
        let answer = prompt_line(&prompt)?;
        if !matches!(answer.to_ascii_lowercase().as_str(), "y" | "yes") {
            println!("Aborted.");
            return Ok(1);
        }
    }

    if let Some((url, pin, passphrase)) = backup_params {
        let mut destinations = vec![(url.clone(), pin)];
        if existing_url.as_deref() == Some(url.as_str()) {
            if let (Some(endpoint), Some(vault)) = (mirror_url, existing_vault.as_ref()) {
                let pin = vault
                    .get_secret(BACKUP_MIRROR_PIN_KEY)?
                    .and_then(|secret| secret.payload.as_str().map(str::to_owned))
                    .ok_or_else(|| {
                        CoreError::InvalidArgument("backup mirror PIN is not configured".into())
                    })?;
                destinations.push((endpoint, pin));
            }
        }
        let uploaded = if has_existing_reg {
            upload_versioned_accounts(
                &http,
                &config_dir,
                &destinations,
                &passphrase,
                &accounts,
                true,
            )
            .await?
        } else {
            upload_captured_accounts(&http, &url, &destinations[0].1, &passphrase, &accounts)
                .await?
        };
        if uploaded != accounts.len() {
            return Err(CoreError::Provider(
                "backup coverage is incomplete; local credentials were preserved".into(),
            ));
        }
        println!("Backed up {uploaded} account(s) to {url}.");
    }

    if let Some(vault) = existing_vault.as_ref() {
        for (acc, _) in &accounts {
            let _ = vault.delete_secret(&acc.id);
        }
        let _ = delete_backup_credentials(vault);
        let _ = vault.delete_secret(BACKUP_MIRROR_PIN_KEY);
        let _ = delete_keyring_probe();
    }

    if !opts.keep_live {
        for adapter in &adapters {
            adapter.clear_active().await?;
        }
    }

    if config_dir.exists() {
        wipe_config_dirs(&config_dir)?;
    }

    println!("Decommissioned this device. All local credentials and auth-switch traces removed.");
    Ok(0)
}

fn read_env_secret(var: &str) -> Result<String> {
    std::env::var(var)
        .map_err(|_| CoreError::InvalidArgument(format!("environment variable '{var}' is not set")))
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
