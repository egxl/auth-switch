use std::collections::HashMap;
use std::fs::OpenOptions;
use std::path::{Path, PathBuf};

use directories::ProjectDirs;
use fs2::FileExt;
use serde::{Deserialize, Serialize};

use crate::error::{CoreError, Result};
use crate::provider::{AccountSummary, ProviderId};
use crate::vault::write_private_file;

pub const CURRENT_REGISTRY_SCHEMA: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Registry {
    pub schema_version: u32,
    #[serde(default)]
    pub active: HashMap<ProviderId, String>,
    #[serde(default)]
    pub previous_active: HashMap<ProviderId, String>,
    #[serde(default)]
    pub accounts: Vec<AccountSummary>,
    #[serde(default)]
    pub settings: Settings,
    #[serde(default)]
    pub directory_mappings: HashMap<String, String>,
}

impl Default for Registry {
    fn default() -> Self {
        Self {
            schema_version: CURRENT_REGISTRY_SCHEMA,
            active: HashMap::new(),
            previous_active: HashMap::new(),
            accounts: Vec::new(),
            settings: Settings::default(),
            directory_mappings: HashMap::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Settings {
    #[serde(default)]
    pub autoswitch: AutoSwitchSettings,
    #[serde(default)]
    pub live: LiveSettings,
    #[serde(default)]
    pub run: RunSettings,
    #[serde(default)]
    pub usage: UsageSettings,
    #[serde(default)]
    pub backup: BackupSettings,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutoSwitchSettings {
    pub strategy: String,
    pub threshold_pct: f64,
    pub weekly_threshold_pct: f64,
    pub hysteresis_pct: f64,
    pub cooldown_secs: u64,
    pub poll_interval_secs: u64,
}

impl Default for AutoSwitchSettings {
    fn default() -> Self {
        Self {
            strategy: "best".into(),
            threshold_pct: 90.0,
            weekly_threshold_pct: 95.0,
            hysteresis_pct: 10.0,
            cooldown_secs: 300,
            poll_interval_secs: 60,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveSettings {
    pub interval_seconds: u64,
}

impl Default for LiveSettings {
    fn default() -> Self {
        Self {
            interval_seconds: 15,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunSettings {
    pub share_config: bool,
    pub share_history: bool,
}

impl Default for RunSettings {
    fn default() -> Self {
        Self {
            share_config: true,
            share_history: true,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UsageSettings {
    pub fable_probe: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BackupSettings {
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub mirror_url: Option<String>,
    #[serde(default)]
    pub auto_upload: bool,
}

pub struct RegistryStore {
    config_dir: PathBuf,
}

impl RegistryStore {
    pub fn default_config_dir() -> Result<PathBuf> {
        if let Ok(custom) = std::env::var("AUTH_SWITCH_HOME") {
            if !custom.trim().is_empty() {
                return Ok(PathBuf::from(custom));
            }
        }
        let proj = ProjectDirs::from("", "", "auth-switch").ok_or_else(|| {
            CoreError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "could not resolve user config directory",
            ))
        })?;
        Ok(proj.config_dir().to_path_buf())
    }

    pub fn new(config_dir: PathBuf) -> Self {
        Self { config_dir }
    }

    pub fn config_dir(&self) -> &Path {
        &self.config_dir
    }

    pub fn registry_path(&self) -> PathBuf {
        self.config_dir.join("registry.json")
    }

    fn lock_path(&self) -> PathBuf {
        self.config_dir.join("registry.lock")
    }

    pub fn load(&self) -> Result<Registry> {
        let path = self.registry_path();
        if !path.exists() {
            return Ok(Registry::default());
        }
        let raw = std::fs::read_to_string(&path)?;
        let reg: Registry = serde_json::from_str(&raw)?;
        if reg.schema_version > CURRENT_REGISTRY_SCHEMA {
            return Err(CoreError::Unsupported(format!(
                "registry schema_version {} is newer than supported version {}",
                reg.schema_version, CURRENT_REGISTRY_SCHEMA
            )));
        }
        Ok(reg)
    }

    pub fn save(&self, reg: &Registry) -> Result<()> {
        std::fs::create_dir_all(&self.config_dir)?;
        let lock_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(self.lock_path())?;
        lock_file.lock_exclusive()?;

        let path = self.registry_path();
        if path.exists() {
            let bak = self.config_dir.join("registry.json.bak");
            let _ = std::fs::copy(&path, &bak);
        }
        let serialized = serde_json::to_string_pretty(reg)?;
        let res = write_private_file(&path, serialized.as_bytes());
        let _ = lock_file.unlock();
        res
    }

    pub fn update<F, T>(&self, f: F) -> Result<T>
    where
        F: FnOnce(&mut Registry) -> Result<T>,
    {
        std::fs::create_dir_all(&self.config_dir)?;
        let lock_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(self.lock_path())?;
        lock_file.lock_exclusive()?;

        let path = self.registry_path();
        let mut reg = if path.exists() {
            let raw = std::fs::read_to_string(&path)?;
            serde_json::from_str(&raw)?
        } else {
            Registry::default()
        };

        let out = f(&mut reg)?;
        if path.exists() {
            let _ = std::fs::copy(&path, self.config_dir.join("registry.json.bak"));
        }
        let serialized = serde_json::to_string_pretty(&reg)?;
        write_private_file(&path, serialized.as_bytes())?;
        let _ = lock_file.unlock();
        Ok(out)
    }
}

impl Registry {
    pub fn upsert_account(&mut self, account: AccountSummary) {
        if let Some(existing) = self.accounts.iter_mut().find(|a| a.id == account.id) {
            let alias = account.alias.or_else(|| existing.alias.clone());
            let priority = account.priority.or(existing.priority);
            let threshold_override = account.threshold_override.or(existing.threshold_override);
            let disabled = existing.disabled;
            *existing = AccountSummary {
                alias,
                priority,
                threshold_override,
                disabled,
                created_at: existing.created_at,
                ..account
            };
        } else {
            self.accounts.push(account);
        }
    }

    pub fn set_active(&mut self, provider: ProviderId, account_id: String) {
        if let Some(prev) = self.active.get(&provider) {
            if prev != &account_id {
                self.previous_active.insert(provider, prev.clone());
            }
        }
        self.active.insert(provider, account_id.clone());
        let now = chrono::Utc::now().timestamp();
        if let Some(acc) = self.accounts.iter_mut().find(|a| a.id == account_id) {
            acc.last_used_at = Some(now);
        }
    }

    pub fn accounts_for(&self, provider: Option<ProviderId>) -> Vec<&AccountSummary> {
        self.accounts
            .iter()
            .filter(|a| provider.is_none_or(|p| a.provider == p))
            .collect()
    }

    /// Resolve a selector such as "claude:2", "codex:work", "2", "work", "user@example.com", or full ID.
    pub fn resolve_selector(
        &self,
        selector: &str,
        provider_hint: Option<ProviderId>,
    ) -> Result<&AccountSummary> {
        let (parsed_provider, query) = if let Some((prefix, rest)) = selector.split_once(':') {
            if let Ok(pid) = prefix.parse::<ProviderId>() {
                (Some(pid), rest)
            } else {
                (provider_hint, selector)
            }
        } else {
            (provider_hint, selector)
        };

        let candidates = self.accounts_for(parsed_provider);
        if candidates.is_empty() {
            return Err(CoreError::AccountNotFound(selector.to_string()));
        }

        // 1. 1-based row number within filtered candidates
        if let Ok(idx) = query.parse::<usize>() {
            if idx >= 1 && idx <= candidates.len() {
                return Ok(candidates[idx - 1]);
            }
        }

        // 2. Exact ID or alias
        let q_lower = query.to_ascii_lowercase();
        let exact: Vec<&AccountSummary> = candidates
            .iter()
            .copied()
            .filter(|a| {
                a.id.eq_ignore_ascii_case(query)
                    || a.alias
                        .as_deref()
                        .is_some_and(|al| al.eq_ignore_ascii_case(query))
                    || a.email
                        .as_deref()
                        .is_some_and(|em| em.eq_ignore_ascii_case(query))
            })
            .collect();
        if exact.len() == 1 {
            return Ok(exact[0]);
        }
        if exact.len() > 1 {
            return Err(CoreError::AmbiguousSelector(selector.to_string()));
        }

        // 3. Partial fragment match on alias, email, account_name, or id
        let partial: Vec<&AccountSummary> = candidates
            .iter()
            .copied()
            .filter(|a| {
                a.alias
                    .as_deref()
                    .is_some_and(|s| s.to_ascii_lowercase().contains(&q_lower))
                    || a.email
                        .as_deref()
                        .is_some_and(|s| s.to_ascii_lowercase().contains(&q_lower))
                    || a.account_name
                        .as_deref()
                        .is_some_and(|s| s.to_ascii_lowercase().contains(&q_lower))
                    || a.id.to_ascii_lowercase().contains(&q_lower)
            })
            .collect();

        match partial.len() {
            1 => Ok(partial[0]),
            0 => Err(CoreError::AccountNotFound(selector.to_string())),
            _ => Err(CoreError::AmbiguousSelector(selector.to_string())),
        }
    }

    pub fn get_setting(&self, key: &str) -> Option<String> {
        match key {
            "autoswitch.strategy" => Some(self.settings.autoswitch.strategy.clone()),
            "autoswitch.threshold" => Some(self.settings.autoswitch.threshold_pct.to_string()),
            "autoswitch.weeklyThreshold" => {
                Some(self.settings.autoswitch.weekly_threshold_pct.to_string())
            }
            "autoswitch.hysteresisPct" => Some(self.settings.autoswitch.hysteresis_pct.to_string()),
            "autoswitch.cooldownSecs" => Some(self.settings.autoswitch.cooldown_secs.to_string()),
            "autoswitch.pollIntervalSecs" => {
                Some(self.settings.autoswitch.poll_interval_secs.to_string())
            }
            "live.interval_seconds" => Some(self.settings.live.interval_seconds.to_string()),
            "run.shareConfig" => Some(self.settings.run.share_config.to_string()),
            "run.shareHistory" => Some(self.settings.run.share_history.to_string()),
            "usage.fableProbe" => Some(self.settings.usage.fable_probe.to_string()),
            "backup.url" => self.settings.backup.url.clone(),
            "backup.autoUpload" => Some(self.settings.backup.auto_upload.to_string()),
            _ => None,
        }
    }

    pub fn set_setting(&mut self, key: &str, value: &str) -> Result<()> {
        match key {
            "autoswitch.strategy" => {
                self.settings.autoswitch.strategy = value.to_string();
            }
            "autoswitch.threshold" => {
                self.settings.autoswitch.threshold_pct = value
                    .parse()
                    .map_err(|_| CoreError::InvalidArgument(format!("invalid float: {value}")))?;
            }
            "autoswitch.weeklyThreshold" => {
                self.settings.autoswitch.weekly_threshold_pct = value
                    .parse()
                    .map_err(|_| CoreError::InvalidArgument(format!("invalid float: {value}")))?;
            }
            "autoswitch.hysteresisPct" => {
                self.settings.autoswitch.hysteresis_pct = value
                    .parse()
                    .map_err(|_| CoreError::InvalidArgument(format!("invalid float: {value}")))?;
            }
            "autoswitch.cooldownSecs" => {
                self.settings.autoswitch.cooldown_secs = value
                    .parse()
                    .map_err(|_| CoreError::InvalidArgument(format!("invalid u64: {value}")))?;
            }
            "autoswitch.pollIntervalSecs" => {
                self.settings.autoswitch.poll_interval_secs = value
                    .parse()
                    .map_err(|_| CoreError::InvalidArgument(format!("invalid u64: {value}")))?;
            }
            "live.interval_seconds" => {
                self.settings.live.interval_seconds = value
                    .parse()
                    .map_err(|_| CoreError::InvalidArgument(format!("invalid u64: {value}")))?;
            }
            "run.shareConfig" => {
                self.settings.run.share_config = value
                    .parse()
                    .map_err(|_| CoreError::InvalidArgument(format!("invalid bool: {value}")))?;
            }
            "run.shareHistory" => {
                self.settings.run.share_history = value
                    .parse()
                    .map_err(|_| CoreError::InvalidArgument(format!("invalid bool: {value}")))?;
            }
            "usage.fableProbe" => {
                self.settings.usage.fable_probe = value
                    .parse()
                    .map_err(|_| CoreError::InvalidArgument(format!("invalid bool: {value}")))?;
            }
            "backup.url" => {
                let trimmed = value.trim();
                self.settings.backup.url = if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_string())
                };
            }
            "backup.autoUpload" => {
                self.settings.backup.auto_upload = value
                    .parse()
                    .map_err(|_| CoreError::InvalidArgument(format!("invalid bool: {value}")))?;
            }
            _ => {
                return Err(CoreError::InvalidArgument(format!(
                    "unknown config key '{key}'"
                )));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::AuthMode;

    fn mk_acc(
        id: &str,
        provider: ProviderId,
        alias: Option<&str>,
        email: Option<&str>,
    ) -> AccountSummary {
        AccountSummary {
            id: id.into(),
            provider,
            email: email.map(str::to_string),
            account_name: None,
            alias: alias.map(str::to_string),
            plan: Some("pro".into()),
            auth_mode: AuthMode::OAuth,
            priority: None,
            threshold_override: None,
            disabled: false,
            quarantined_reason: None,
            access_token_expires_at: None,
            plan_expires_at: None,
            created_at: 1_700_000_000,
            last_used_at: None,
        }
    }

    #[test]
    fn registry_save_load_and_selector_resolution() {
        let dir = tempfile::tempdir().unwrap();
        let store = RegistryStore::new(dir.path().to_path_buf());
        let mut reg = Registry::default();
        reg.upsert_account(mk_acc(
            "claude:1",
            ProviderId::Claude,
            Some("personal"),
            Some("a@cl.dev"),
        ));
        reg.upsert_account(mk_acc(
            "codex:u1::a1",
            ProviderId::Codex,
            Some("work"),
            Some("b@cx.dev"),
        ));
        reg.set_active(ProviderId::Claude, "claude:1".into());
        store.save(&reg).unwrap();

        let loaded = store.load().unwrap();
        assert_eq!(loaded.accounts.len(), 2);
        assert_eq!(
            loaded.resolve_selector("claude:1", None).unwrap().id,
            "claude:1"
        );
        assert_eq!(
            loaded.resolve_selector("codex:work", None).unwrap().id,
            "codex:u1::a1"
        );
        assert_eq!(
            loaded.resolve_selector("b@cx.dev", None).unwrap().id,
            "codex:u1::a1"
        );
        assert_eq!(
            loaded.resolve_selector("2", None).unwrap().id,
            "codex:u1::a1"
        );
    }
}
