use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::error::{CoreError, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProviderId {
    Claude,
    Codex,
    Antigravity,
}

impl ProviderId {
    pub fn as_str(&self) -> &'static str {
        match self {
            ProviderId::Claude => "claude",
            ProviderId::Codex => "codex",
            ProviderId::Antigravity => "antigravity",
        }
    }

    pub fn display_name(&self) -> &'static str {
        match self {
            ProviderId::Claude => "Claude Code",
            ProviderId::Codex => "Codex",
            ProviderId::Antigravity => "Antigravity",
        }
    }

    pub fn all() -> &'static [ProviderId] {
        &[
            ProviderId::Claude,
            ProviderId::Codex,
            ProviderId::Antigravity,
        ]
    }
}

impl fmt::Display for ProviderId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ProviderId {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "claude" | "claude-code" | "claudecode" | "c" => Ok(ProviderId::Claude),
            "codex" | "openai" | "x" => Ok(ProviderId::Codex),
            "antigravity" | "agy" | "antigravity-cli" | "a" => Ok(ProviderId::Antigravity),
            other => Err(CoreError::InvalidArgument(format!(
                "unknown provider '{other}' (expected 'claude', 'codex', or 'antigravity')"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMode {
    OAuth,
    ApiKey,
    SetupToken,
}

impl fmt::Display for AuthMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuthMode::OAuth => f.write_str("oauth"),
            AuthMode::ApiKey => f.write_str("api_key"),
            AuthMode::SetupToken => f.write_str("setup_token"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountSummary {
    /// Stable provider-scoped ID, e.g. "claude:<uuid>" or "codex:<user>::<account>".
    pub id: String,
    pub provider: ProviderId,
    pub email: Option<String>,
    pub account_name: Option<String>,
    pub alias: Option<String>,
    pub plan: Option<String>,
    pub auth_mode: AuthMode,
    pub priority: Option<u32>,
    pub threshold_override: Option<f64>,
    pub disabled: bool,
    pub quarantined_reason: Option<String>,
    pub access_token_expires_at: Option<i64>,
    pub plan_expires_at: Option<i64>,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuotaWindow {
    pub id: String,
    pub label: String,
    pub used_percent: f64,
    pub window_minutes: u32,
    pub resets_at: Option<i64>,
}

impl QuotaWindow {
    pub fn remaining_percent(&self) -> f64 {
        (100.0 - self.used_percent).clamp(0.0, 100.0)
    }

    pub fn is_stale(&self, now_unix: i64) -> bool {
        self.resets_at.is_some_and(|ts| ts <= now_unix)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResetCreditCard {
    pub id: String,
    pub status: String,
    pub expires_at: Option<i64>,
    pub title: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsageSource {
    Api,
    Local,
    Cache,
    None,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RefreshOutcome {
    pub requested: bool,
    pub method: Option<String>,
    pub status: String,
    pub http_status: Option<u16>,
    pub error_code: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsageSnapshot {
    pub source: UsageSource,
    pub updated_at: Option<i64>,
    pub primary: Option<QuotaWindow>,
    pub secondary: Option<QuotaWindow>,
    pub scoped: Vec<QuotaWindow>,
    pub reset_credits_count: Option<u32>,
    pub reset_credits: Vec<ResetCreditCard>,
    pub plan_override: Option<String>,
    pub account_name_override: Option<String>,
    pub refresh: RefreshOutcome,
}

impl Default for UsageSnapshot {
    fn default() -> Self {
        Self {
            source: UsageSource::None,
            updated_at: None,
            primary: None,
            secondary: None,
            scoped: Vec::new(),
            reset_credits_count: None,
            reset_credits: Vec::new(),
            plan_override: None,
            account_name_override: None,
            refresh: RefreshOutcome::default(),
        }
    }
}

/// Opaque JSON-serialized secret payload stored in the vault (tokens, API keys, oauthAccount, etc.).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretBlob {
    pub provider: ProviderId,
    pub payload: serde_json::Value,
}

#[derive(Debug, Clone)]
pub struct CapturedCredential {
    pub summary: AccountSummary,
    pub secret: SecretBlob,
}

#[derive(Debug, Clone)]
pub struct ActiveIdentity {
    pub account_id: String,
    pub email: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct SwitchOptions {
    pub no_restart_daemon: bool,
    /// Expected live credentials captured before a guarded switch; outer None disables checking.
    pub expected_live: Option<Option<SecretBlob>>,
}

#[derive(Debug, Clone, Default)]
pub struct SwitchEffect {
    pub message: Option<String>,
    pub daemon_restarted: bool,
    pub daemon_reloaded: bool,
}

#[derive(Debug, Clone, Default)]
pub struct LoginOptions {
    pub device_auth: bool,
    pub alias: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SessionOptions {
    pub share_config: bool,
    pub share_history: bool,
}

impl Default for SessionOptions {
    fn default() -> Self {
        Self {
            share_config: true,
            share_history: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PreparedSession {
    pub binary: String,
    pub env_overrides: HashMap<String, String>,
    pub session_dir: PathBuf,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResetCreditResult {
    pub credit_id: String,
    pub status: String,
    pub message: String,
}

#[async_trait]
pub trait ProviderAdapter: Send + Sync {
    fn id(&self) -> ProviderId;
    fn display_name(&self) -> &'static str;
    fn supports_reset_credits(&self) -> bool {
        false
    }

    async fn capture_active(&self) -> Result<Option<CapturedCredential>>;
    async fn detect_active_identity(&self) -> Result<Option<ActiveIdentity>>;
    async fn apply_active(
        &self,
        account: &AccountSummary,
        secret: &SecretBlob,
        opts: &SwitchOptions,
    ) -> Result<SwitchEffect>;
    async fn clear_active(&self) -> Result<()> {
        Ok(())
    }
    async fn refresh_secret(
        &self,
        account: &AccountSummary,
        secret: &SecretBlob,
    ) -> Result<Option<SecretBlob>>;
    async fn login(&self, opts: &LoginOptions) -> Result<CapturedCredential>;
    async fn fetch_usage(
        &self,
        account: &AccountSummary,
        secret: &SecretBlob,
        skip_api: bool,
    ) -> Result<UsageSnapshot>;
    async fn redeem_reset_credit(
        &self,
        _account: &AccountSummary,
        _secret: &SecretBlob,
        _credit_id: Option<&str>,
    ) -> Result<ResetCreditResult> {
        Err(CoreError::Unsupported(format!(
            "reset credits not supported for {}",
            self.display_name()
        )))
    }
    async fn prepare_session(
        &self,
        account: &AccountSummary,
        secret: &SecretBlob,
        session_dir: &Path,
        opts: &SessionOptions,
    ) -> Result<PreparedSession>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_antigravity_aliases() {
        for alias in ["antigravity", "agy", "antigravity-cli", "a"] {
            assert_eq!(
                alias.parse::<ProviderId>().unwrap(),
                ProviderId::Antigravity
            );
        }
    }
}
