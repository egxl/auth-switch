use std::path::Path;
use std::sync::Arc;

use async_trait::async_trait;
use tokio::process::Command;

use auth_switch_core::error::{CoreError, Result};
use auth_switch_core::provider::{
    AccountSummary, ActiveIdentity, CapturedCredential, LoginOptions, PreparedSession,
    ProviderAdapter, ProviderId, ResetCreditResult, SecretBlob, SessionOptions, SwitchEffect,
    SwitchOptions, UsageSnapshot,
};
use auth_switch_core::providers_config::ProvidersConfig;

use crate::auth_json::{
    delete_auth_json, parse_codex_auth_value, read_auth_json, resolve_codex_home,
    to_captured_credential, write_auth_json,
};
use crate::daemon::{coordinate_codex_daemon, DaemonOutcome};
use crate::session::prepare_codex_session;
use crate::usage::{consume_reset_credit, fetch_codex_usage_api, scan_local_rollout_usage};

pub struct CodexAdapter {
    http: reqwest::Client,
    defs: Arc<ProvidersConfig>,
}

impl CodexAdapter {
    pub fn new(http: reqwest::Client, defs: Arc<ProvidersConfig>) -> Self {
        Self { http, defs }
    }
}

#[async_trait]
impl ProviderAdapter for CodexAdapter {
    fn id(&self) -> ProviderId {
        ProviderId::Codex
    }

    fn display_name(&self) -> &'static str {
        "Codex"
    }

    fn supports_reset_credits(&self) -> bool {
        true
    }

    async fn capture_active(&self) -> Result<Option<CapturedCredential>> {
        let home = resolve_codex_home();
        let Some(val) = read_auth_json(&home)? else {
            return Ok(None);
        };
        Ok(Some(to_captured_credential(val, &self.defs)?))
    }

    async fn detect_active_identity(&self) -> Result<Option<ActiveIdentity>> {
        let Some(cap) = self.capture_active().await? else {
            return Ok(None);
        };
        Ok(Some(ActiveIdentity {
            account_id: cap.summary.id,
            email: cap.summary.email,
        }))
    }

    async fn apply_active(
        &self,
        _account: &AccountSummary,
        secret: &SecretBlob,
        opts: &SwitchOptions,
    ) -> Result<SwitchEffect> {
        let home = resolve_codex_home();
        let prev = read_auth_json(&home).ok().flatten();

        if let Err(e) = write_auth_json(&home, &secret.payload) {
            if let Some(p) = prev {
                let _ = write_auth_json(&home, &p);
            }
            return Err(e);
        }

        let outcome = coordinate_codex_daemon(&home, opts.no_restart_daemon).await;
        Ok(SwitchEffect {
            message: Some("Updated ~/.codex/auth.json".into()),
            daemon_restarted: outcome == DaemonOutcome::Restarted,
            daemon_reloaded: outcome == DaemonOutcome::Reloaded,
        })
    }

    async fn clear_active(&self) -> Result<()> {
        let home = resolve_codex_home();
        delete_auth_json(&home)
    }

    async fn refresh_secret(
        &self,
        _account: &AccountSummary,
        _secret: &SecretBlob,
    ) -> Result<Option<SecretBlob>> {
        // Codex CLI manages refresh tokens internally when running
        Ok(None)
    }

    async fn login(&self, opts: &LoginOptions) -> Result<CapturedCredential> {
        let scratch = tempfile::tempdir()?;
        let mut cmd = Command::new("codex");
        cmd.arg("login");
        if opts.device_auth {
            cmd.arg("--device-auth");
        }
        let status = cmd
            .env("CODEX_HOME", scratch.path())
            .status()
            .await
            .map_err(|e| CoreError::CommandFailed {
                cmd: "codex".into(),
                message: e.to_string(),
            })?;

        if !status.success() {
            return Err(CoreError::CommandFailed {
                cmd: "codex login".into(),
                message: format!("exited with status {status}"),
            });
        }

        let val = read_auth_json(scratch.path())?.ok_or_else(|| {
            CoreError::Provider("codex login finished but wrote no auth.json".into())
        })?;
        let mut cap = to_captured_credential(val, &self.defs)?;
        if let Some(alias) = &opts.alias {
            cap.summary.alias = Some(alias.clone());
        }
        Ok(cap)
    }

    async fn fetch_usage(
        &self,
        _account: &AccountSummary,
        secret: &SecretBlob,
        skip_api: bool,
    ) -> Result<UsageSnapshot> {
        if skip_api {
            return Ok(scan_local_rollout_usage(&resolve_codex_home()));
        }
        let parsed = parse_codex_auth_value(&secret.payload, &self.defs)?;
        let Some(access_token) = parsed.access_token else {
            return Ok(UsageSnapshot::default());
        };
        fetch_codex_usage_api(
            &self.http,
            &self.defs,
            &access_token,
            parsed.chatgpt_account_id.as_deref(),
        )
        .await
    }

    async fn redeem_reset_credit(
        &self,
        _account: &AccountSummary,
        secret: &SecretBlob,
        credit_id: Option<&str>,
    ) -> Result<ResetCreditResult> {
        let parsed = parse_codex_auth_value(&secret.payload, &self.defs)?;
        let access_token = parsed
            .access_token
            .ok_or_else(|| CoreError::Provider("Codex account has no OAuth access token".into()))?;

        let snap = fetch_codex_usage_api(
            &self.http,
            &self.defs,
            &access_token,
            parsed.chatgpt_account_id.as_deref(),
        )
        .await?;

        let target_credit_id = if let Some(cid) = credit_id {
            cid.to_string()
        } else {
            snap.reset_credits
                .iter()
                .filter(|c| c.status.eq_ignore_ascii_case("available"))
                .min_by_key(|c| c.expires_at.unwrap_or(i64::MAX))
                .map(|c| c.id.clone())
                .ok_or_else(|| CoreError::Provider("no available reset credits to redeem".into()))?
        };

        consume_reset_credit(
            &self.http,
            &self.defs,
            &access_token,
            parsed.chatgpt_account_id.as_deref(),
            &target_credit_id,
        )
        .await
    }

    async fn prepare_session(
        &self,
        _account: &AccountSummary,
        secret: &SecretBlob,
        session_dir: &Path,
        opts: &SessionOptions,
    ) -> Result<PreparedSession> {
        prepare_codex_session(&secret.payload, session_dir, opts)
    }
}
