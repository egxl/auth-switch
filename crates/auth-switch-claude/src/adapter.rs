use std::path::Path;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::Utc;
use tokio::process::Command;

use auth_switch_core::error::{CoreError, Result};
use auth_switch_core::provider::{
    AccountSummary, ActiveIdentity, AuthMode, CapturedCredential, LoginOptions, PreparedSession,
    ProviderAdapter, ProviderId, SecretBlob, SessionOptions, SwitchEffect, SwitchOptions,
    UsageSnapshot,
};
use auth_switch_core::providers_config::ClaudeProviderDefs;

use crate::credentials::{
    delete_live_credentials, extract_claude_identity, read_live_credentials, read_oauth_account,
    resolve_claude_config_dir, resolve_claude_global_config_path, write_live_credentials,
    write_oauth_account, ClaudeCredentialPayload,
};
use crate::locks::acquire_claude_locks;
use crate::oauth::{probe_usage, RefreshGate};
use crate::session::prepare_claude_session;

pub struct ClaudeAdapter {
    http: reqwest::Client,
    defs: Arc<ClaudeProviderDefs>,
    fable_probe: bool,
    refresh_gate: RefreshGate,
}

impl ClaudeAdapter {
    pub fn new(http: reqwest::Client, defs: Arc<ClaudeProviderDefs>, fable_probe: bool) -> Self {
        Self {
            http,
            defs,
            fable_probe,
            refresh_gate: RefreshGate::default(),
        }
    }

    pub fn capture_from_dir(
        config_dir: &Path,
        global_cfg: &Path,
    ) -> Result<Option<CapturedCredential>> {
        let Some(creds) = read_live_credentials(config_dir)? else {
            return Ok(None);
        };
        let oauth_account = read_oauth_account(global_cfg)?;
        let (id, email, plan, expires_at) = extract_claude_identity(&creds, oauth_account.as_ref());

        let payload = ClaudeCredentialPayload {
            credentials_json: creds,
            oauth_account,
        };

        Ok(Some(CapturedCredential {
            summary: AccountSummary {
                id,
                provider: ProviderId::Claude,
                email,
                account_name: None,
                alias: None,
                plan,
                auth_mode: AuthMode::OAuth,
                priority: None,
                threshold_override: None,
                disabled: false,
                quarantined_reason: None,
                access_token_expires_at: expires_at,
                plan_expires_at: None,
                created_at: Utc::now().timestamp(),
                last_used_at: None,
            },
            secret: SecretBlob {
                provider: ProviderId::Claude,
                payload: serde_json::to_value(payload)?,
            },
        }))
    }
}

#[async_trait]
impl ProviderAdapter for ClaudeAdapter {
    fn id(&self) -> ProviderId {
        ProviderId::Claude
    }

    fn display_name(&self) -> &'static str {
        "Claude Code"
    }

    async fn capture_active(&self) -> Result<Option<CapturedCredential>> {
        Self::capture_from_dir(
            &resolve_claude_config_dir(),
            &resolve_claude_global_config_path(),
        )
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
        let config_dir = resolve_claude_config_dir();
        let global_cfg = resolve_claude_global_config_path();
        let _locks = acquire_claude_locks(&config_dir, &global_cfg)?;

        let prev_creds = read_live_credentials(&config_dir)?;
        let prev_oauth = read_oauth_account(&global_cfg)?;
        if let Some(expected) = &opts.expected_live {
            let actual =
                Self::capture_from_dir(&config_dir, &global_cfg)?.map(|cap| cap.secret.payload);
            if actual != expected.as_ref().map(|secret| secret.payload.clone()) {
                return Err(CoreError::Provider(
                    "live Claude credentials changed during switch".into(),
                ));
            }
        }

        let payload: ClaudeCredentialPayload = serde_json::from_value(secret.payload.clone())?;

        if let Err(e) = write_live_credentials(&config_dir, &payload.credentials_json) {
            // A failed atomic write leaves the old credentials in place.
            return Err(e);
        }

        if let Err(e) = write_oauth_account(&global_cfg, payload.oauth_account.as_ref()) {
            if read_live_credentials(&config_dir).ok().flatten().as_ref()
                == Some(&payload.credentials_json)
            {
                if let Some(pc) = prev_creds {
                    let _ = write_live_credentials(&config_dir, &pc);
                } else {
                    let _ = delete_live_credentials(&config_dir);
                }
            }
            if read_oauth_account(&global_cfg).ok() == Some(payload.oauth_account.clone()) {
                let _ = write_oauth_account(&global_cfg, prev_oauth.as_ref());
            }
            return Err(e);
        }

        Ok(SwitchEffect {
            message: Some("Updated live Claude Code credentials".into()),
            ..Default::default()
        })
    }

    async fn clear_active(&self) -> Result<()> {
        let config_dir = resolve_claude_config_dir();
        let global_cfg = resolve_claude_global_config_path();
        let _locks = acquire_claude_locks(&config_dir, &global_cfg)?;
        delete_live_credentials(&config_dir)?;
        if global_cfg.exists() {
            write_oauth_account(&global_cfg, None)?;
        }
        Ok(())
    }

    async fn refresh_secret(
        &self,
        account: &AccountSummary,
        secret: &SecretBlob,
    ) -> Result<Option<SecretBlob>> {
        let mut payload: ClaudeCredentialPayload = serde_json::from_value(secret.payload.clone())?;
        if let Some(updated_creds) = self
            .refresh_gate
            .refresh_oauth_token(
                &account.id,
                &self.http,
                &self.defs,
                &payload.credentials_json,
            )
            .await?
        {
            payload.credentials_json = updated_creds;
            Ok(Some(SecretBlob {
                provider: ProviderId::Claude,
                payload: serde_json::to_value(payload)?,
            }))
        } else {
            Ok(None)
        }
    }

    async fn login(&self, opts: &LoginOptions) -> Result<CapturedCredential> {
        let scratch = tempfile::tempdir()?;
        let status = Command::new("claude")
            .arg("auth")
            .arg("login")
            .env("CLAUDE_CONFIG_DIR", scratch.path())
            .status()
            .await
            .map_err(|e| CoreError::CommandFailed {
                cmd: "claude".into(),
                message: e.to_string(),
            })?;

        if !status.success() {
            return Err(CoreError::CommandFailed {
                cmd: "claude auth login".into(),
                message: format!("exited with status {status}"),
            });
        }

        let mut captured =
            Self::capture_from_dir(scratch.path(), &scratch.path().join(".claude.json"))?
                .ok_or_else(|| {
                    CoreError::Provider(
                        "claude auth login finished but wrote no credentials".into(),
                    )
                })?;
        if let Some(alias) = &opts.alias {
            captured.summary.alias = Some(alias.clone());
        }
        Ok(captured)
    }

    async fn fetch_usage(
        &self,
        _account: &AccountSummary,
        secret: &SecretBlob,
        skip_api: bool,
    ) -> Result<UsageSnapshot> {
        if skip_api {
            return Ok(UsageSnapshot::default());
        }
        let payload: ClaudeCredentialPayload = serde_json::from_value(secret.payload.clone())?;
        let access_token = payload
            .credentials_json
            .get("claudeAiOauth")
            .and_then(|o| o.get("accessToken"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| CoreError::Provider("missing Claude accessToken".into()))?;

        probe_usage(&self.http, &self.defs, access_token, self.fable_probe).await
    }

    async fn prepare_session(
        &self,
        _account: &AccountSummary,
        secret: &SecretBlob,
        session_dir: &Path,
        opts: &SessionOptions,
    ) -> Result<PreparedSession> {
        let payload: ClaudeCredentialPayload = serde_json::from_value(secret.payload.clone())?;
        prepare_claude_session(&payload, session_dir, opts)
    }
}
