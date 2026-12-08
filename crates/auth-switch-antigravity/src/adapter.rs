use std::{
    io::{self, Write},
    path::Path,
    sync::Arc,
};

use async_trait::async_trait;
use auth_switch_core::{
    error::{CoreError, Result},
    provider::{
        AccountSummary, ActiveIdentity, CapturedCredential, LoginOptions, PreparedSession,
        ProviderAdapter, ProviderId, SecretBlob, SessionOptions, SwitchEffect, SwitchOptions,
        UsageSnapshot,
    },
    providers_config::ProvidersConfig,
};
use chrono::{DateTime, Utc};
use reqwest::Client;

use crate::{
    installation::read_installation_id,
    oauth::{self, TokenResponse},
    session::prepare_antigravity_session,
    storage::Storage,
    token::{nonempty, to_captured_credential, AgySecretPayload, AgyTokenFile},
    usage::fetch_antigravity_usage,
};

pub struct AntigravityAdapter {
    http: Client,
    defs: Arc<ProvidersConfig>,
}

impl AntigravityAdapter {
    pub fn new(http: Client, defs: Arc<ProvidersConfig>) -> Self {
        Self { http, defs }
    }

    async fn refresh(&self, token: &mut AgyTokenFile) -> Result<bool> {
        if !token.is_expired(30) || nonempty(&token.token.refresh_token).is_none() {
            return Ok(false);
        }
        let response = oauth::refresh_access_token(
            &self.http,
            &self.defs.antigravity,
            &token.token.refresh_token,
            &token.auth_method,
        )
        .await?;
        apply_response(token, response);
        Ok(true)
    }
}

#[async_trait]
impl ProviderAdapter for AntigravityAdapter {
    fn id(&self) -> ProviderId {
        ProviderId::Antigravity
    }

    fn display_name(&self) -> &'static str {
        self.id().display_name()
    }

    async fn capture_active(&self) -> Result<Option<CapturedCredential>> {
        let storage = Storage::resolve(&self.defs.antigravity)?;
        let Some(token) = storage.read_live_token().await? else {
            return Ok(None);
        };
        let id = read_installation_id(&storage.installation_path);
        Ok(Some(to_captured_credential(token, id, &self.defs)?))
    }

    async fn detect_active_identity(&self) -> Result<Option<ActiveIdentity>> {
        Ok(self.capture_active().await?.map(|captured| ActiveIdentity {
            account_id: captured.summary.id,
            email: captured.summary.email,
        }))
    }

    async fn apply_active(
        &self,
        _account: &AccountSummary,
        secret: &SecretBlob,
        _opts: &SwitchOptions,
    ) -> Result<SwitchEffect> {
        let payload = AgySecretPayload::from_secret(secret)?;
        let report = Storage::resolve(&self.defs.antigravity)?
            .activate(&payload)
            .await?;
        let mut message = "Updated Antigravity CLI credentials (restart agy to apply)".to_owned();
        for warning in report.warnings {
            message.push('\n');
            message.push_str(warning);
        }
        Ok(SwitchEffect {
            message: Some(message),
            ..SwitchEffect::default()
        })
    }

    async fn clear_active(&self) -> Result<()> {
        Storage::resolve(&self.defs.antigravity)?
            .clear_live_token()
            .await
    }

    async fn refresh_secret(
        &self,
        _account: &AccountSummary,
        secret: &SecretBlob,
    ) -> Result<Option<SecretBlob>> {
        let mut payload = AgySecretPayload::from_secret(secret)?;
        if self.refresh(&mut payload.token_file).await? {
            return Ok(Some(payload.into_secret()?));
        }
        Ok(None)
    }

    async fn login(&self, opts: &LoginOptions) -> Result<CapturedCredential> {
        if opts.device_auth {
            return Err(CoreError::Unsupported(
                "Antigravity login uses a browser authorization code".into(),
            ));
        }
        let defs = &self.defs.antigravity;
        let (id, secret) = oauth::discover_oauth_client(defs, "consumer")?;
        let state = oauth::new_state();
        let verifier = oauth::new_verifier();
        let url = oauth::build_auth_url(defs, &id, &state, &verifier, "consumer")?;
        eprintln!("Open this URL to sign in to Antigravity:\n{url}");
        eprint!("Paste the authorization code or callback URL: ");
        io::stderr().flush()?;
        let raw = tokio::task::spawn_blocking(|| {
            let mut raw = String::new();
            io::stdin().read_line(&mut raw)?;
            Ok::<_, io::Error>(raw)
        })
        .await
        .map_err(|_| {
            CoreError::Provider("could not read the Antigravity authorization code".into())
        })??;
        let code = oauth::normalize_auth_code(&raw, &state)?;
        let response =
            oauth::exchange_code(&self.http, defs, &id, &secret, &code, &verifier).await?;
        if response
            .refresh_token
            .as_deref()
            .and_then(nonempty)
            .is_none()
        {
            return Err(CoreError::Provider(
                "Google omitted the Antigravity refresh token. Retry and approve offline access."
                    .into(),
            ));
        }
        let mut token = AgyTokenFile::consumer();
        apply_response(&mut token, response);
        let mut captured = to_captured_credential(token, None, &self.defs)?;
        captured.summary.alias.clone_from(&opts.alias);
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
        let mut payload = AgySecretPayload::from_secret(secret)?;
        self.refresh(&mut payload.token_file).await?;
        if nonempty(&payload.token_file.token.access_token).is_none() {
            return Err(CoreError::Provider(
                "Antigravity usage requires an access token".into(),
            ));
        }
        let storage = Storage::resolve(&self.defs.antigravity)?;
        let cache_file = storage
            .token_path
            .with_file_name("cache")
            .join("default_project_id.txt");
        fetch_antigravity_usage(&self.http, &self.defs, &payload.token_file, cache_file).await
    }

    async fn prepare_session(
        &self,
        _account: &AccountSummary,
        secret: &SecretBlob,
        session_dir: &Path,
        opts: &SessionOptions,
    ) -> Result<PreparedSession> {
        prepare_antigravity_session(&AgySecretPayload::from_secret(secret)?, session_dir, opts)
    }
}

fn apply_response(file: &mut AgyTokenFile, response: TokenResponse) {
    file.token.access_token = response.access_token;
    if let Some(kind) = response.token_type.filter(|value| !value.trim().is_empty()) {
        file.token.token_type = kind;
    }
    if let Some(refresh) = response
        .refresh_token
        .filter(|value| !value.trim().is_empty())
    {
        file.token.refresh_token = refresh;
    }
    file.token.expiry = Utc::now()
        .timestamp()
        .checked_add(response.expires_in)
        .and_then(|timestamp| DateTime::from_timestamp(timestamp, 0))
        .map(|expiry| expiry.to_rfc3339())
        .unwrap_or_default();
    if let Some(id_token) = response.id_token.filter(|value| !value.trim().is_empty()) {
        file.id_token = Some(id_token);
    }
}
