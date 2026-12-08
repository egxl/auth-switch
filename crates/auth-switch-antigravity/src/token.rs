use auth_switch_core::{
    error::{CoreError, Result},
    provider::{AccountSummary, AuthMode, CapturedCredential, ProviderId, SecretBlob},
    providers_config::ProvidersConfig,
    vault::sha256_hex,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::installation::new_installation_id;

#[derive(Clone, Deserialize, Serialize)]
pub struct AgyToken {
    pub access_token: String,
    #[serde(default = "default_bearer")]
    pub token_type: String,
    #[serde(default)]
    pub refresh_token: String,
    #[serde(default)]
    pub expiry: String,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

fn default_bearer() -> String {
    "Bearer".into()
}

fn default_consumer() -> String {
    "consumer".into()
}

#[derive(Clone, Deserialize, Serialize)]
pub struct AgyTokenFile {
    pub token: AgyToken,
    #[serde(default = "default_consumer")]
    pub auth_method: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_token_email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wif_provider: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub saved_wif_provider: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_tier: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tier_display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub writer_id: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Clone, Deserialize, Serialize)]
pub struct AgySecretPayload {
    pub token_file: AgyTokenFile,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub installation_id: Option<String>,
}

impl AgySecretPayload {
    pub fn from_secret(secret: &SecretBlob) -> Result<Self> {
        if secret.provider != ProviderId::Antigravity {
            return Err(CoreError::InvalidArgument(
                "expected an Antigravity secret".into(),
            ));
        }
        let payload = if secret.payload.get("token_file").is_some() {
            serde_json::from_value(secret.payload.clone())?
        } else {
            Self {
                token_file: serde_json::from_value(secret.payload.clone())?,
                installation_id: None,
            }
        };
        payload.token_file.validate()?;
        Ok(payload)
    }

    pub fn into_secret(self) -> Result<SecretBlob> {
        Ok(SecretBlob {
            provider: ProviderId::Antigravity,
            payload: serde_json::to_value(self)?,
        })
    }
}

#[derive(Default, Deserialize)]
pub struct Claims {
    pub email: Option<String>,
    pub sub: Option<String>,
    pub exp: Option<i64>,
}

/// These claims provide display and local deduplication metadata.
pub fn oidc_claims(jwt: &str) -> Option<Claims> {
    let mut parts = jwt.split('.');
    parts.next()?;
    let payload = parts.next()?;
    parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()
}

pub(crate) fn nonempty(value: &str) -> Option<&str> {
    let value = value.trim();
    (!value.is_empty()).then_some(value)
}

pub(crate) fn timestamp(value: &str) -> Option<i64> {
    Some(DateTime::parse_from_rfc3339(value.trim()).ok()?.timestamp())
}

impl AgyTokenFile {
    pub(crate) fn consumer() -> Self {
        Self {
            token: AgyToken {
                access_token: String::new(),
                token_type: default_bearer(),
                refresh_token: String::new(),
                expiry: String::new(),
                extra: Map::new(),
            },
            auth_method: default_consumer(),
            id_token: None,
            id_token_email: None,
            wif_provider: None,
            saved_wif_provider: None,
            project_id: None,
            region: None,
            user_tier: None,
            tier_display_name: None,
            writer_id: None,
            extra: Map::new(),
        }
    }

    fn validate(&self) -> Result<()> {
        if nonempty(&self.token.access_token).is_none()
            && nonempty(&self.token.refresh_token).is_none()
        {
            return Err(CoreError::Provider(
                "Antigravity token file contains no credentials".into(),
            ));
        }
        Ok(())
    }

    pub fn is_gcp(&self) -> bool {
        self.auth_method.trim().eq_ignore_ascii_case("gcp")
    }

    pub fn is_expired(&self, skew_secs: i64) -> bool {
        self.token.access_token.trim().is_empty()
            || timestamp(&self.token.expiry)
                .is_some_and(|expiry| expiry <= Utc::now().timestamp().saturating_add(skew_secs))
    }
}

pub fn parse_token_file(raw: &[u8]) -> Result<AgyTokenFile> {
    let file: AgyTokenFile = serde_json::from_slice(raw)?;
    file.validate()?;
    Ok(file)
}

pub fn to_captured_credential(
    token_file: AgyTokenFile,
    installation_id: Option<String>,
    defs: &ProvidersConfig,
) -> Result<CapturedCredential> {
    token_file.validate()?;
    let claims = token_file
        .id_token
        .as_deref()
        .and_then(oidc_claims)
        .unwrap_or_default();
    let base = claims
        .sub
        .as_deref()
        .and_then(nonempty)
        .or_else(|| nonempty(&token_file.token.refresh_token))
        .unwrap_or(&token_file.token.access_token);
    let project = token_file
        .project_id
        .as_deref()
        .and_then(nonempty)
        .filter(|_| token_file.is_gcp());
    let digest = match project {
        Some(project) => sha256_hex(format!("{base}:gcp:{project}").as_bytes()),
        None => sha256_hex(base.as_bytes()),
    };
    let plan = token_file
        .tier_display_name
        .as_deref()
        .and_then(nonempty)
        .map(str::to_owned)
        .or_else(|| {
            token_file
                .user_tier
                .as_deref()
                .and_then(|tier| defs.normalize_antigravity_tier(tier))
        })
        .or_else(|| token_file.is_gcp().then(|| "PayGo".into()));

    Ok(CapturedCredential {
        summary: AccountSummary {
            id: format!("antigravity:{}", &digest[..10]),
            provider: ProviderId::Antigravity,
            email: claims
                .email
                .as_deref()
                .and_then(nonempty)
                .or_else(|| token_file.id_token_email.as_deref().and_then(nonempty))
                .map(str::to_owned),
            account_name: project.map(str::to_owned),
            alias: None,
            plan,
            auth_mode: AuthMode::OAuth,
            priority: None,
            threshold_override: None,
            disabled: false,
            quarantined_reason: None,
            access_token_expires_at: timestamp(&token_file.token.expiry),
            plan_expires_at: None,
            created_at: Utc::now().timestamp(),
            last_used_at: None,
        },
        secret: AgySecretPayload {
            token_file,
            installation_id: Some(installation_id.unwrap_or_else(new_installation_id)),
        }
        .into_secret()?,
    })
}
