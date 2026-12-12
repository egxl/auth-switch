use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::{CoreError, Result};
use crate::provider::{ProviderId, SecretBlob};
use crate::vault::{sha256_hex, SecretVault};

const SESSION_KEY: &str = "auth_switch_credential_sessions_v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialSession {
    pub id: String,
    pub label: Option<String>,
    pub access_token_expires_at: Option<i64>,
    pub secret: SecretBlob,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CredentialSessions {
    selected: Option<String>,
    sessions: Vec<CredentialSession>,
    #[serde(default)]
    removed: Vec<String>,
}

impl CredentialSessions {
    pub(crate) fn is_encoded(secret: &SecretBlob) -> bool {
        secret.payload.get(SESSION_KEY).is_some()
    }

    pub fn decode(secret: SecretBlob) -> Result<Self> {
        match secret.payload.get(SESSION_KEY) {
            Some(value) => Ok(serde_json::from_value(value.clone())?),
            None => Ok(Self::from_secret(secret)),
        }
    }

    pub fn load(vault: &dyn SecretVault, id: &str) -> Result<Self> {
        match vault.get_secret(id)? {
            Some(secret) => Self::decode(secret),
            None => Ok(Self::default()),
        }
    }

    pub fn save(&self, vault: &dyn SecretVault, id: &str, provider: ProviderId) -> Result<()> {
        vault.set_secret(id, &self.to_secret(provider)?)
    }

    pub fn to_secret(&self, provider: ProviderId) -> Result<SecretBlob> {
        let mut payload = serde_json::Map::new();
        payload.insert(SESSION_KEY.into(), serde_json::to_value(self)?);
        Ok(SecretBlob {
            provider,
            payload: payload.into(),
        })
    }

    pub fn from_secret(secret: SecretBlob) -> Self {
        let mut sessions = Self::default();
        sessions.capture(secret, None);
        sessions
    }

    pub fn selected(&self) -> Option<&CredentialSession> {
        self.sessions
            .iter()
            .find(|session| Some(&session.id) == self.selected.as_ref())
    }

    pub fn sessions(&self) -> &[CredentialSession] {
        &self.sessions
    }

    pub fn session_mut(&mut self, id: &str) -> Option<&mut CredentialSession> {
        self.sessions.iter_mut().find(|session| session.id == id)
    }

    pub fn replace_if_unchanged(
        &mut self,
        id: &str,
        expected: &SecretBlob,
        replacement: SecretBlob,
    ) -> Result<()> {
        let saved = self
            .session_mut(id)
            .filter(|s| {
                s.secret.provider == expected.provider && s.secret.payload == expected.payload
            })
            .ok_or_else(|| {
                CoreError::Provider("credential session changed concurrently; retry".into())
            })?;
        saved.access_token_expires_at = access_expiry(&replacement);
        saved.secret = replacement;
        Ok(())
    }

    pub fn capture(&mut self, secret: SecretBlob, expires_at: Option<i64>) {
        let id = fingerprint(&secret);
        let expires_at = expires_at.or_else(|| access_expiry(&secret));
        if let Some(existing) = self
            .sessions
            .iter_mut()
            .find(|s| s.id == id || same_login(&s.secret, &secret))
        {
            // An older token can still match the session's original ID after rotation.
            if same_login(&existing.secret, &secret) {
                existing.secret = secret;
                existing.access_token_expires_at = expires_at;
            }
            self.selected = Some(existing.id.clone());
            return;
        }
        self.removed.retain(|removed| removed != &id);
        self.selected = Some(id.clone());
        self.sessions.push(CredentialSession {
            id,
            label: None,
            access_token_expires_at: expires_at,
            secret,
        });
    }

    /// Capture an active Claude login whose refresh token may have rotated outside us.
    /// A changed token cannot identify a session when multiple logins are saved.
    pub fn capture_live_claude(
        &mut self,
        secret: SecretBlob,
        expires_at: Option<i64>,
    ) -> Result<()> {
        let matches = self
            .sessions
            .iter()
            .filter(|s| same_login(&s.secret, &secret))
            .count();
        if matches > 1 {
            return Err(CoreError::Provider(
                "ambiguous Claude credential session".into(),
            ));
        }
        if let Some(existing) = self
            .sessions
            .iter()
            .find(|s| same_login(&s.secret, &secret))
        {
            if existing.secret.payload != secret.payload
                && !matches!((existing.access_token_expires_at, expires_at.or_else(|| access_expiry(&secret))), (Some(old), Some(new)) if new > old)
            {
                return Err(CoreError::Provider(
                    "cannot determine whether live Claude credentials are newer".into(),
                ));
            }
        }
        if matches == 1 || self.sessions.is_empty() {
            self.capture(secret, expires_at);
            return Ok(());
        }
        Err(CoreError::Provider(
            "Claude refresh token changed; its session lineage cannot be verified".into(),
        ))
    }

    /// Explicitly add a distinct login without replacing a tracked credential.
    pub fn capture_new_session(
        &mut self,
        secret: SecretBlob,
        expires_at: Option<i64>,
    ) -> Result<()> {
        let id = fingerprint(&secret);
        if self
            .sessions
            .iter()
            .any(|s| s.id == id || same_login(&s.secret, &secret))
        {
            return Err(CoreError::Provider(
                "credential already belongs to a saved session".into(),
            ));
        }
        self.capture(secret, expires_at);
        Ok(())
    }

    pub fn merge(&mut self, incoming: Self) {
        let preferred = incoming.selected;
        for session in incoming.sessions {
            if self.removed.contains(&session.id)
                || self.sessions.iter().any(|local| {
                    local.id == session.id || same_login(&local.secret, &session.secret)
                })
            {
                continue;
            }
            self.sessions.push(session);
        }
        for id in incoming.removed {
            if !self.removed.contains(&id) && !self.sessions.iter().any(|s| s.id == id) {
                self.removed.push(id);
            }
        }
        if self.selected().is_none() {
            self.selected = preferred
                .filter(|id| self.sessions.iter().any(|s| &s.id == id))
                .or_else(|| self.sessions.first().map(|s| s.id.clone()));
        }
    }

    fn resolve(&self, selector: &str) -> Result<usize> {
        if let Some(index) = self.sessions.iter().position(|s| s.id == selector) {
            return Ok(index);
        }
        let mut matches = self.sessions.iter().enumerate().filter(|(_, s)| {
            s.label.as_deref() == Some(selector)
                || (!selector.is_empty() && s.id.starts_with(selector))
        });
        match (matches.next(), matches.next()) {
            (Some((index, _)), None) => Ok(index),
            (None, _) => Err(CoreError::InvalidArgument(format!(
                "unknown session '{selector}'"
            ))),
            _ => Err(CoreError::InvalidArgument(format!(
                "ambiguous session '{selector}'"
            ))),
        }
    }

    pub fn rename(&mut self, selector: &str, label: &str) -> Result<()> {
        let index = self.resolve(selector)?;
        let label = label.trim();
        if label.is_empty() || label.chars().any(char::is_control) {
            return Err(CoreError::InvalidArgument(
                "session label must be nonempty and printable".into(),
            ));
        }
        if self.sessions.iter().enumerate().any(|(i, s)| {
            i != index && (s.label.as_deref() == Some(label) || s.id.starts_with(label))
        }) {
            return Err(CoreError::InvalidArgument(format!(
                "session label '{label}' is already in use"
            )));
        }
        self.sessions[index].label = Some(label.into());
        Ok(())
    }

    pub fn select(&mut self, selector: &str) -> Result<()> {
        let index = self.resolve(selector)?;
        self.selected = Some(self.sessions[index].id.clone());
        Ok(())
    }

    pub fn remove(&mut self, selector: &str) -> Result<()> {
        let index = self.resolve(selector)?;
        let removed = self.sessions.remove(index);
        let credential_id = fingerprint(&removed.secret);
        if credential_id != removed.id && !self.removed.contains(&credential_id) {
            self.removed.push(credential_id);
        }
        self.removed.push(removed.id.clone());
        if self.selected.as_ref() == Some(&removed.id) {
            self.selected = self.sessions.last().map(|s| s.id.clone());
        }
        Ok(())
    }
}

pub fn selected_secret(vault: &dyn SecretVault, account_id: &str) -> Result<Option<SecretBlob>> {
    Ok(CredentialSessions::load(vault, account_id)?
        .selected()
        .map(|s| s.secret.clone()))
}

fn fingerprint(secret: &SecretBlob) -> String {
    let mut bytes = format!("auth-switch credential session v1 {}", secret.provider).into_bytes();
    if let Some(token) = refresh_token(secret) {
        bytes.extend(b" refresh token ");
        bytes.extend(token.bytes());
    } else {
        bytes.extend(b" payload ");
        bytes.extend(secret.payload.to_string().bytes());
    }
    sha256_hex(&bytes)
}

fn refresh_token(secret: &SecretBlob) -> Option<&str> {
    let paths = match secret.provider {
        ProviderId::Claude => [
            "/credentials_json/claudeAiOauth/refreshToken",
            "/claudeAiOauth/refreshToken",
        ],
        ProviderId::Codex => ["/tokens/refresh_token", "/refresh_token"],
        ProviderId::Antigravity => ["/token_file/token/refresh_token", "/token/refresh_token"],
    };
    paths.iter().find_map(|path| {
        secret
            .payload
            .pointer(path)?
            .as_str()
            .filter(|v| !v.is_empty())
    })
}

fn same_login(a: &SecretBlob, b: &SecretBlob) -> bool {
    a.provider == b.provider
        && (a.payload == b.payload
            || refresh_token(a).is_some_and(|token| Some(token) == refresh_token(b)))
}

pub fn access_expiry(secret: &SecretBlob) -> Option<i64> {
    let payload = &secret.payload;
    match secret.provider {
        ProviderId::Claude => payload
            .pointer("/credentials_json/claudeAiOauth/expiresAt")
            .or_else(|| payload.pointer("/claudeAiOauth/expiresAt"))?
            .as_i64()
            .map(|time| {
                if time > 10_000_000_000 {
                    time / 1000
                } else {
                    time
                }
            }),
        ProviderId::Codex => {
            use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
            let jwt = payload.pointer("/tokens/access_token")?.as_str()?;
            let claims: serde_json::Value =
                serde_json::from_slice(&URL_SAFE_NO_PAD.decode(jwt.split('.').nth(1)?).ok()?)
                    .ok()?;
            claims.get("exp")?.as_i64()
        }
        ProviderId::Antigravity => {
            let expiry = payload
                .pointer("/token_file/token/expiry")
                .or_else(|| payload.pointer("/token/expiry"))?
                .as_str()?;
            DateTime::parse_from_rfc3339(expiry.trim())
                .ok()
                .map(|time| time.with_timezone(&Utc).timestamp())
        }
    }
}
