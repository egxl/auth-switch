use std::path::{Path, PathBuf};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use serde_json::Value;

use auth_switch_core::error::{CoreError, Result};
use auth_switch_core::provider::{
    AccountSummary, AuthMode, CapturedCredential, ProviderId, SecretBlob,
};
use auth_switch_core::providers_config::ProvidersConfig;
use auth_switch_core::vault::{sha256_hex, write_private_file};

pub fn resolve_codex_home() -> PathBuf {
    if let Ok(dir) = std::env::var("CODEX_HOME") {
        if !dir.trim().is_empty() {
            return PathBuf::from(dir);
        }
    }
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    home.join(".codex")
}

pub fn auth_json_path(codex_home: &Path) -> PathBuf {
    codex_home.join("auth.json")
}

pub fn read_auth_json(codex_home: &Path) -> Result<Option<Value>> {
    let path = auth_json_path(codex_home);
    if !path.exists() {
        return Ok(None);
    }
    let raw = std::fs::read_to_string(&path)?;
    if raw.trim().is_empty() {
        return Ok(None);
    }
    Ok(Some(serde_json::from_str(&raw)?))
}

pub fn write_auth_json(codex_home: &Path, auth_json: &Value) -> Result<()> {
    let path = auth_json_path(codex_home);
    let serialized = serde_json::to_string_pretty(auth_json)?;
    write_private_file(&path, serialized.as_bytes())
}

pub fn delete_auth_json(codex_home: &Path) -> Result<()> {
    let path = auth_json_path(codex_home);
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

#[derive(Debug, Clone)]
pub struct ParsedCodexAuth {
    pub account_id: String,
    pub email: Option<String>,
    pub chatgpt_account_id: Option<String>,
    pub chatgpt_user_id: Option<String>,
    pub access_token: Option<String>,
    pub access_token_expires_at: Option<i64>,
    pub plan_expires_at: Option<i64>,
    pub plan: Option<String>,
    pub auth_mode: AuthMode,
}

pub fn parse_codex_auth_value(val: &Value, defs: &ProvidersConfig) -> Result<ParsedCodexAuth> {
    if let Some(api_key) = val.get("OPENAI_API_KEY").and_then(|v| v.as_str()) {
        let trimmed = api_key.trim();
        if !trimmed.is_empty() {
            let hash = sha256_hex(trimmed.as_bytes());
            return Ok(ParsedCodexAuth {
                account_id: format!("codex:apikey-{}", &hash[..16]),
                email: None,
                chatgpt_account_id: None,
                chatgpt_user_id: None,
                access_token: None,
                access_token_expires_at: None,
                plan_expires_at: None,
                plan: Some("api_key".into()),
                auth_mode: AuthMode::ApiKey,
            });
        }
    }

    let tokens = val
        .get("tokens")
        .and_then(|t| t.as_object())
        .ok_or_else(|| {
            CoreError::Provider("Codex auth.json missing 'tokens' or 'OPENAI_API_KEY'".into())
        })?;

    let access_token = tokens
        .get("access_token")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let token_account_id = tokens
        .get("account_id")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let id_token = tokens
        .get("id_token")
        .and_then(|v| v.as_str())
        .ok_or_else(|| CoreError::Provider("Codex auth.json missing 'id_token'".into()))?;

    let claims = decode_jwt_payload(id_token)?;
    let email = claims
        .get("email")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase());

    let auth_ns = claims.get("https://api.openai.com/auth");
    let chatgpt_account_id = auth_ns
        .and_then(|a| a.get("chatgpt_account_id"))
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .or(token_account_id);
    let chatgpt_user_id = auth_ns
        .and_then(|a| a.get("chatgpt_user_id"))
        .and_then(|v| v.as_str())
        .map(str::to_string);

    let plan = auth_ns
        .and_then(|a| a.get("chatgpt_plan_type"))
        .and_then(|v| v.as_str())
        .map(|raw| defs.normalize_codex_plan(raw));

    let plan_expires_at = auth_ns
        .and_then(|a| a.get("chatgpt_subscription_active_until"))
        .and_then(parse_timestamp_value);

    let access_token_expires_at = access_token
        .as_deref()
        .and_then(|at| decode_jwt_payload(at).ok())
        .and_then(|c| c.get("exp").and_then(parse_timestamp_value));

    let account_id = match (&chatgpt_user_id, &chatgpt_account_id) {
        (Some(u), Some(a)) => format!("codex:{u}::{a}"),
        (_, Some(a)) => format!("codex:{a}"),
        (Some(u), None) => format!("codex:{u}"),
        (None, None) => {
            let hash = sha256_hex(id_token.as_bytes());
            format!("codex:jwt-{}", &hash[..16])
        }
    };

    Ok(ParsedCodexAuth {
        account_id,
        email,
        chatgpt_account_id,
        chatgpt_user_id,
        access_token,
        access_token_expires_at,
        plan_expires_at,
        plan,
        auth_mode: AuthMode::OAuth,
    })
}

pub fn to_captured_credential(val: Value, defs: &ProvidersConfig) -> Result<CapturedCredential> {
    let parsed = parse_codex_auth_value(&val, defs)?;
    Ok(CapturedCredential {
        summary: AccountSummary {
            id: parsed.account_id,
            provider: ProviderId::Codex,
            email: parsed.email,
            account_name: None,
            alias: None,
            plan: parsed.plan,
            auth_mode: parsed.auth_mode,
            priority: None,
            threshold_override: None,
            disabled: false,
            quarantined_reason: None,
            access_token_expires_at: parsed.access_token_expires_at,
            plan_expires_at: parsed.plan_expires_at,
            created_at: Utc::now().timestamp(),
            last_used_at: None,
        },
        secret: SecretBlob {
            provider: ProviderId::Codex,
            payload: val,
        },
    })
}

pub fn decode_jwt_payload(jwt: &str) -> Result<Value> {
    let mut parts = jwt.split('.');
    let _header = parts.next();
    let payload_b64 = parts
        .next()
        .ok_or_else(|| CoreError::Provider("invalid JWT format".into()))?;
    let bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|e| CoreError::Provider(format!("invalid JWT base64 payload: {e}")))?;
    Ok(serde_json::from_slice(&bytes)?)
}

fn parse_timestamp_value(v: &Value) -> Option<i64> {
    if let Some(n) = v.as_i64() {
        return Some(if n > 10_000_000_000 { n / 1000 } else { n });
    }
    if let Some(s) = v.as_str() {
        if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
            return Some(dt.timestamp());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_jwt(claims: Value) -> String {
        let h = URL_SAFE_NO_PAD.encode(r#"{"alg":"none"}"#);
        let p = URL_SAFE_NO_PAD.encode(claims.to_string());
        format!("{h}.{p}.sig")
    }

    #[test]
    fn parses_codex_auth_json_and_normalizes_plan() {
        let defs = ProvidersConfig::load_default().unwrap();
        let id_tok = make_jwt(serde_json::json!({
            "email": "User@Example.COM",
            "https://api.openai.com/auth": {
                "chatgpt_account_id": "acct-99",
                "chatgpt_user_id": "user-42",
                "chatgpt_plan_type": "team",
                "chatgpt_subscription_active_until": "2027-01-01T00:00:00Z"
            }
        }));
        let auth = serde_json::json!({
            "auth_mode": "chatgpt",
            "OPENAI_API_KEY": null,
            "tokens": {
                "id_token": id_tok,
                "access_token": make_jwt(serde_json::json!({"exp": 1800000000})),
                "refresh_token": "rt-codex",
                "account_id": "acct-99"
            }
        });

        let parsed = parse_codex_auth_value(&auth, &defs).unwrap();
        assert_eq!(parsed.account_id, "codex:user-42::acct-99");
        assert_eq!(parsed.email.as_deref(), Some("user@example.com"));
        assert_eq!(parsed.plan.as_deref(), Some("business"));
        assert_eq!(parsed.access_token_expires_at, Some(1800000000));
        assert!(parsed.plan_expires_at.is_some());
    }
}
