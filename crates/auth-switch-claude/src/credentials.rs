use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use auth_switch_core::error::{CoreError, Result};
use auth_switch_core::vault::{sha256_hex, write_private_file};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaudeCredentialPayload {
    pub credentials_json: Value,
    pub oauth_account: Option<Value>,
}

pub fn resolve_claude_config_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("CLAUDE_CONFIG_DIR") {
        if !dir.trim().is_empty() {
            return PathBuf::from(dir);
        }
    }
    home_dir().join(".claude")
}

pub fn resolve_claude_global_config_path() -> PathBuf {
    if let Ok(dir) = std::env::var("CLAUDE_CONFIG_DIR") {
        if !dir.trim().is_empty() {
            return PathBuf::from(dir).join(".claude.json");
        }
    }
    home_dir().join(".claude.json")
}

pub fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn credentials_file_path(config_dir: &Path) -> PathBuf {
    config_dir.join(".credentials.json")
}

pub fn read_live_credentials(config_dir: &Path) -> Result<Option<Value>> {
    #[cfg(target_os = "macos")]
    if let Some(val) = read_macos_keychain_claude(config_dir) {
        return Ok(Some(val));
    }

    let path = credentials_file_path(config_dir);
    if !path.exists() {
        return Ok(None);
    }
    let raw = std::fs::read_to_string(&path)?;
    if raw.trim().is_empty() {
        return Ok(None);
    }
    Ok(Some(serde_json::from_str(&raw)?))
}

pub fn write_live_credentials(config_dir: &Path, creds: &Value) -> Result<()> {
    let serialized = serde_json::to_string_pretty(creds)?;

    #[cfg(target_os = "macos")]
    {
        if write_macos_keychain_claude(config_dir, &serialized).is_ok() {
            return Ok(());
        }
    }

    let path = credentials_file_path(config_dir);
    write_private_file(&path, serialized.as_bytes())
}

pub fn delete_live_credentials(config_dir: &Path) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        let svc = keychain_service_name(config_dir);
        let _ = std::process::Command::new("security")
            .args(["delete-generic-password", "-s", &svc])
            .status();
    }

    let path = credentials_file_path(config_dir);
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

pub fn read_oauth_account(global_config_path: &Path) -> Result<Option<Value>> {
    if !global_config_path.exists() {
        return Ok(None);
    }
    let raw = std::fs::read_to_string(global_config_path)?;
    let root: Value = serde_json::from_str(&raw)?;
    Ok(root.get("oauthAccount").cloned())
}

/// Atomically updates `oauthAccount` in `.claude.json` while preserving all other fields.
pub fn write_oauth_account(global_config_path: &Path, oauth_account: Option<&Value>) -> Result<()> {
    let mut root = if global_config_path.exists() {
        let raw = std::fs::read_to_string(global_config_path)?;
        serde_json::from_str::<Value>(&raw).unwrap_or_else(|_| serde_json::json!({}))
    } else {
        serde_json::json!({})
    };

    let obj = root
        .as_object_mut()
        .ok_or_else(|| CoreError::Provider(".claude.json root is not a JSON object".into()))?;
    match oauth_account {
        Some(acc) => {
            obj.insert("oauthAccount".into(), acc.clone());
        }
        None => {
            obj.remove("oauthAccount");
        }
    }

    let out = serde_json::to_string_pretty(&root)?;
    write_private_file(global_config_path, out.as_bytes())
}

pub fn extract_claude_identity(
    creds: &Value,
    oauth_account: Option<&Value>,
) -> (String, Option<String>, Option<String>, Option<i64>) {
    let oauth = creds.get("claudeAiOauth");
    let email = oauth_account
        .and_then(|o| o.get("emailAddress"))
        .and_then(|v| v.as_str())
        .map(str::to_string);

    let uuid = oauth_account
        .and_then(|o| o.get("accountUuid"))
        .and_then(|v| v.as_str())
        .map(str::to_string);

    let plan = oauth
        .and_then(|o| o.get("subscriptionType"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_ascii_lowercase());

    let expires_at = oauth
        .and_then(|o| o.get("expiresAt"))
        .and_then(|v| v.as_i64())
        .map(|ms| if ms > 10_000_000_000 { ms / 1000 } else { ms });

    let stable_id = if let Some(u) = uuid {
        format!("claude:{u}")
    } else if let Some(rt) = oauth
        .and_then(|o| o.get("refreshToken"))
        .and_then(|v| v.as_str())
    {
        format!("claude:rt-{}", &sha256_hex(rt.as_bytes())[..16])
    } else {
        let raw = serde_json::to_string(creds).unwrap_or_default();
        format!("claude:hash-{}", &sha256_hex(raw.as_bytes())[..16])
    };

    (stable_id, email, plan, expires_at)
}

#[cfg(target_os = "macos")]
fn keychain_service_name(config_dir: &Path) -> String {
    let default_dir = home_dir().join(".claude");
    if config_dir == default_dir {
        "Claude Code-credentials".to_string()
    } else {
        let hash = sha256_hex(config_dir.to_string_lossy().as_bytes());
        format!("Claude Code-credentials-{}", &hash[..8])
    }
}

#[cfg(target_os = "macos")]
fn read_macos_keychain_claude(config_dir: &Path) -> Option<Value> {
    let svc = keychain_service_name(config_dir);
    let out = std::process::Command::new("security")
        .args(["find-generic-password", "-s", &svc, "-w"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str(text.trim()).ok()
}

#[cfg(target_os = "macos")]
fn write_macos_keychain_claude(config_dir: &Path, payload: &str) -> Result<()> {
    let svc = keychain_service_name(config_dir);
    let user = std::env::var("USER").unwrap_or_else(|_| "claude".into());
    let status = std::process::Command::new("security")
        .args([
            "add-generic-password",
            "-U",
            "-a",
            &user,
            "-s",
            &svc,
            "-w",
            payload,
        ])
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(CoreError::Provider(
            "failed to write macOS Keychain item".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oauth_account_merge_preserves_other_keys() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join(".claude.json");
        std::fs::write(&cfg, r#"{"theme":"dark","numStartups":42}"#).unwrap();

        let acc = serde_json::json!({"accountUuid": "u-1", "emailAddress": "dev@example.com"});
        write_oauth_account(&cfg, Some(&acc)).unwrap();

        let loaded: Value = serde_json::from_str(&std::fs::read_to_string(&cfg).unwrap()).unwrap();
        assert_eq!(loaded["theme"], "dark");
        assert_eq!(loaded["numStartups"], 42);
        assert_eq!(loaded["oauthAccount"]["emailAddress"], "dev@example.com");
    }
}
