use std::path::Path;

use chrono::Utc;
use serde::Deserialize;
use serde_json::Value;

use auth_switch_core::error::Result;
use auth_switch_core::provider::{
    AccountSummary, AuthMode, CapturedCredential, ProviderId, SecretBlob,
};

use crate::credentials::{extract_claude_identity, ClaudeCredentialPayload};

#[derive(Debug, Deserialize)]
struct ClaudeSwapSequence {
    #[serde(default)]
    slots: Vec<ClaudeSwapSlot>,
}

#[derive(Debug, Deserialize)]
struct ClaudeSwapSlot {
    number: u32,
    alias: Option<String>,
    priority: Option<u32>,
    threshold: Option<f64>,
    #[serde(default)]
    disabled: bool,
}

/// Imports accounts from an existing `claude-swap` backup directory (`sequence.json`, `configs/`, `credentials/`).
pub fn import_from_claude_swap(backup_root: &Path) -> Result<Vec<CapturedCredential>> {
    let seq_path = backup_root.join("sequence.json");
    if !seq_path.exists() {
        return Ok(Vec::new());
    }
    let raw = std::fs::read_to_string(&seq_path)?;
    let seq: ClaudeSwapSequence = serde_json::from_str(&raw)?;
    let mut results = Vec::new();

    for slot in seq.slots {
        let cred_path = backup_root
            .join("credentials")
            .join(format!("{}.json", slot.number));
        if !cred_path.exists() {
            continue;
        }
        let creds_json: Value = serde_json::from_str(&std::fs::read_to_string(&cred_path)?)?;

        let cfg_path = backup_root
            .join("configs")
            .join(format!("{}.json", slot.number));
        let oauth_account = if cfg_path.exists() {
            serde_json::from_str::<Value>(&std::fs::read_to_string(&cfg_path)?).ok()
        } else {
            None
        };

        let (id, email, plan, expires_at) =
            extract_claude_identity(&creds_json, oauth_account.as_ref());

        let payload = ClaudeCredentialPayload {
            credentials_json: creds_json,
            oauth_account,
        };

        results.push(CapturedCredential {
            summary: AccountSummary {
                id,
                provider: ProviderId::Claude,
                email,
                account_name: None,
                alias: slot.alias,
                plan,
                auth_mode: AuthMode::OAuth,
                priority: slot.priority,
                threshold_override: slot.threshold,
                disabled: slot.disabled,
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
        });
    }

    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_claude_swap_backup_fixtures() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("credentials")).unwrap();
        std::fs::create_dir_all(dir.path().join("configs")).unwrap();
        std::fs::write(
            dir.path().join("sequence.json"),
            r#"{"slots":[{"number":1,"alias":"main","priority":1,"disabled":false}]}"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("credentials/1.json"),
            r#"{"claudeAiOauth":{"accessToken":"at-1","refreshToken":"rt-1","subscriptionType":"max"}}"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("configs/1.json"),
            r#"{"accountUuid":"uuid-1","emailAddress":"me@claude.dev"}"#,
        )
        .unwrap();

        let imported = import_from_claude_swap(dir.path()).unwrap();
        assert_eq!(imported.len(), 1);
        assert_eq!(imported[0].summary.id, "claude:uuid-1");
        assert_eq!(imported[0].summary.alias.as_deref(), Some("main"));
        assert_eq!(imported[0].summary.email.as_deref(), Some("me@claude.dev"));
    }
}
