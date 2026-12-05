use std::path::Path;

use serde::Deserialize;
use serde_json::Value;

use auth_switch_core::error::Result;
use auth_switch_core::provider::CapturedCredential;
use auth_switch_core::providers_config::ProvidersConfig;
use auth_switch_core::vault::write_private_file;

use crate::auth_json::to_captured_credential;

#[derive(Debug, Deserialize)]
struct CodexAuthRegistry {
    #[serde(default)]
    accounts: Vec<CodexAuthEntry>,
}

#[derive(Debug, Deserialize)]
struct CodexAuthEntry {
    account_key: Option<String>,
    alias: Option<String>,
}

/// Imports accounts from an existing `codex-auth` directory (`registry.json` + `accounts/`).
pub fn import_from_codex_auth(
    codex_auth_root: &Path,
    defs: &ProvidersConfig,
) -> Result<Vec<CapturedCredential>> {
    let mut alias_by_key = std::collections::HashMap::new();
    let reg_path = codex_auth_root.join("registry.json");
    if reg_path.exists() {
        if let Ok(raw) = std::fs::read_to_string(&reg_path) {
            if let Ok(reg) = serde_json::from_str::<CodexAuthRegistry>(&raw) {
                for entry in reg.accounts {
                    if let (Some(k), Some(al)) = (entry.account_key, entry.alias) {
                        alias_by_key.insert(format!("codex:{k}"), al);
                    }
                }
            }
        }
    }

    let accounts_dir = codex_auth_root.join("accounts");
    let scan_dir = if accounts_dir.exists() {
        accounts_dir.as_path()
    } else {
        codex_auth_root
    };

    let mut out = import_auth_folder(scan_dir, defs)?;
    for cap in &mut out {
        if cap.summary.alias.is_none() {
            if let Some(al) = alias_by_key.get(&cap.summary.id) {
                cap.summary.alias = Some(al.clone());
            }
        }
    }
    Ok(out)
}

pub fn import_auth_folder(dir: &Path, defs: &ProvidersConfig) -> Result<Vec<CapturedCredential>> {
    let mut out = Vec::new();
    if dir.is_file() {
        let val: Value = serde_json::from_str(&std::fs::read_to_string(dir)?)?;
        out.push(to_captured_credential(val, defs)?);
        return Ok(out);
    }

    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("json") {
            let Ok(raw) = std::fs::read_to_string(&path) else {
                continue;
            };
            let Ok(val) = serde_json::from_str::<Value>(&raw) else {
                continue;
            };
            if let Ok(cap) = to_captured_credential(val, defs) {
                out.push(cap);
            }
        }
    }
    Ok(out)
}

/// Import flat CLIProxyAPI (`--cpa`) JSON format into standard Codex `auth.json` shape.
pub fn import_cpa_file(path: &Path, defs: &ProvidersConfig) -> Result<CapturedCredential> {
    let raw = std::fs::read_to_string(path)?;
    let cpa: Value = serde_json::from_str(&raw)?;
    let normalized = serde_json::json!({
        "auth_mode": "chatgpt",
        "OPENAI_API_KEY": Value::Null,
        "tokens": {
            "id_token": cpa.get("id_token").cloned().unwrap_or(Value::Null),
            "access_token": cpa.get("access_token").cloned().unwrap_or(Value::Null),
            "refresh_token": cpa.get("refresh_token").cloned().unwrap_or(Value::Null),
            "account_id": cpa.get("account_id").cloned().unwrap_or(Value::Null),
        },
        "last_refresh": cpa.get("last_refresh").cloned().unwrap_or(Value::Null),
    });
    to_captured_credential(normalized, defs)
}

/// Export Codex `auth.json` payload in flat CLIProxyAPI (`--cpa`) JSON format.
pub fn export_cpa_file(path: &Path, auth_json: &Value) -> Result<()> {
    let tokens = auth_json.get("tokens").cloned().unwrap_or(Value::Null);
    let cpa = serde_json::json!({
        "id_token": tokens.get("id_token").cloned().unwrap_or(Value::Null),
        "access_token": tokens.get("access_token").cloned().unwrap_or(Value::Null),
        "refresh_token": tokens.get("refresh_token").cloned().unwrap_or(Value::Null),
        "account_id": tokens.get("account_id").cloned().unwrap_or(Value::Null),
        "last_refresh": auth_json.get("last_refresh").cloned().unwrap_or(Value::Null),
    });
    let serialized = serde_json::to_string_pretty(&cpa)?;
    write_private_file(path, serialized.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;

    #[test]
    fn cpa_roundtrip() {
        let defs = ProvidersConfig::load_default().unwrap();
        let h = URL_SAFE_NO_PAD.encode(r#"{"alg":"none"}"#);
        let p = URL_SAFE_NO_PAD.encode(
            serde_json::json!({
                "email": "cpa@example.com",
                "https://api.openai.com/auth": {
                    "chatgpt_account_id": "a1",
                    "chatgpt_user_id": "u1"
                }
            })
            .to_string(),
        );
        let id_tok = format!("{h}.{p}.sig");

        let dir = tempfile::tempdir().unwrap();
        let cpa_in = dir.path().join("in.cpa.json");
        std::fs::write(
            &cpa_in,
            serde_json::json!({
                "id_token": id_tok,
                "access_token": "at-cpa",
                "refresh_token": "rt-cpa",
                "account_id": "a1"
            })
            .to_string(),
        )
        .unwrap();

        let cap = import_cpa_file(&cpa_in, &defs).unwrap();
        assert_eq!(cap.summary.id, "codex:u1::a1");

        let cpa_out = dir.path().join("out.cpa.json");
        export_cpa_file(&cpa_out, &cap.secret.payload).unwrap();
        let reloaded: Value =
            serde_json::from_str(&std::fs::read_to_string(&cpa_out).unwrap()).unwrap();
        assert_eq!(reloaded["access_token"], "at-cpa");
    }
}
