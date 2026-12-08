use std::path::Path;

use aes_gcm::{
    aead::{Aead, Payload},
    Aes256Gcm, KeyInit, Nonce,
};
use auth_switch_core::{
    error::{CoreError, Result},
    provider::CapturedCredential,
    providers_config::ProvidersConfig,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Deserialize;

use crate::{
    installation::read_installation_id,
    read_optional,
    token::{parse_token_file, to_captured_credential},
};

const PREFIX: &str = "agy-auth-encrypted:v1:";

#[derive(Deserialize)]
struct Registry {
    version: u32,
    accounts: Option<Vec<Account>>,
}

#[derive(Deserialize)]
struct Account {
    id: String,
    alias: Option<String>,
    #[serde(default)]
    has_desktop: bool,
    #[serde(default)]
    has_cli: bool,
}

pub fn import_from_agy_auth(dir: &Path, defs: &ProvidersConfig) -> Result<Vec<CapturedCredential>> {
    let registry: Registry = serde_json::from_slice(&std::fs::read(dir.join("registry.json"))?)?;
    if !matches!(registry.version, 1 | 2) {
        return Err(CoreError::InvalidArgument(
            "unsupported agy-auth registry version".into(),
        ));
    }
    let snapshots = dir.join("accounts");
    let mut cipher = None;
    let mut result = Vec::new();
    for account in registry.accounts.unwrap_or_default() {
        if account.id.is_empty()
            || !account
                .id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(CoreError::InvalidArgument(
                "invalid agy-auth account ID".into(),
            ));
        }
        let raw = read_optional(&snapshots.join(format!("{}.json", account.id)))?;
        let Some(raw) = raw else {
            if account.has_desktop && !account.has_cli {
                continue;
            }
            return Err(CoreError::Provider(
                "agy-auth registry references a missing CLI snapshot".into(),
            ));
        };
        let text = std::str::from_utf8(&raw).unwrap_or_default().trim();
        let plain;
        let raw = if let Some(encoded) = text.strip_prefix(PREFIX) {
            if cipher.is_none() {
                let key = std::fs::read_to_string(dir.join("encryption.key"))?;
                let bytes = STANDARD
                    .decode(key.trim())
                    .map_err(|_| invalid_snapshot())?;
                cipher = Some(Aes256Gcm::new_from_slice(&bytes).map_err(|_| invalid_snapshot())?);
            }
            let data = STANDARD
                .decode(encoded.split(['\r', '\n']).collect::<String>())
                .map_err(|_| invalid_snapshot())?;
            if data.len() < 12 + 16 {
                return Err(invalid_snapshot());
            }
            let (nonce, ciphertext) = data.split_at(12);
            let nonce = Nonce::from(<[u8; 12]>::try_from(nonce).map_err(|_| invalid_snapshot())?);
            plain = cipher
                .as_ref()
                .expect("snapshot key loaded")
                .decrypt(
                    &nonce,
                    Payload {
                        msg: ciphertext,
                        aad: PREFIX.as_bytes(),
                    },
                )
                .map_err(|_| invalid_snapshot())?;
            &plain
        } else {
            &raw
        };
        let id = read_installation_id(&snapshots.join(format!("{}.installation_id", account.id)));
        let mut captured = to_captured_credential(parse_token_file(raw)?, id, defs)?;
        captured.summary.alias = account.alias;
        result.push(captured);
    }
    Ok(result)
}

fn invalid_snapshot() -> CoreError {
    CoreError::Provider("invalid agy-auth snapshot or encryption key".into())
}
