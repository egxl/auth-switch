use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use argon2::Argon2;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{CoreError, Result};
use crate::provider::{AccountSummary, SecretBlob};

const KEYRING_SERVICE: &str = "auth-switch";
const PROBE_ACCOUNT: &str = "__auth_switch_probe__";

pub trait SecretVault: Send + Sync {
    fn get_secret(&self, account_id: &str) -> Result<Option<SecretBlob>>;
    fn set_secret(&self, account_id: &str, secret: &SecretBlob) -> Result<()>;
    fn delete_secret(&self, account_id: &str) -> Result<()>;
    fn backend_name(&self) -> &'static str;
}

pub struct OsKeyringVault;

impl OsKeyringVault {
    pub fn is_available() -> bool {
        static PROBE: OnceLock<bool> = OnceLock::new();
        *PROBE.get_or_init(|| {
            let Ok(entry) = keyring::Entry::new(KEYRING_SERVICE, PROBE_ACCOUNT) else {
                return false;
            };
            match entry.get_password() {
                Ok(_) | Err(keyring::Error::NoEntry) => true,
                Err(_) => false,
            }
        })
    }
}

impl SecretVault for OsKeyringVault {
    fn get_secret(&self, account_id: &str) -> Result<Option<SecretBlob>> {
        let entry = keyring::Entry::new(KEYRING_SERVICE, account_id)
            .map_err(|e| CoreError::Vault(e.to_string()))?;
        match entry.get_password() {
            Ok(raw) => Ok(Some(serde_json::from_str(&raw)?)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(CoreError::Vault(e.to_string())),
        }
    }

    fn set_secret(&self, account_id: &str, secret: &SecretBlob) -> Result<()> {
        let entry = keyring::Entry::new(KEYRING_SERVICE, account_id)
            .map_err(|e| CoreError::Vault(e.to_string()))?;
        let raw = serde_json::to_string(secret)?;
        entry
            .set_password(&raw)
            .map_err(|e| CoreError::Vault(e.to_string()))
    }

    fn delete_secret(&self, account_id: &str) -> Result<()> {
        let entry = keyring::Entry::new(KEYRING_SERVICE, account_id)
            .map_err(|e| CoreError::Vault(e.to_string()))?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(CoreError::Vault(e.to_string())),
        }
    }

    fn backend_name(&self) -> &'static str {
        "os-keyring"
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EncryptedEnvelope {
    format: String,
    kdf: String,
    cipher: String,
    salt: String,
    nonce: String,
    ciphertext: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct VaultFileMap {
    secrets: HashMap<String, SecretBlob>,
}

pub struct EncryptedFileVault {
    path: PathBuf,
    passphrase: String,
}

impl EncryptedFileVault {
    pub fn new(path: PathBuf, passphrase: impl Into<String>) -> Self {
        Self {
            path,
            passphrase: passphrase.into(),
        }
    }

    pub fn default_passphrase_for_dir(config_dir: &Path) -> Result<String> {
        if let Ok(env_key) = std::env::var("AUTH_SWITCH_VAULT_KEY") {
            if !env_key.trim().is_empty() {
                return Ok(env_key);
            }
        }
        let key_file = config_dir.join(".vault.key");
        if key_file.exists() {
            return Ok(std::fs::read_to_string(&key_file)?.trim().to_string());
        }
        if let Some(parent) = key_file.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut bytes);
        let key = B64.encode(bytes);
        write_private_file(&key_file, key.as_bytes())?;
        Ok(key)
    }

    fn load_map(&self) -> Result<VaultFileMap> {
        if !self.path.exists() {
            return Ok(VaultFileMap::default());
        }
        let raw = std::fs::read_to_string(&self.path)?;
        let bytes = decrypt_envelope_bytes(&raw, &self.passphrase)?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    fn save_map(&self, map: &VaultFileMap) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let plaintext = serde_json::to_vec(map)?;
        let env = encrypt_envelope_bytes(&plaintext, &self.passphrase)?;
        write_private_file(&self.path, env.as_bytes())
    }
}

impl SecretVault for EncryptedFileVault {
    fn get_secret(&self, account_id: &str) -> Result<Option<SecretBlob>> {
        let map = self.load_map()?;
        Ok(map.secrets.get(account_id).cloned())
    }

    fn set_secret(&self, account_id: &str, secret: &SecretBlob) -> Result<()> {
        let mut map = self.load_map()?;
        map.secrets.insert(account_id.to_string(), secret.clone());
        self.save_map(&map)
    }

    fn delete_secret(&self, account_id: &str) -> Result<()> {
        let mut map = self.load_map()?;
        map.secrets.remove(account_id);
        self.save_map(&map)
    }

    fn backend_name(&self) -> &'static str {
        "encrypted-file"
    }
}

pub enum HybridVault {
    Keyring(OsKeyringVault),
    File(EncryptedFileVault),
}

impl HybridVault {
    pub fn open(config_dir: &Path) -> Result<Self> {
        if std::env::var("AUTH_SWITCH_FORCE_FILE_VAULT").as_deref() != Ok("1")
            && OsKeyringVault::is_available()
        {
            Ok(Self::Keyring(OsKeyringVault))
        } else {
            let pass = EncryptedFileVault::default_passphrase_for_dir(config_dir)?;
            Ok(Self::File(EncryptedFileVault::new(
                config_dir.join("vault.enc"),
                pass,
            )))
        }
    }
}

impl SecretVault for HybridVault {
    fn get_secret(&self, account_id: &str) -> Result<Option<SecretBlob>> {
        match self {
            Self::Keyring(v) => v.get_secret(account_id),
            Self::File(v) => v.get_secret(account_id),
        }
    }

    fn set_secret(&self, account_id: &str, secret: &SecretBlob) -> Result<()> {
        match self {
            Self::Keyring(v) => v.set_secret(account_id, secret),
            Self::File(v) => v.set_secret(account_id, secret),
        }
    }

    fn delete_secret(&self, account_id: &str) -> Result<()> {
        match self {
            Self::Keyring(v) => v.delete_secret(account_id),
            Self::File(v) => v.delete_secret(account_id),
        }
    }

    fn backend_name(&self) -> &'static str {
        match self {
            Self::Keyring(v) => v.backend_name(),
            Self::File(v) => v.backend_name(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportedAccountEntry {
    pub summary: AccountSummary,
    pub secret: SecretBlob,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortableBundlePayload {
    pub exported_at: i64,
    pub accounts: Vec<ExportedAccountEntry>,
}

pub fn export_bundle(path: &Path, payload: &PortableBundlePayload, passphrase: &str) -> Result<()> {
    if passphrase.is_empty() {
        return Err(CoreError::InvalidArgument(
            "export passphrase cannot be empty".into(),
        ));
    }
    let json_bytes = serde_json::to_vec(payload)?;
    let envelope = encrypt_envelope_bytes(&json_bytes, passphrase)?;
    write_private_file(path, envelope.as_bytes())
}

pub fn import_bundle(path: &Path, passphrase: &str) -> Result<PortableBundlePayload> {
    let raw = std::fs::read_to_string(path)?;
    let bytes = decrypt_envelope_bytes(&raw, passphrase)?;
    serde_json::from_slice(&bytes).map_err(|_| CoreError::InvalidBundleOrPassphrase)
}

fn derive_key(passphrase: &str, salt: &[u8]) -> Result<[u8; 32]> {
    let mut key = [0u8; 32];
    Argon2::default()
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|e| CoreError::Vault(format!("key derivation failed: {e}")))?;
    Ok(key)
}

fn encrypt_envelope_bytes(plaintext: &[u8], passphrase: &str) -> Result<String> {
    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 12];
    let mut rng = rand::thread_rng();
    rng.fill_bytes(&mut salt);
    rng.fill_bytes(&mut nonce_bytes);

    let key = derive_key(passphrase, &salt)?;
    let cipher = ChaCha20Poly1305::new_from_slice(&key)
        .map_err(|e| CoreError::Vault(format!("cipher init failed: {e}")))?;
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), plaintext)
        .map_err(|e| CoreError::Vault(format!("encryption failed: {e}")))?;

    let env = EncryptedEnvelope {
        format: "aswb-v1".into(),
        kdf: "argon2id".into(),
        cipher: "chacha20poly1305".into(),
        salt: B64.encode(salt),
        nonce: B64.encode(nonce_bytes),
        ciphertext: B64.encode(ciphertext),
    };
    Ok(serde_json::to_string_pretty(&env)?)
}

fn decrypt_envelope_bytes(raw: &str, passphrase: &str) -> Result<Vec<u8>> {
    let env: EncryptedEnvelope =
        serde_json::from_str(raw).map_err(|_| CoreError::InvalidBundleOrPassphrase)?;
    if env.format != "aswb-v1" {
        return Err(CoreError::InvalidBundleOrPassphrase);
    }
    let salt = B64
        .decode(&env.salt)
        .map_err(|_| CoreError::InvalidBundleOrPassphrase)?;
    let nonce_bytes = B64
        .decode(&env.nonce)
        .map_err(|_| CoreError::InvalidBundleOrPassphrase)?;
    let ciphertext = B64
        .decode(&env.ciphertext)
        .map_err(|_| CoreError::InvalidBundleOrPassphrase)?;
    if nonce_bytes.len() != 12 {
        return Err(CoreError::InvalidBundleOrPassphrase);
    }

    let key = derive_key(passphrase, &salt)?;
    let cipher =
        ChaCha20Poly1305::new_from_slice(&key).map_err(|_| CoreError::InvalidBundleOrPassphrase)?;
    cipher
        .decrypt(Nonce::from_slice(&nonce_bytes), ciphertext.as_ref())
        .map_err(|_| CoreError::InvalidBundleOrPassphrase)
}

pub fn write_private_file(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

pub fn sha256_hex(input: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::{AuthMode, ProviderId};

    fn sample_secret() -> SecretBlob {
        SecretBlob {
            provider: ProviderId::Claude,
            payload: serde_json::json!({"accessToken": "sk-ant-test-123"}),
        }
    }

    fn sample_summary() -> AccountSummary {
        AccountSummary {
            id: "claude:acct-1".into(),
            provider: ProviderId::Claude,
            email: Some("user@example.com".into()),
            account_name: None,
            alias: Some("work".into()),
            plan: Some("max".into()),
            auth_mode: AuthMode::OAuth,
            priority: Some(1),
            threshold_override: None,
            disabled: false,
            quarantined_reason: None,
            access_token_expires_at: None,
            plan_expires_at: None,
            created_at: 1_700_000_000,
            last_used_at: None,
        }
    }

    #[test]
    fn encrypted_file_vault_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let vault = EncryptedFileVault::new(dir.path().join("vault.enc"), "test-secret-key");
        assert!(vault.get_secret("claude:acct-1").unwrap().is_none());

        vault.set_secret("claude:acct-1", &sample_secret()).unwrap();
        let loaded = vault.get_secret("claude:acct-1").unwrap().unwrap();
        assert_eq!(loaded.payload["accessToken"], "sk-ant-test-123");

        vault.delete_secret("claude:acct-1").unwrap();
        assert!(vault.get_secret("claude:acct-1").unwrap().is_none());
    }

    #[test]
    fn portable_bundle_export_import_and_wrong_passphrase() {
        let dir = tempfile::tempdir().unwrap();
        let bundle_path = dir.path().join("backup.aswb");
        let payload = PortableBundlePayload {
            exported_at: 1_700_000_123,
            accounts: vec![ExportedAccountEntry {
                summary: sample_summary(),
                secret: sample_secret(),
            }],
        };

        export_bundle(&bundle_path, &payload, "correct-horse-battery").unwrap();

        let err = import_bundle(&bundle_path, "wrong-passphrase").unwrap_err();
        assert!(matches!(err, CoreError::InvalidBundleOrPassphrase));

        let restored = import_bundle(&bundle_path, "correct-horse-battery").unwrap();
        assert_eq!(restored.accounts.len(), 1);
        assert_eq!(restored.accounts[0].summary.id, "claude:acct-1");
        assert_eq!(
            restored.accounts[0].secret.payload["accessToken"],
            "sk-ant-test-123"
        );
    }
}
