use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use argon2::Argon2;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use fs2::FileExt;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{CoreError, Result};
use crate::provider::{AccountSummary, ProviderId, SecretBlob};

const KEYRING_SERVICE: &str = "auth-switch";
const PROBE_ACCOUNT: &str = "__auth_switch_probe__";
const BACKUP_CREDENTIALS_KEY: &str = "__auth_switch_backup__";
pub const BACKUP_MIRROR_PIN_KEY: &str = "__auth_switch_backup_mirror__";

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

    fn lock_writes(&self) -> Result<std::fs::File> {
        let lock_path = self.path.with_extension("enc.lock");
        if let Some(parent) = lock_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(lock_path)?;
        lock.lock_exclusive()?;
        Ok(lock)
    }
}

impl SecretVault for EncryptedFileVault {
    fn get_secret(&self, account_id: &str) -> Result<Option<SecretBlob>> {
        let map = self.load_map()?;
        Ok(map.secrets.get(account_id).cloned())
    }

    fn set_secret(&self, account_id: &str, secret: &SecretBlob) -> Result<()> {
        let _lock = self.lock_writes()?;
        let mut map = self.load_map()?;
        map.secrets.insert(account_id.to_string(), secret.clone());
        self.save_map(&map)
    }

    fn delete_secret(&self, account_id: &str) -> Result<()> {
        let _lock = self.lock_writes()?;
        let mut map = self.load_map()?;
        map.secrets.remove(account_id);
        self.save_map(&map)
    }

    fn backend_name(&self) -> &'static str {
        "encrypted-file"
    }
}

pub enum HybridVault {
    Keyring {
        keyring: OsKeyringVault,
        config_dir: PathBuf,
    },
    File(EncryptedFileVault),
}

impl HybridVault {
    pub fn open(config_dir: &Path) -> Result<Self> {
        if std::env::var("AUTH_SWITCH_FORCE_FILE_VAULT").as_deref() != Ok("1")
            && OsKeyringVault::is_available()
        {
            Ok(Self::Keyring {
                keyring: OsKeyringVault,
                config_dir: config_dir.to_path_buf(),
            })
        } else {
            let pass = EncryptedFileVault::default_passphrase_for_dir(config_dir)?;
            Ok(Self::File(EncryptedFileVault::new(
                config_dir.join("vault.enc"),
                pass,
            )))
        }
    }

    fn open_overflow_vault(config_dir: &Path) -> Result<EncryptedFileVault> {
        let pass = EncryptedFileVault::default_passphrase_for_dir(config_dir)?;
        Ok(EncryptedFileVault::new(config_dir.join("vault.enc"), pass))
    }
}

fn is_keyring_size_limit_error(err: &CoreError) -> bool {
    let CoreError::Vault(msg) = err else {
        return false;
    };
    let lower = msg.to_ascii_lowercase();
    lower.contains("longer than platform limit")
        || lower.contains("too long")
        || lower.contains("too large")
}

fn set_with_overflow(
    primary: &dyn SecretVault,
    overflow: &EncryptedFileVault,
    account_id: &str,
    secret: &SecretBlob,
) -> Result<()> {
    match primary.set_secret(account_id, secret) {
        Ok(()) => {
            if overflow.path.exists() {
                let _ = overflow.delete_secret(account_id);
            }
            Ok(())
        }
        Err(err) if is_keyring_size_limit_error(&err) => {
            overflow.set_secret(account_id, secret)?;
            let _ = primary.delete_secret(account_id);
            Ok(())
        }
        Err(err) => Err(err),
    }
}

impl SecretVault for HybridVault {
    fn get_secret(&self, account_id: &str) -> Result<Option<SecretBlob>> {
        match self {
            Self::Keyring {
                keyring,
                config_dir,
            } => {
                if let Some(secret) = keyring.get_secret(account_id)? {
                    return Ok(Some(secret));
                }
                if config_dir.join("vault.enc").exists() {
                    return Self::open_overflow_vault(config_dir)?.get_secret(account_id);
                }
                Ok(None)
            }
            Self::File(v) => v.get_secret(account_id),
        }
    }

    fn set_secret(&self, account_id: &str, secret: &SecretBlob) -> Result<()> {
        match self {
            Self::Keyring {
                keyring,
                config_dir,
            } => {
                let overflow = Self::open_overflow_vault(config_dir)?;
                set_with_overflow(keyring, &overflow, account_id, secret)
            }
            Self::File(v) => v.set_secret(account_id, secret),
        }
    }

    fn delete_secret(&self, account_id: &str) -> Result<()> {
        match self {
            Self::Keyring {
                keyring,
                config_dir,
            } => {
                keyring.delete_secret(account_id)?;
                if config_dir.join("vault.enc").exists() {
                    Self::open_overflow_vault(config_dir)?.delete_secret(account_id)?;
                }
                Ok(())
            }
            Self::File(v) => v.delete_secret(account_id),
        }
    }

    fn backend_name(&self) -> &'static str {
        match self {
            Self::Keyring { keyring, .. } => keyring.backend_name(),
            Self::File(v) => v.backend_name(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportedAccountEntry {
    pub summary: AccountSummary,
    pub secret: SecretBlob,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_sessions: Option<crate::credential_sessions::CredentialSessions>,
}

impl ExportedAccountEntry {
    pub fn from_vault_secret(summary: AccountSummary, secret: SecretBlob) -> Result<Self> {
        use crate::credential_sessions::CredentialSessions;
        if !CredentialSessions::is_encoded(&secret) {
            return Ok(Self {
                summary,
                secret,
                credential_sessions: None,
            });
        }
        let sessions = CredentialSessions::decode(secret.clone())?;
        Ok(Self {
            summary,
            secret: sessions
                .selected()
                .map(|s| s.secret.clone())
                .unwrap_or(secret),
            credential_sessions: Some(sessions),
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortableBundlePayload {
    pub exported_at: i64,
    pub accounts: Vec<ExportedAccountEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupCredentials {
    pub pin: String,
    pub passphrase: String,
}

/// Store PIN and bundle passphrase under a reserved key that is never exported as an account.
pub fn set_backup_credentials(vault: &dyn SecretVault, creds: &BackupCredentials) -> Result<()> {
    if creds.pin.trim().is_empty() {
        return Err(CoreError::InvalidArgument(
            "backup PIN cannot be empty".into(),
        ));
    }
    if creds.passphrase.is_empty() {
        return Err(CoreError::InvalidArgument(
            "backup passphrase cannot be empty".into(),
        ));
    }
    let blob = SecretBlob {
        provider: ProviderId::Claude,
        payload: serde_json::to_value(creds)?,
    };
    vault.set_secret(BACKUP_CREDENTIALS_KEY, &blob)
}

pub fn get_backup_credentials(vault: &dyn SecretVault) -> Result<Option<BackupCredentials>> {
    let Some(blob) = vault.get_secret(BACKUP_CREDENTIALS_KEY)? else {
        return Ok(None);
    };
    let creds = serde_json::from_value(blob.payload)
        .map_err(|e| CoreError::Vault(format!("invalid backup credentials: {e}")))?;
    Ok(Some(creds))
}

pub fn delete_backup_credentials(vault: &dyn SecretVault) -> Result<()> {
    vault.delete_secret(BACKUP_CREDENTIALS_KEY)
}

/// Remove the keyring availability probe entry if present so no `auth-switch` entries remain.
pub fn delete_keyring_probe() -> Result<()> {
    if std::env::var("AUTH_SWITCH_FORCE_FILE_VAULT").as_deref() == Ok("1") {
        return Ok(());
    }
    if OsKeyringVault::is_available() {
        OsKeyringVault.delete_secret(PROBE_ACCOUNT)?;
    }
    Ok(())
}

/// Remove the auth-switch config directory and its parent `auth-switch` root if applicable.
pub fn wipe_config_dirs(config_dir: &Path) -> Result<()> {
    if config_dir.exists() {
        std::fs::remove_dir_all(config_dir)?;
    }
    if config_dir.file_name() == Some(std::ffi::OsStr::new("config")) {
        if let Some(parent) = config_dir.parent() {
            if parent.file_name() == Some(std::ffi::OsStr::new("auth-switch")) && parent.exists() {
                let _ = std::fs::remove_dir_all(parent);
            }
        }
    }
    Ok(())
}

pub fn encrypt_bundle_bytes(payload: &PortableBundlePayload, passphrase: &str) -> Result<Vec<u8>> {
    if passphrase.is_empty() {
        return Err(CoreError::InvalidArgument(
            "export passphrase cannot be empty".into(),
        ));
    }
    let json_bytes = serde_json::to_vec(payload)?;
    let envelope = encrypt_envelope_bytes(&json_bytes, passphrase)?;
    Ok(envelope.into_bytes())
}

pub fn decrypt_bundle_bytes(raw: &str, passphrase: &str) -> Result<PortableBundlePayload> {
    let bytes = decrypt_envelope_bytes(raw, passphrase)?;
    serde_json::from_slice(&bytes).map_err(|_| CoreError::InvalidBundleOrPassphrase)
}

pub fn export_bundle(path: &Path, payload: &PortableBundlePayload, passphrase: &str) -> Result<()> {
    let envelope_bytes = encrypt_bundle_bytes(payload, passphrase)?;
    write_private_file(path, &envelope_bytes)
}

pub fn import_bundle(path: &Path, passphrase: &str) -> Result<PortableBundlePayload> {
    let raw = std::fs::read_to_string(path)?;
    decrypt_bundle_bytes(&raw, passphrase)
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
    use std::io::Write;

    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(bytes)?;
    tmp.persist(path).map_err(|error| error.error)?;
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
                credential_sessions: None,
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

    #[test]
    fn backup_credentials_roundtrip_and_bytes_bundle() {
        let dir = tempfile::tempdir().unwrap();
        let vault = EncryptedFileVault::new(dir.path().join("vault.enc"), "test-secret-key");
        assert!(get_backup_credentials(&vault).unwrap().is_none());

        let creds = BackupCredentials {
            pin: "123456".into(),
            passphrase: "bundle-passphrase".into(),
        };
        set_backup_credentials(&vault, &creds).unwrap();
        assert_eq!(get_backup_credentials(&vault).unwrap(), Some(creds));

        let payload = PortableBundlePayload {
            exported_at: 1_700_000_999,
            accounts: vec![ExportedAccountEntry {
                summary: sample_summary(),
                secret: sample_secret(),
                credential_sessions: None,
            }],
        };
        let bytes = encrypt_bundle_bytes(&payload, "bundle-passphrase").unwrap();
        let raw = String::from_utf8(bytes).unwrap();
        let decoded = decrypt_bundle_bytes(&raw, "bundle-passphrase").unwrap();
        assert_eq!(decoded.accounts.len(), 1);
        assert_eq!(decoded.accounts[0].summary.id, "claude:acct-1");

        delete_backup_credentials(&vault).unwrap();
        assert!(get_backup_credentials(&vault).unwrap().is_none());
    }

    #[test]
    fn oversized_secret_overflows_to_encrypted_file_vault() {
        struct SizeLimitedVault;
        impl SecretVault for SizeLimitedVault {
            fn get_secret(&self, _id: &str) -> Result<Option<SecretBlob>> {
                Ok(None)
            }
            fn set_secret(&self, _id: &str, _secret: &SecretBlob) -> Result<()> {
                Err(CoreError::Vault(
                    "Attribute 'password encoded as UTF-16' is longer than platform limit of 2560 chars".into(),
                ))
            }
            fn delete_secret(&self, _id: &str) -> Result<()> {
                Ok(())
            }
            fn backend_name(&self) -> &'static str {
                "mock-keyring"
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let overflow = EncryptedFileVault::new(dir.path().join("vault.enc"), "test-key");
        let big = SecretBlob {
            provider: ProviderId::Codex,
            payload: serde_json::json!({ "id_token": "x".repeat(4000) }),
        };
        set_with_overflow(&SizeLimitedVault, &overflow, "codex:big", &big).unwrap();
        let loaded = overflow.get_secret("codex:big").unwrap().unwrap();
        assert_eq!(loaded.payload["id_token"].as_str().unwrap().len(), 4000);
    }
}
