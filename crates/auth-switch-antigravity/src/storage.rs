use std::{
    fs::{File, OpenOptions},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use auth_switch_core::{
    error::{CoreError, Result},
    providers_config::AntigravityProviderDefs,
    vault::write_private_file,
};
use directories::BaseDirs;

use crate::{
    env_value,
    installation::{new_installation_id, normalize_installation_id, write_installation_id},
    read_optional,
    settings::updated_settings,
    token::{parse_token_file, AgySecretPayload, AgyTokenFile},
};

pub struct Storage {
    pub token_path: PathBuf,
    pub settings_path: PathBuf,
    pub installation_path: PathBuf,
    keyring: Option<(String, String)>,
}

#[derive(Default)]
pub struct WriteSummary {
    pub warnings: Vec<&'static str>,
}

enum KeyringWrite {
    Updated,
    Unavailable,
    Stale,
}

impl Storage {
    pub fn resolve(defs: &AntigravityProviderDefs) -> Result<Self> {
        let token_path = match env_value("AGY_AUTH_AGY_TOKEN_FILE") {
            Some(path) => PathBuf::from(path),
            None => home_directory()?.join(".gemini/antigravity-cli/antigravity-oauth-token"),
        };
        let directory = token_path
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let settings_path = env_value("AGY_AUTH_AGY_SETTINGS_FILE")
            .map(PathBuf::from)
            .unwrap_or_else(|| directory.join("settings.json"));
        let installation_path = directory.join("installation_id");
        let keyring_disabled = env_value("AGY_AUTH_STORAGE").as_deref() == Some("file")
            || (cfg!(target_os = "linux")
                && env_value("DBUS_SESSION_BUS_ADDRESS").is_none()
                && env_value("XDG_RUNTIME_DIR").is_none());
        Ok(Self {
            token_path,
            settings_path,
            installation_path,
            keyring: (!keyring_disabled)
                .then(|| (defs.keyring_service.clone(), defs.keyring_user.clone())),
        })
    }

    pub async fn read_live_token(&self) -> Result<Option<AgyTokenFile>> {
        let result = self.keyring_call(|entry| entry.get_secret()).await;
        let mut invalid_keyring = None;
        if let Some(Ok(value)) = result {
            match parse_token_file(&value) {
                Ok(token) => return Ok(Some(token)),
                Err(error) => invalid_keyring = Some(error),
            }
        }
        match read_optional(&self.token_path)? {
            Some(bytes) => parse_token_file(&bytes).map(Some),
            None => invalid_keyring.map_or(Ok(None), Err),
        }
    }

    pub async fn write_live_token(&self, token: &AgyTokenFile) -> Result<WriteSummary> {
        let lock = Arc::new(self.lock().await?);
        self.write_token(token, &lock).await
    }

    pub async fn clear_live_token(&self) -> Result<()> {
        let lock = Arc::new(self.lock().await?);
        restore_file(&self.token_path, None)?;
        let _ = self
            .keyring_call(move |entry| {
                let _lock = lock;
                match entry.delete_credential() {
                    Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
                    Err(e) => Err(e),
                }
            })
            .await;
        Ok(())
    }

    async fn write_token(&self, token: &AgyTokenFile, lock: &Arc<File>) -> Result<WriteSummary> {
        let data = serde_json::to_vec(token)?;
        let before = read_optional(&self.token_path);
        let file = match &before {
            Ok(_) => write_private_file(&self.token_path, &data),
            Err(error) => Err(CoreError::Provider(format!(
                "could not read the previous Antigravity token file: {error}"
            ))),
        };
        let lock = Arc::clone(lock);
        let keyring = self
            .keyring_call(move |entry| {
                // Keep subsequent switches serialized if the platform call outlives its timeout.
                let _lock = lock;
                let outcome = if entry.set_secret(&data).is_ok() {
                    KeyringWrite::Updated
                } else {
                    match entry.get_secret() {
                        Ok(current) if current == data => KeyringWrite::Updated,
                        Ok(current) if parse_token_file(&current).is_ok() => KeyringWrite::Stale,
                        _ => KeyringWrite::Unavailable,
                    }
                };
                Ok(outcome)
            })
            .await;

        match (file, keyring) {
            (file, Some(Ok(KeyringWrite::Stale))) => {
                if file.is_ok() {
                    restore_file(&self.token_path, before?.as_deref())?;
                }
                Err(CoreError::Provider("Antigravity OS keyring kept its previous credential".into()))
            }
            (Ok(()), Some(Ok(KeyringWrite::Unavailable) | Err(_))) => Ok(WriteSummary {
                warnings: vec!["Could not confirm the OS keyring update. If agy still shows the previous account, check its keyring."],
            }),
            (Err(_), Some(Ok(KeyringWrite::Updated))) => Ok(WriteSummary {
                warnings: vec!["Token file write failed. Updated the OS keyring."],
            }),
            (Ok(()), _) => Ok(WriteSummary::default()),
            (Err(error), _) => Err(error),
        }
    }

    pub(crate) async fn activate(&self, payload: &AgySecretPayload) -> Result<WriteSummary> {
        let lock = Arc::new(self.lock().await?);
        let token = &payload.token_file;
        let settings_before = read_optional(&self.settings_path)?;
        let settings_after = updated_settings(
            settings_before.as_deref(),
            &token.auth_method,
            token.project_id.as_deref(),
            token.region.as_deref(),
        )?;
        let id_before = read_optional(&self.installation_path)?;
        let id = payload
            .installation_id
            .as_deref()
            .and_then(normalize_installation_id)
            .unwrap_or_else(new_installation_id);

        if let Some(bytes) = &settings_after {
            write_private_file(&self.settings_path, bytes)?;
        }
        let result = match write_installation_id(&self.installation_path, &id) {
            Ok(()) => self.write_token(token, &lock).await,
            Err(error) => Err(error),
        };
        if let Err(error) = result {
            let restored_id = restore_file(&self.installation_path, id_before.as_deref());
            let restored_settings = settings_after
                .map(|_| restore_file(&self.settings_path, settings_before.as_deref()))
                .transpose();
            if let Err(restore_error) = restored_id.and(restored_settings.map(|_| ())) {
                return Err(CoreError::Provider(format!(
                    "Antigravity switch failed ({error}) and could not restore local settings ({restore_error})"
                )));
            }
            return Err(error);
        }
        result
    }

    async fn lock(&self) -> Result<File> {
        let directory = self
            .installation_path
            .parent()
            .expect("installation ID directory");
        std::fs::create_dir_all(directory)?;
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(directory.join(".auth-switch.lock"))?;
        tokio::time::timeout(Duration::from_secs(12), async {
            loop {
                match fs2::FileExt::try_lock_exclusive(&lock) {
                    Ok(()) => break Ok(()),
                    Err(error)
                        if error.kind() == std::io::ErrorKind::WouldBlock
                            || error.raw_os_error()
                                == fs2::lock_contended_error().raw_os_error() =>
                    {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                    Err(error) => break Err(error),
                }
            }
        })
        .await
        .map_err(|_| CoreError::Provider("another Antigravity switch is in progress".into()))??;
        Ok(lock)
    }

    async fn keyring_call<T: Send + 'static>(
        &self,
        operation: impl FnOnce(keyring::Entry) -> keyring::Result<T> + Send + 'static,
    ) -> Option<Result<T>> {
        let (service, user) = self.keyring.clone()?;
        let (send, receive) = tokio::sync::oneshot::channel();
        // A stalled platform keyring must also be allowed to outlive Tokio shutdown.
        if let Err(error) = std::thread::Builder::new()
            .name("agy-keyring".into())
            .spawn(move || {
                // agy's Windows backend addresses the UTF-8 blob by <service>:<user>.
                #[cfg(windows)]
                let entry =
                    keyring::Entry::new_with_target(&format!("{service}:{user}"), &service, &user);
                #[cfg(not(windows))]
                let entry = keyring::Entry::new(&service, &user);
                let _ = send.send(entry.and_then(operation));
            })
        {
            return Some(Err(error.into()));
        }
        Some(
            match tokio::time::timeout(Duration::from_secs(5), receive).await {
                Ok(Ok(Ok(value))) => Ok(value),
                _ => Err(CoreError::Provider(
                    "Antigravity OS keyring is unavailable".into(),
                )),
            },
        )
    }
}

fn home_directory() -> Result<PathBuf> {
    let key = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    std::env::var_os(key)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .or_else(|| BaseDirs::new().map(|dirs| dirs.home_dir().to_owned()))
        .ok_or_else(|| CoreError::Provider("cannot locate Antigravity home directory".into()))
}

fn restore_file(path: &Path, before: Option<&[u8]>) -> Result<()> {
    match before {
        Some(bytes) => write_private_file(path, bytes),
        None => match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err.into()),
        },
    }
}
