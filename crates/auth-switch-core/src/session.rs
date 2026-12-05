use std::path::{Path, PathBuf};
use std::process::Command;

use crate::error::{CoreError, Result};
use crate::provider::PreparedSession;
use crate::registry::Registry;

pub struct SessionManager {
    sessions_root: PathBuf,
}

impl SessionManager {
    pub fn new(config_dir: &Path) -> Self {
        Self {
            sessions_root: config_dir.join("sessions"),
        }
    }

    pub fn session_dir_for(&self, account_id: &str) -> PathBuf {
        let sanitized: String = account_id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        self.sessions_root.join(sanitized)
    }

    /// Find the nearest mapped ancestor directory in `Registry::directory_mappings`.
    pub fn resolve_mapped_account(reg: &Registry, cwd: &Path) -> Option<String> {
        let canonical = std::fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
        let mut current: Option<&Path> = Some(canonical.as_path());
        while let Some(dir) = current {
            let key = normalize_dir_key(dir);
            if let Some(acc_id) = reg.directory_mappings.get(&key) {
                return Some(acc_id.clone());
            }
            current = dir.parent();
        }
        None
    }

    pub fn normalize_dir_key(dir: &Path) -> String {
        normalize_dir_key(dir)
    }

    pub fn spawn_prepared(prepared: &PreparedSession, extra_args: &[String]) -> Result<i32> {
        for note in &prepared.notes {
            eprintln!("[auth-switch] {note}");
        }
        let mut cmd = Command::new(&prepared.binary);
        cmd.args(extra_args);
        for (k, v) in &prepared.env_overrides {
            cmd.env(k, v);
        }
        let status = cmd.status().map_err(|e| CoreError::CommandFailed {
            cmd: prepared.binary.clone(),
            message: e.to_string(),
        })?;
        Ok(status.code().unwrap_or(1))
    }
}

fn normalize_dir_key(dir: &Path) -> String {
    let resolved = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let s = resolved.to_string_lossy().to_string();
    #[cfg(windows)]
    {
        s.strip_prefix(r"\\?\").unwrap_or(&s).to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        s
    }
}
