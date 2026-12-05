use std::fs::{File, OpenOptions};
use std::path::Path;

use fs2::FileExt;

use auth_switch_core::error::Result;

pub struct ClaudeLockGuard {
    _cred_lock: File,
    _cfg_lock: File,
}

pub fn acquire_claude_locks(
    config_dir: &Path,
    global_config_path: &Path,
) -> Result<ClaudeLockGuard> {
    std::fs::create_dir_all(config_dir)?;
    if let Some(parent) = global_config_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let cred_lock = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(config_dir.join(".credentials.lock"))?;
    cred_lock.lock_exclusive()?;

    let cfg_lock = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(global_config_path.with_extension("json.lock"))?;
    cfg_lock.lock_exclusive()?;

    Ok(ClaudeLockGuard {
        _cred_lock: cred_lock,
        _cfg_lock: cfg_lock,
    })
}
