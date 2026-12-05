use std::collections::HashMap;
use std::path::Path;

use serde_json::Value;

use auth_switch_core::error::Result;
use auth_switch_core::provider::{PreparedSession, SessionOptions};

use crate::auth_json::{resolve_codex_home, write_auth_json};

pub fn prepare_codex_session(
    auth_json: &Value,
    session_dir: &Path,
    opts: &SessionOptions,
) -> Result<PreparedSession> {
    std::fs::create_dir_all(session_dir)?;
    write_auth_json(session_dir, auth_json)?;

    let mut notes = Vec::new();
    let default_home = resolve_codex_home();

    if opts.share_config && default_home.exists() {
        for file in ["config.toml", "AGENTS.md"] {
            let src = default_home.join(file);
            let dst = session_dir.join(file);
            if src.exists() && !dst.exists() {
                if let Err(e) = std::fs::copy(&src, &dst) {
                    notes.push(format!("Could not copy {file}: {e}"));
                }
            }
        }
        let skills_src = default_home.join("skills");
        let skills_dst = session_dir.join("skills");
        if skills_src.exists() && !skills_dst.exists() {
            #[cfg(unix)]
            let _ = std::os::unix::fs::symlink(&skills_src, &skills_dst);
            #[cfg(windows)]
            let _ = std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &skills_dst.to_string_lossy(),
                    &skills_src.to_string_lossy(),
                ])
                .output();
        }
    }

    let mut env_overrides = HashMap::new();
    env_overrides.insert(
        "CODEX_HOME".into(),
        session_dir.to_string_lossy().to_string(),
    );

    Ok(PreparedSession {
        binary: "codex".into(),
        env_overrides,
        session_dir: session_dir.to_path_buf(),
        notes,
    })
}
