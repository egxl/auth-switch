use std::collections::HashMap;
use std::path::Path;

use auth_switch_core::error::Result;
use auth_switch_core::provider::{PreparedSession, SessionOptions};

use crate::credentials::{
    resolve_claude_config_dir, resolve_claude_global_config_path, write_live_credentials,
    write_oauth_account, ClaudeCredentialPayload,
};

pub fn prepare_claude_session(
    payload: &ClaudeCredentialPayload,
    session_dir: &Path,
    opts: &SessionOptions,
) -> Result<PreparedSession> {
    std::fs::create_dir_all(session_dir)?;
    write_live_credentials(session_dir, &payload.credentials_json)?;
    write_oauth_account(
        &session_dir.join(".claude.json"),
        payload.oauth_account.as_ref(),
    )?;

    let mut notes = Vec::new();
    let default_dir = resolve_claude_config_dir();

    if opts.share_config && default_dir.exists() {
        for item in ["skills", "commands", "agents", "rules"] {
            let src = default_dir.join(item);
            let dst = session_dir.join(item);
            if src.exists() && !dst.exists() {
                if let Err(e) = link_dir(&src, &dst) {
                    notes.push(format!("Could not link {item}/: {e}"));
                }
            }
        }
        for file in ["settings.json", "keybindings.json", "CLAUDE.md"] {
            let src = default_dir.join(file);
            let dst = session_dir.join(file);
            if src.exists() && !dst.exists() && link_file(&src, &dst).is_err() {
                let _ = std::fs::copy(&src, &dst);
            }
        }

        // Mirror user-scope MCP servers from default .claude.json into session .claude.json
        let default_global = resolve_claude_global_config_path();
        if default_global.exists() {
            if let (Ok(def_raw), Ok(sess_raw)) = (
                std::fs::read_to_string(&default_global),
                std::fs::read_to_string(session_dir.join(".claude.json")),
            ) {
                if let (Ok(def_json), Ok(mut sess_json)) = (
                    serde_json::from_str::<serde_json::Value>(&def_raw),
                    serde_json::from_str::<serde_json::Value>(&sess_raw),
                ) {
                    if let Some(mcp) = def_json.get("mcpServers") {
                        if let Some(obj) = sess_json.as_object_mut() {
                            obj.insert("mcpServers".into(), mcp.clone());
                            let _ = std::fs::write(
                                session_dir.join(".claude.json"),
                                serde_json::to_string_pretty(&sess_json).unwrap_or_default(),
                            );
                        }
                    }
                }
            }
        }
    }

    if opts.share_history && default_dir.exists() {
        let projects_src = default_dir.join("projects");
        let projects_dst = session_dir.join("projects");
        if projects_src.exists() && !projects_dst.exists() {
            let _ = link_dir(&projects_src, &projects_dst);
        }
        let hist_src = default_dir.join("history.jsonl");
        let hist_dst = session_dir.join("history.jsonl");
        if hist_src.exists() && !hist_dst.exists() && link_file(&hist_src, &hist_dst).is_err() {
            notes.push(
                "history.jsonl kept per-session (symlinks require Developer Mode on Windows)"
                    .into(),
            );
        }
    }

    let mut env_overrides = HashMap::new();
    env_overrides.insert(
        "CLAUDE_CONFIG_DIR".into(),
        session_dir.to_string_lossy().to_string(),
    );

    Ok(PreparedSession {
        binary: "claude".into(),
        env_overrides,
        session_dir: session_dir.to_path_buf(),
        notes,
    })
}

/// Keep account-private history stable while credentials live in an isolated run directory.
pub fn prepare_private_history(account_dir: &Path, run_dir: &Path) -> Result<()> {
    let projects = account_dir.join("projects");
    std::fs::create_dir_all(&projects)?;
    link_dir(&projects, &run_dir.join("projects"))?;
    let history = account_dir.join("history.jsonl");
    if history.exists() {
        std::fs::copy(history, run_dir.join("history.jsonl"))?;
    }
    Ok(())
}

pub fn save_private_history(account_dir: &Path, run_dir: &Path) -> Result<()> {
    let history = run_dir.join("history.jsonl");
    if history.exists() {
        auth_switch_core::vault::write_private_file(
            &account_dir.join("history.jsonl"),
            &std::fs::read(history)?,
        )?;
    }
    Ok(())
}

fn link_dir(src: &Path, dst: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(src, dst)
    }
    #[cfg(windows)]
    {
        // Directory junctions work without elevated privileges on Windows
        let status = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &dst.to_string_lossy(),
                &src.to_string_lossy(),
            ])
            .output()?;
        if status.status.success() {
            Ok(())
        } else {
            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "mklink /J failed",
            ))
        }
    }
}

fn link_file(src: &Path, dst: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(src, dst)
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_file(src, dst)
    }
}
