use std::{collections::HashMap, path::Path};

use auth_switch_core::{
    error::Result,
    provider::{PreparedSession, SessionOptions},
    vault::write_private_file,
};

use crate::{
    installation::{new_installation_id, normalize_installation_id, write_installation_id},
    settings::sync_settings,
    token::AgySecretPayload,
};

pub fn prepare_antigravity_session(
    payload: &AgySecretPayload,
    session_dir: &Path,
    _opts: &SessionOptions,
) -> Result<PreparedSession> {
    let directory = session_dir.join(".gemini/antigravity-cli");
    let token_path = directory.join("antigravity-oauth-token");
    let settings_path = directory.join("settings.json");
    let token = &payload.token_file;
    sync_settings(
        &settings_path,
        &token.auth_method,
        token.project_id.as_deref(),
        token.region.as_deref(),
    )?;
    let id = payload
        .installation_id
        .as_deref()
        .and_then(normalize_installation_id)
        .unwrap_or_else(new_installation_id);
    write_installation_id(&directory.join("installation_id"), &id)?;
    write_private_file(&token_path, &serde_json::to_vec_pretty(token)?)?;

    let home_var = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    Ok(PreparedSession {
        binary: "agy".into(),
        env_overrides: HashMap::from([
            (home_var.into(), session_dir.to_string_lossy().into_owned()),
            ("AGY_AUTH_STORAGE".into(), "file".into()),
            (
                "AGY_AUTH_AGY_TOKEN_FILE".into(),
                token_path.to_string_lossy().into_owned(),
            ),
            (
                "AGY_AUTH_AGY_SETTINGS_FILE".into(),
                settings_path.to_string_lossy().into_owned(),
            ),
        ]),
        session_dir: session_dir.to_owned(),
        notes: vec![
            "agy may prioritize an available OS keyring over the session token file.".into(),
        ],
    })
}
