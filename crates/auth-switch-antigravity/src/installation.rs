use std::path::Path;

use auth_switch_core::{
    error::{CoreError, Result},
    vault::write_private_file,
};
use uuid::Uuid;

pub fn normalize_installation_id(raw: &str) -> Option<String> {
    let raw = raw.trim();
    let canonical = Uuid::parse_str(raw).ok()?.to_string();
    canonical.eq_ignore_ascii_case(raw).then_some(canonical)
}

pub fn read_installation_id(path: &Path) -> Option<String> {
    normalize_installation_id(&std::fs::read_to_string(path).ok()?)
}

pub fn write_installation_id(path: &Path, id: &str) -> Result<()> {
    let id = normalize_installation_id(id)
        .ok_or_else(|| CoreError::InvalidArgument("invalid Antigravity installation ID".into()))?;
    write_private_file(path, id.as_bytes())
}

pub fn new_installation_id() -> String {
    Uuid::new_v4().to_string()
}
