use std::path::Path;

use auth_switch_core::{error::Result, vault::write_private_file};
use serde_json::{Map, Value};

use crate::{read_optional, token::nonempty};

pub fn sync_settings(
    settings_path: &Path,
    auth_method: &str,
    project_id: Option<&str>,
    region: Option<&str>,
) -> Result<()> {
    let before = read_optional(settings_path)?;
    if let Some(bytes) = updated_settings(before.as_deref(), auth_method, project_id, region)? {
        write_private_file(settings_path, &bytes)?;
    }
    Ok(())
}

pub(crate) fn updated_settings(
    before: Option<&[u8]>,
    auth_method: &str,
    project_id: Option<&str>,
    region: Option<&str>,
) -> Result<Option<Vec<u8>>> {
    let mut settings: Map<String, Value> = before
        .map(serde_json::from_slice)
        .transpose()?
        .unwrap_or_default();
    let project = project_id.and_then(nonempty);
    if auth_method.trim().eq_ignore_ascii_case("gcp") || project.is_some() {
        let gcp = settings
            .entry("gcp")
            .or_insert_with(|| Value::Object(Map::new()));
        if !gcp.is_object() {
            *gcp = Value::Object(Map::new());
        }
        let gcp = gcp.as_object_mut().expect("gcp settings object");
        match project {
            Some(project) => {
                gcp.insert("project".into(), project.into());
            }
            None => {
                gcp.remove("project");
            }
        }
        gcp.insert(
            "location".into(),
            region.and_then(nonempty).unwrap_or("global").into(),
        );
    } else if settings.remove("gcp").is_none() {
        return Ok(None);
    }
    Ok(Some(serde_json::to_vec_pretty(&settings)?))
}
