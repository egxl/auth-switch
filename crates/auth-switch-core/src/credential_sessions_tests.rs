use crate::credential_sessions::CredentialSessions;
use crate::provider::{ProviderId, SecretBlob};

fn secret(token: &str) -> SecretBlob {
    SecretBlob {
        provider: ProviderId::Codex,
        payload: serde_json::json!({"tokens": {"refresh_token": token}}),
    }
}

#[test]
fn recapturing_the_original_token_keeps_the_rotated_credential() {
    let original = secret("original");
    let rotated = secret("rotated");
    let mut sessions = CredentialSessions::from_secret(original.clone());
    let id = sessions.selected().unwrap().id.clone();
    sessions.rename(&id, "laptop").unwrap();
    let session = sessions.session_mut(&id).unwrap();
    session.secret = rotated.clone();
    session.access_token_expires_at = Some(200);
    sessions.capture(secret("other-login"), None);

    sessions.capture(original, Some(100));

    assert_eq!(sessions.sessions().len(), 2);
    let selected = sessions.selected().unwrap();
    assert_eq!(selected.id, id);
    assert_eq!(selected.label.as_deref(), Some("laptop"));
    assert_eq!(selected.secret.payload, rotated.payload);
    assert_eq!(selected.access_token_expires_at, Some(200));
}

#[test]
fn restore_keeps_local_selection_and_credentials_and_is_repeatable() {
    let mut local = CredentialSessions::from_secret(secret("local"));
    let selected = local.selected().unwrap().id.clone();
    let mut cloud = local.clone();
    cloud.session_mut(&selected).unwrap().secret = secret("cloud-refresh");
    cloud.capture(secret("other-login"), None);

    local.merge(cloud.clone());
    local.merge(cloud);

    assert_eq!(local.sessions().len(), 2);
    assert_eq!(local.selected().unwrap().id, selected);
    assert_eq!(
        local.selected().unwrap().secret.payload,
        secret("local").payload
    );
}

#[test]
fn removed_session_stays_removed_when_an_older_backup_is_restored() {
    let mut sessions = CredentialSessions::from_secret(secret("local"));
    let id = sessions.selected().unwrap().id.clone();
    sessions.capture(secret("other-login"), None);
    let old = sessions.clone();
    sessions.remove(&id).unwrap();
    sessions.merge(old);
    let mut legacy = secret("local");
    legacy.payload["tokens"]["access_token"] = serde_json::json!("another-access-token");
    sessions.merge(CredentialSessions::from_secret(legacy));
    assert_eq!(sessions.sessions().len(), 1);
}
