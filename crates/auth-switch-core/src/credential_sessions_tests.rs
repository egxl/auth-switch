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

fn claude(token: &str, expiry: i64) -> SecretBlob {
    SecretBlob {
        provider: ProviderId::Claude,
        payload: serde_json::json!({"credentials_json":{"claudeAiOauth":{"refreshToken":token,"expiresAt":expiry}}}),
    }
}

#[test]
fn live_claude_rotation_without_lineage_is_rejected() {
    let mut sessions = CredentialSessions::from_secret(claude("old", 100));
    let id = sessions.selected().unwrap().id.clone();
    sessions.rename(&id, "laptop").unwrap();
    assert!(sessions
        .capture_live_claude(claude("new", 200), None)
        .is_err());
    assert_eq!(sessions.selected().unwrap().id, id);
    assert_eq!(
        sessions.selected().unwrap().label.as_deref(),
        Some("laptop")
    );
    assert_eq!(
        sessions.selected().unwrap().secret.payload,
        claude("old", 100).payload
    );
}

#[test]
fn live_claude_rotation_rejects_ambiguous_sessions() {
    let mut sessions = CredentialSessions::from_secret(claude("first", 100));
    sessions.capture(claude("second", 100), None);
    assert!(sessions
        .capture_live_claude(claude("rotated", 200), None)
        .is_err());
    assert_eq!(sessions.sessions().len(), 2);
}

#[test]
fn live_claude_same_token_rejects_older_or_unknown_expiry() {
    let mut current = claude("same", 200);
    current.payload["credentials_json"]["claudeAiOauth"]["accessToken"] = "new".into();
    let mut sessions = CredentialSessions::from_secret(current.clone());
    let mut stale = claude("same", 100);
    stale.payload["credentials_json"]["claudeAiOauth"]["accessToken"] = "old".into();
    assert!(sessions.capture_live_claude(stale.clone(), None).is_err());
    stale.payload["credentials_json"]["claudeAiOauth"]
        .as_object_mut()
        .unwrap()
        .remove("expiresAt");
    assert!(sessions.capture_live_claude(stale, None).is_err());
    assert_eq!(sessions.selected().unwrap().secret.payload, current.payload);
}

#[test]
fn managed_writeback_compares_the_complete_saved_credential() {
    let mut original = claude("refresh-before", 100);
    original.payload["credentials_json"]["claudeAiOauth"]["accessToken"] = "access-before".into();
    let mut sessions = CredentialSessions::from_secret(original.clone());
    let id = sessions.selected().unwrap().id.clone();
    let mut result = claude("refresh-after", 200);
    result.payload["credentials_json"]["claudeAiOauth"]["accessToken"] = "access-after".into();
    for field in ["accessToken", "refreshToken"] {
        let mut concurrent = original.clone();
        concurrent.payload["credentials_json"]["claudeAiOauth"][field] = "concurrent".into();
        sessions.session_mut(&id).unwrap().secret = concurrent.clone();
        assert!(sessions
            .replace_if_unchanged(&id, &original, result.clone())
            .is_err());
        assert_eq!(
            sessions.selected().unwrap().secret.payload,
            concurrent.payload
        );
    }
    sessions.session_mut(&id).unwrap().secret = original.clone();
    sessions
        .replace_if_unchanged(&id, &original, result.clone())
        .unwrap();
    assert_eq!(sessions.selected().unwrap().secret.payload, result.payload);
    assert_eq!(
        sessions.selected().unwrap().access_token_expires_at,
        Some(200)
    );
}

#[test]
fn explicit_new_session_cannot_replace_existing_or_original_token() {
    let original = claude("first", 100);
    let mut sessions = CredentialSessions::from_secret(original.clone());
    let id = sessions.selected().unwrap().id.clone();
    assert!(sessions
        .capture_new_session(original.clone(), None)
        .is_err());
    sessions.session_mut(&id).unwrap().secret = claude("rotated", 200);
    assert!(sessions.capture_new_session(original, None).is_err());
    sessions
        .capture_new_session(claude("independent", 300), None)
        .unwrap();
    assert_eq!(sessions.sessions().len(), 2);
    assert_eq!(
        sessions.session_mut(&id).unwrap().secret.payload,
        claude("rotated", 200).payload
    );
}
