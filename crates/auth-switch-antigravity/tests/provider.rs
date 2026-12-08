use std::fs;

use aes_gcm::{
    aead::{Aead, Payload},
    Aes256Gcm, KeyInit, Nonce,
};
use auth_switch_antigravity::{
    installation::{
        new_installation_id, normalize_installation_id, read_installation_id, write_installation_id,
    },
    migrate::import_from_agy_auth,
    session::prepare_antigravity_session,
    settings::sync_settings,
    token::{oidc_claims, parse_token_file, to_captured_credential, AgySecretPayload},
    usage::fetch_antigravity_usage,
};
use auth_switch_core::{provider::SessionOptions, providers_config::ProvidersConfig};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use serde_json::{json, Value};
use wiremock::{
    matchers::{body_json, header, method, path},
    Mock, MockServer, ResponseTemplate,
};

const ID: &str = "12345678-1234-4abc-89ab-123456789abc";
const TOKEN: &[u8] =
    br#"{"token":{"access_token":"synthetic-access","refresh_token":"synthetic-refresh"}}"#;

#[test]
fn token_metadata_and_unknown_fields_round_trip() {
    let defs = ProvidersConfig::load_default().unwrap();
    let jwt = format!(
        "x.{}.x",
        URL_SAFE_NO_PAD.encode(br#"{"email":"work@example.test","sub":"123","exp":12345}"#)
    );
    let claims = oidc_claims(&jwt).unwrap();
    assert_eq!(claims.exp, Some(12345));
    let mut source = json!({
        "token": { "access_token": "fake", "expiry": "2000-01-01T00:00:00.123456789Z", "extension": 17 },
        "id_token": jwt, "extra_setting": { "future": true }, "user_tier": "g1-pro-tier"
    });
    let consumer = parse_token_file(&serde_json::to_vec(&source).unwrap()).unwrap();
    assert!(consumer.is_expired(30));
    let captured = to_captured_credential(consumer.clone(), None, &defs).unwrap();
    assert_eq!(captured.summary.email.as_deref(), Some("work@example.test"));
    assert_eq!(captured.summary.plan.as_deref(), Some("Pro"));
    assert_eq!(captured.summary.id, "antigravity:a665a45920");
    let serialized = serde_json::to_value(consumer).unwrap();
    assert_eq!(serialized["extra_setting"], source["extra_setting"]);
    assert_eq!(serialized["token"]["extension"], 17);
    source["auth_method"] = "gcp".into();
    source.as_object_mut().unwrap().remove("user_tier");
    source["project_id"] = "project-one".into();
    let gcp = to_captured_credential(serde_json::from_value(source.clone()).unwrap(), None, &defs)
        .unwrap();
    assert_eq!(gcp.summary.plan.as_deref(), Some("PayGo"));
    assert_eq!(gcp.summary.account_name.as_deref(), Some("project-one"));
    assert_ne!(gcp.summary.id, captured.summary.id);
    source["project_id"] = "project-two".into();
    let other =
        to_captured_credential(serde_json::from_value(source).unwrap(), None, &defs).unwrap();
    assert_ne!(gcp.summary.id, other.summary.id);
}

#[test]
fn settings_and_installation_id_are_preserved_in_session() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join(".gemini/antigravity-cli");
    fs::create_dir_all(&dir).unwrap();
    let settings = dir.join("settings.json");
    fs::write(
        &settings,
        br#"{"theme":"dark","gcp":{"extra":true,"project":"old"}}"#,
    )
    .unwrap();
    let mut token = parse_token_file(TOKEN).unwrap();
    token.auth_method = "gcp".into();
    token.project_id = Some("new".into());
    let payload = AgySecretPayload {
        token_file: token,
        installation_id: Some(ID.into()),
    };
    let session =
        prepare_antigravity_session(&payload, temp.path(), &SessionOptions::default()).unwrap();
    assert_eq!(session.binary, "agy");
    assert_eq!(session.env_overrides["AGY_AUTH_STORAGE"], "file");
    let value: Value = serde_json::from_slice(&fs::read(&settings).unwrap()).unwrap();
    assert_eq!(
        value,
        json!({"theme":"dark","gcp":{"extra":true,"project":"new","location":"global"}})
    );
    sync_settings(&settings, "consumer", None, None).unwrap();
    let value: Value = serde_json::from_slice(&fs::read(&settings).unwrap()).unwrap();
    assert_eq!(value, json!({"theme":"dark"}));
    let id_path = dir.join("installation_id");
    assert_eq!(fs::read_to_string(&id_path).unwrap(), ID);
    assert_eq!(read_installation_id(&id_path).as_deref(), Some(ID));
    assert!(normalize_installation_id("1234567812344abc89ab123456789abc").is_none());
    assert!(write_installation_id(&id_path, "invalid").is_err());
    let new_id = new_installation_id();
    write_installation_id(&id_path, &new_id).unwrap();
    assert_eq!(read_installation_id(&id_path), Some(new_id));
}

#[test]
fn imports_encrypted_snapshot_with_alias_and_installation_id() {
    let temp = tempfile::tempdir().unwrap();
    let accounts = temp.path().join("accounts");
    fs::create_dir_all(&accounts).unwrap();
    fs::write(temp.path().join("registry.json"), br#"{"version":2,"accounts":[{"id":"cli-1","alias":"work","has_cli":true},{"id":"desktop-1","has_desktop":true}]}"#).unwrap();
    let key = [9; 32];
    let nonce = [2; 12];
    let prefix = "agy-auth-encrypted:v1:";
    let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
    let body = cipher
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: TOKEN,
                aad: prefix.as_bytes(),
            },
        )
        .unwrap();
    let data = [nonce.as_slice(), body.as_slice()].concat();
    fs::write(temp.path().join("encryption.key"), STANDARD.encode(key)).unwrap();
    fs::write(
        accounts.join("cli-1.json"),
        format!("{prefix}{}", STANDARD.encode(&data)),
    )
    .unwrap();
    fs::write(accounts.join("cli-1.installation_id"), ID).unwrap();
    let defs = ProvidersConfig::load_default().unwrap();
    let imported = import_from_agy_auth(temp.path(), &defs).unwrap();
    assert_eq!(imported.len(), 1);
    assert_eq!(imported[0].summary.alias.as_deref(), Some("work"));
    let payload = AgySecretPayload::from_secret(&imported[0].secret).unwrap();
    assert_eq!(payload.installation_id.as_deref(), Some(ID));
    assert_eq!(payload.token_file.token.access_token, "synthetic-access");
    fs::write(temp.path().join("encryption.key"), STANDARD.encode([0; 32])).unwrap();
    assert!(import_from_agy_auth(temp.path(), &defs).is_err());
    fs::write(
        temp.path().join("registry.json"),
        br#"{"version":1,"accounts":[{"id":"../outside"}]}"#,
    )
    .unwrap();
    assert!(import_from_agy_auth(temp.path(), &defs).is_err());
}

#[tokio::test]
async fn usage_converts_fractions_and_preserves_group_windows() {
    let server = MockServer::start().await;
    let mut defs = ProvidersConfig::load_default().unwrap();
    defs.antigravity.usage_endpoint = format!("{}/v1internal", server.uri());
    Mock::given(method("POST")).and(path("/v1internal:loadCodeAssist"))
        .and(header("authorization", "Bearer synthetic-access"))
        .and(body_json(json!({"cloudaicompanionProject":"test-project", "metadata":{
            "ideType":"IDE_UNSPECIFIED","platform":"PLATFORM_UNSPECIFIED","pluginType":"GEMINI","duetProject":"test-project"
        }})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "currentTier":{"id":"free-tier"},"paidTier":{"id":"g1-pro-tier"}
        }))).expect(2).mount(&server).await;
    Mock::given(method("POST")).and(path("/v1internal:retrieveUserQuotaSummary"))
        .and(body_json(json!({"project":"test-project"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"groups":[
            {"displayName":"Gemini","buckets":[
                {"bucketId":"gemini-5h","window":"5h","remainingFraction":0.125,"resetTime":"2090-01-01T05:00:00Z"},
                {"bucketId":"gemini-weekly","remainingFraction":1.1}
            ]},
            {"displayName":"Other","buckets":[
                {"bucketId":"other-5h","window":"five_hour","remainingFraction":0.13,"resetTime":"2090-01-01T04:00:00Z"},
                {"bucketId":"other-weekly","window":"week","remainingFraction":-0.1},
                {"bucketId":"other-daily","window":"daily","remainingFraction":0.7}
            ]}
        ]}))).expect(2).mount(&server).await;
    let temp = tempfile::tempdir().unwrap();
    let mut token = parse_token_file(TOKEN).unwrap();
    token.project_id = Some("test-project".into());
    let client = reqwest::Client::new();
    let snapshot = fetch_antigravity_usage(&client, &defs, &token, temp.path().join("cache"))
        .await
        .unwrap();
    assert_eq!(snapshot.plan_override.as_deref(), Some("Pro"));
    assert_eq!(snapshot.scoped.len(), 5);
    assert_eq!(snapshot.scoped[4].label, "Other (daily)");
    let primary = snapshot.primary.unwrap();
    assert_eq!(primary.id, "other-5h");
    assert_eq!(primary.used_percent, 87.0);
    assert_eq!(primary.window_minutes, 300);
    let secondary = snapshot.secondary.unwrap();
    assert_eq!(secondary.id, "other-weekly");
    assert_eq!(secondary.used_percent, 100.0);
    assert_eq!(secondary.window_minutes, 10080);
    token.auth_method = "gcp".into();
    let snapshot = fetch_antigravity_usage(&client, &defs, &token, temp.path().join("cache"))
        .await
        .unwrap();
    assert_eq!(snapshot.plan_override.as_deref(), Some("PayGo"));
}
