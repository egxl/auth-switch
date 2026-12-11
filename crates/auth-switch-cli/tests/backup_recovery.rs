use std::fs;
use std::process::Command;

use auth_switch_core::backup_archive::LocalBackupArchive;
use auth_switch_core::provider::{ProviderId, SecretBlob};
use auth_switch_core::registry::RegistryStore;
use auth_switch_core::vault::{encrypt_bundle_bytes, ExportedAccountEntry, PortableBundlePayload};
use serde_json::{json, Value};

#[test]
fn version_recovery_preserves_the_current_claude_token_pair() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let config = dir.path().join("asw");
    let claude = home.join(".claude");
    fs::create_dir_all(&claude).unwrap();
    let identity = json!({"accountUuid": "recovery-test", "emailAddress": "test@example.com"});
    let live = json!({"claudeAiOauth": {
        "accessToken": "refreshed-access",
        "refreshToken": "refreshed-pair",
        "expiresAt": 2_100_000_000_000_i64
    }});
    let live_path = claude.join(".credentials.json");
    fs::write(&live_path, live.to_string()).unwrap();
    fs::write(
        claude.join(".claude.json"),
        json!({"oauthAccount": identity}).to_string(),
    )
    .unwrap();

    let run = |args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_asw"))
            .args(args)
            .env("AUTH_SWITCH_HOME", &config)
            .env("AUTH_SWITCH_FORCE_FILE_VAULT", "1")
            .env("HOME", &home)
            .env("USERPROFILE", &home)
            .env("CLAUDE_CONFIG_DIR", &claude)
            .env("RECOVERY_TEST_PASSPHRASE", "synthetic-backup-passphrase")
            .env("HTTPS_PROXY", "http://127.0.0.1:1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        output.stdout
    };
    run(&["add", "-p", "claude"]);
    let registry = RegistryStore::new(config.clone()).load().unwrap();
    let account = &registry.accounts_for(Some(ProviderId::Claude))[0];
    let id = account.id.as_str();
    let sessions = || -> Vec<Value> {
        serde_json::from_slice(&run(&["sessions", "list", "-p", "claude", "--json", id])).unwrap()
    };
    let before = sessions();
    let vault_before = fs::read(config.join("vault.enc")).unwrap();

    let backup = PortableBundlePayload {
        exported_at: 1,
        accounts: vec![ExportedAccountEntry::from_vault_secret(
            (*account).clone(),
            SecretBlob {
                provider: ProviderId::Claude,
                payload: json!({
                    "credentials_json": {"claudeAiOauth": {
                        "accessToken": "expired-access",
                        "refreshToken": "refreshed-pair",
                        "expiresAt": 1_000_000_000_000_i64
                    }},
                    "oauth_account": identity
                }),
            },
        )
        .unwrap()],
    };
    let bytes = encrypt_bundle_bytes(&backup, "synthetic-backup-passphrase").unwrap();
    let archive = LocalBackupArchive::new(config.join("backup-history")).unwrap();
    let version = archive.store(id, &bytes, 1).unwrap();
    let download = dir.path().join("recovery.aswb");
    run(&[
        "backup",
        "download",
        id,
        "--version",
        &version.id,
        "--source",
        "local",
        "--passphrase-env",
        "RECOVERY_TEST_PASSPHRASE",
        "--out",
        download.to_str().unwrap(),
    ]);
    assert_eq!(fs::read(download).unwrap(), bytes);
    assert_eq!(fs::read(config.join("vault.enc")).unwrap(), vault_before);
    run(&[
        "restore",
        id,
        "--version",
        &version.id,
        "--source",
        "local",
        "--passphrase-env",
        "RECOVERY_TEST_PASSPHRASE",
    ]);
    assert_eq!(sessions(), before);
    assert_eq!(fs::read_to_string(live_path).unwrap(), live.to_string());
}
