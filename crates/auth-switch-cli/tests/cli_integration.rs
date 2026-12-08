use std::process::Command;

fn asw_bin() -> &'static str {
    env!("CARGO_BIN_EXE_asw")
}

#[test]
fn cli_help_and_completion_work() {
    let out = Command::new(asw_bin())
        .arg("--help")
        .output()
        .expect("asw --help should run");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Unified multi-provider account switcher"));

    let comp = Command::new(asw_bin())
        .args(["completion", "pwsh"])
        .output()
        .expect("asw completion pwsh should run");
    assert!(comp.status.success());
    assert!(!comp.stdout.is_empty());
}

#[test]
fn cli_add_list_switch_export_import_isolated_home() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let asw_home = dir.path().join("asw");
    let claude_dir = home.join(".claude");
    let codex_dir = home.join(".codex");
    std::fs::create_dir_all(&claude_dir).unwrap();
    std::fs::create_dir_all(&codex_dir).unwrap();

    // Seed active Claude Code login
    std::fs::write(
        claude_dir.join(".credentials.json"),
        r#"{"claudeAiOauth":{"accessToken":"at-cl","refreshToken":"rt-cl","subscriptionType":"max"}}"#,
    )
    .unwrap();
    std::fs::write(
        home.join(".claude.json"),
        r#"{"oauthAccount":{"accountUuid":"cl-uuid-1","emailAddress":"cl@example.com"}}"#,
    )
    .unwrap();

    // Run `asw add -p claude --alias personal`
    let add_out = Command::new(asw_bin())
        .args(["add", "-p", "claude", "--alias", "personal"])
        .env("AUTH_SWITCH_HOME", &asw_home)
        .env("AUTH_SWITCH_FORCE_FILE_VAULT", "1")
        .env("AGY_AUTH_STORAGE", "file")
        .env("AGY_AUTH_AGY_TOKEN_FILE", dir.path().join("no-agy-token"))
        .env(
            "AGY_AUTH_AGY_SETTINGS_FILE",
            dir.path().join("no-agy-settings.json"),
        )
        .env("CLAUDE_CONFIG_DIR", &claude_dir)
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("APPDATA", &home)
        .env("LOCALAPPDATA", &home)
        .output()
        .unwrap();
    assert!(
        add_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&add_out.stderr)
    );

    // Run `asw list --json --skip-api`
    let list_out = Command::new(asw_bin())
        .args(["list", "--json", "--skip-api"])
        .env("AUTH_SWITCH_HOME", &asw_home)
        .env("AUTH_SWITCH_FORCE_FILE_VAULT", "1")
        .env("AGY_AUTH_STORAGE", "file")
        .env("AGY_AUTH_AGY_TOKEN_FILE", dir.path().join("no-agy-token"))
        .env(
            "AGY_AUTH_AGY_SETTINGS_FILE",
            dir.path().join("no-agy-settings.json"),
        )
        .env("CLAUDE_CONFIG_DIR", &claude_dir)
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("APPDATA", &home)
        .env("LOCALAPPDATA", &home)
        .output()
        .unwrap();
    assert!(list_out.status.success());
    let json_text = String::from_utf8_lossy(&list_out.stdout);
    let parsed: serde_json::Value = serde_json::from_str(json_text.trim()).unwrap();
    assert_eq!(parsed["schema_version"], 1);
    assert_eq!(parsed["accounts"][0]["alias"], "personal");

    // Verify registry.json contains zero secret tokens
    let reg_raw = std::fs::read_to_string(asw_home.join("registry.json")).unwrap();
    assert!(!reg_raw.contains("at-cl"));
    assert!(!reg_raw.contains("rt-cl"));

    // Encrypted .aswb export -> import roundtrip
    let bundle = dir.path().join("transfer.aswb");
    let exp_out = Command::new(asw_bin())
        .args([
            "export",
            bundle.to_str().unwrap(),
            "--passphrase-env",
            "TEST_BUNDLE_PASS",
        ])
        .env("AUTH_SWITCH_HOME", &asw_home)
        .env("AUTH_SWITCH_FORCE_FILE_VAULT", "1")
        .env("TEST_BUNDLE_PASS", "super-secret-pass")
        .output()
        .unwrap();
    assert!(
        exp_out.status.success(),
        "export stderr: {}",
        String::from_utf8_lossy(&exp_out.stderr)
    );

    let asw_home_2 = dir.path().join("asw2");
    let imp_out = Command::new(asw_bin())
        .args([
            "import",
            bundle.to_str().unwrap(),
            "--passphrase-env",
            "TEST_BUNDLE_PASS",
        ])
        .env("AUTH_SWITCH_HOME", &asw_home_2)
        .env("AUTH_SWITCH_FORCE_FILE_VAULT", "1")
        .env("TEST_BUNDLE_PASS", "super-secret-pass")
        .output()
        .unwrap();
    assert!(
        imp_out.status.success(),
        "import stderr: {}",
        String::from_utf8_lossy(&imp_out.stderr)
    );
}

#[test]
fn antigravity_capture_list_switch_and_rollback_are_isolated() {
    use serde_json::{json, Value};
    use std::fs;

    let temp = tempfile::tempdir().unwrap();
    let asw_home = temp.path().join("asw");
    let token_path = temp.path().join("antigravity-oauth-token");
    let settings_path = temp.path().join("settings.json");
    let installation_path = temp.path().join("installation_id");
    let id = "12345678-1234-4abc-89ab-123456789abc";
    let other_id = "87654321-1234-4abc-89ab-123456789abc";
    let work = json!({
        "token":{"access_token":"synthetic-work-access","refresh_token":"synthetic-work-refresh"},
        "auth_method":"gcp","project_id":"work-project","region":"us-central1",
        "id_token_email":"work@example.test", "future_property":true
    });
    fs::write(&token_path, work.to_string()).unwrap();
    fs::write(&installation_path, id).unwrap();
    fs::write(&settings_path, r#"{"theme":"dark","gcp":{"other":true}}"#).unwrap();

    let run = |args: &[&str]| {
        Command::new(asw_bin())
            .args(args)
            .env("AUTH_SWITCH_HOME", &asw_home)
            .env("AUTH_SWITCH_FORCE_FILE_VAULT", "1")
            .env("AGY_AUTH_STORAGE", "file")
            .env("AGY_AUTH_AGY_TOKEN_FILE", &token_path)
            .env("AGY_AUTH_AGY_SETTINGS_FILE", &settings_path)
            .env("HOME", temp.path())
            .env("USERPROFILE", temp.path())
            .output()
            .unwrap()
    };
    let success = |args: &[&str]| {
        let result = run(args);
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        result.stdout
    };
    success(&["add", "-p", "antigravity", "--alias", "work"]);
    let personal = json!({"token":{"access_token":"synthetic-personal-access"}});
    fs::write(&token_path, personal.to_string()).unwrap();
    fs::write(&installation_path, other_id).unwrap();
    success(&["add", "-p", "agy", "--alias", "personal"]);
    let list = success(&["list", "--json", "--skip-api"]);
    let result: Value = serde_json::from_slice(&list).unwrap();
    let accounts = result["accounts"].as_array().unwrap();
    let account = accounts
        .iter()
        .find(|account| account["alias"] == "work")
        .unwrap();
    assert_eq!(account["provider"], "antigravity");
    assert_eq!(account["plan"], "PayGo");

    success(&["switch", "-p", "antigravity", "work"]);
    let restored: Value = serde_json::from_slice(&fs::read(&token_path).unwrap()).unwrap();
    assert_eq!(restored["token"]["access_token"], "synthetic-work-access");
    assert_eq!(restored["future_property"], true);
    assert_eq!(fs::read_to_string(&installation_path).unwrap(), id);
    let expected_settings = json!({"theme":"dark","gcp":{"project":"work-project","location":"us-central1","other":true}});
    let settings: Value = serde_json::from_slice(&fs::read(&settings_path).unwrap()).unwrap();
    assert_eq!(settings, expected_settings);

    fs::remove_file(&token_path).unwrap();
    fs::create_dir(&token_path).unwrap();
    assert!(!run(&["switch", "-p", "antigravity", "personal"])
        .status
        .success());
    assert_eq!(fs::read_to_string(&installation_path).unwrap(), id);
    let settings: Value = serde_json::from_slice(&fs::read(&settings_path).unwrap()).unwrap();
    assert_eq!(settings, expected_settings);
    fs::remove_dir(&token_path).unwrap();

    success(&["switch", "-p", "antigravity", "personal"]);
    assert_eq!(fs::read_to_string(&installation_path).unwrap(), other_id);
    let settings: Value = serde_json::from_slice(&fs::read(&settings_path).unwrap()).unwrap();
    assert_eq!(settings, json!({"theme":"dark"}));
    let registry = fs::read_to_string(asw_home.join("registry.json")).unwrap();
    assert!(!registry.contains("synthetic-work-"));
    assert!(!registry.contains("synthetic-personal-"));
    assert!(!registry.contains(id));

    let legacy = temp.path().join("agy-auth");
    fs::create_dir_all(legacy.join("accounts")).unwrap();
    fs::write(
        legacy.join("registry.json"),
        br#"{"version":1,"accounts":[{"id":"legacy-1","alias":"legacy"}]}"#,
    )
    .unwrap();
    fs::write(
        legacy.join("accounts/legacy-1.json"),
        br#"{"token":{"access_token":"synthetic-legacy-access"}}"#,
    )
    .unwrap();
    success(&["import", legacy.to_str().unwrap(), "--from", "agy-auth"]);
    let list: Value =
        serde_json::from_slice(&success(&["list", "-p", "agy", "--json", "--skip-api"])).unwrap();
    assert!(list["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .any(|account| account["alias"] == "legacy"));
}

#[tokio::test(flavor = "multi_thread")]
async fn antigravity_quota_refresh_persists_the_rotated_token() {
    use serde_json::json;
    use std::fs;
    use wiremock::{
        matchers::{header, method, path},
        Mock, MockServer, ResponseTemplate,
    };

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "mock-refreshed-access", "refresh_token": "mock-rotated-refresh",
            "expires_in": 3600
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/usage:loadCodeAssist"))
        .and(header("authorization", "Bearer mock-refreshed-access"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"paidTier":{"id":"g1-pro-tier"}})),
        )
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/usage:retrieveUserQuotaSummary"))
        .and(header("authorization", "Bearer mock-refreshed-access"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"groups":[]})))
        .expect(2)
        .mount(&server)
        .await;

    let temp = tempfile::tempdir().unwrap();
    let profile = temp.path().join("home");
    let agy = profile.join(".gemini/antigravity-cli");
    let config = temp.path().join("asw");
    fs::create_dir_all(&agy).unwrap();
    fs::create_dir_all(&config).unwrap();
    fs::write(agy.join("antigravity-oauth-token"), br#"{"token":{"access_token":"mock-expired","refresh_token":"mock-refresh","expiry":"2000-01-01T00:00:00Z"}}"#).unwrap();
    fs::write(
        config.join("providers.toml"),
        format!(
            "[antigravity]\noauth_token_url = \"{0}/token\"\nusage_endpoint = \"{0}/usage\"\n",
            server.uri()
        ),
    )
    .unwrap();

    let run = |args: &[&str]| {
        let result = Command::new(asw_bin())
            .args(args)
            .env("AUTH_SWITCH_HOME", &config)
            .env("AUTH_SWITCH_FORCE_FILE_VAULT", "1")
            .env("AGY_AUTH_STORAGE", "file")
            .env_remove("AGY_AUTH_AGY_TOKEN_FILE")
            .env("AGY_AUTH_AGY_SETTINGS_FILE", agy.join("settings.json"))
            .env("AGY_AUTH_CLIENT_ID", "mock-client")
            .env("AGY_AUTH_CLIENT_SECRET", "mock-secret")
            .env("HOME", &profile)
            .env("USERPROFILE", &profile)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        serde_json::from_slice::<serde_json::Value>(&result.stdout)
    };
    let _ = run(&["add", "-p", "agy", "--alias", "expired"]);
    for _ in 0..2 {
        let list = run(&["list", "-p", "agy", "--json"]).unwrap();
        assert_eq!(list["accounts"][0]["plan"], "Pro");
        fs::remove_file(config.join("cache/usage.json")).unwrap();
    }
    let _ = run(&["switch", "-p", "agy", "expired"]);
    let live: serde_json::Value =
        serde_json::from_slice(&fs::read(agy.join("antigravity-oauth-token")).unwrap()).unwrap();
    assert_eq!(live["token"]["refresh_token"], "mock-rotated-refresh");
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_backup_init_auto_upload_and_restore() {
    use std::sync::{Arc, Mutex};
    use wiremock::{
        matchers::{header, method, path},
        Mock, MockServer, Request, Respond, ResponseTemplate,
    };

    struct StoreRespond {
        slot: Arc<Mutex<Option<Vec<u8>>>>,
    }
    impl Respond for StoreRespond {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            *self.slot.lock().unwrap() = Some(request.body.clone());
            ResponseTemplate::new(200)
        }
    }

    struct LoadRespond {
        slot: Arc<Mutex<Option<Vec<u8>>>>,
    }
    impl Respond for LoadRespond {
        fn respond(&self, _request: &Request) -> ResponseTemplate {
            match self.slot.lock().unwrap().as_ref() {
                Some(bytes) => ResponseTemplate::new(200).set_body_bytes(bytes.clone()),
                None => ResponseTemplate::new(404),
            }
        }
    }

    let slot: Arc<Mutex<Option<Vec<u8>>>> = Arc::new(Mutex::new(None));
    let server = MockServer::start().await;
    Mock::given(method("PUT"))
        .and(path("/backup"))
        .and(header("x-backup-pin", "424242"))
        .respond_with(StoreRespond { slot: slot.clone() })
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/backup"))
        .and(header("x-backup-pin", "424242"))
        .respond_with(LoadRespond { slot: slot.clone() })
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let asw_home = dir.path().join("asw1");
    let asw_home_2 = dir.path().join("asw2");
    let claude_dir = home.join(".claude");
    std::fs::create_dir_all(&claude_dir).unwrap();
    std::fs::write(
        claude_dir.join(".credentials.json"),
        r#"{"claudeAiOauth":{"accessToken":"at-cl-secret","refreshToken":"rt-cl-secret","subscriptionType":"max"}}"#,
    )
    .unwrap();
    std::fs::write(
        claude_dir.join(".claude.json"),
        r#"{"oauthAccount":{"accountUuid":"cl-uuid-bkp","emailAddress":"bkp@example.com"}}"#,
    )
    .unwrap();

    let url = format!("{}/backup", server.uri());

    // 1. Single-command `asw backup init` auto-captures active logins & immediately uploads
    let init_out = Command::new(asw_bin())
        .args([
            "backup",
            "init",
            "--url",
            &url,
            "--pin-env",
            "TEST_BACKUP_PIN",
            "--passphrase-env",
            "TEST_BACKUP_PASS",
        ])
        .env("AUTH_SWITCH_HOME", &asw_home)
        .env("AUTH_SWITCH_FORCE_FILE_VAULT", "1")
        .env("AGY_AUTH_STORAGE", "file")
        .env("AGY_AUTH_AGY_TOKEN_FILE", dir.path().join("no-agy-token"))
        .env(
            "AGY_AUTH_AGY_SETTINGS_FILE",
            dir.path().join("no-agy-settings.json"),
        )
        .env("CLAUDE_CONFIG_DIR", &claude_dir)
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("APPDATA", &home)
        .env("LOCALAPPDATA", &home)
        .env("TEST_BACKUP_PIN", "424242")
        .env("TEST_BACKUP_PASS", "super-strong-passphrase")
        .output()
        .unwrap();
    assert!(
        init_out.status.success(),
        "backup init stderr: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );

    let uploaded = slot
        .lock()
        .unwrap()
        .clone()
        .expect("backup init should have auto-captured and uploaded immediately");
    let uploaded_text = String::from_utf8(uploaded).unwrap();
    assert!(uploaded_text.contains("aswb-v1"));
    assert!(!uploaded_text.contains("at-cl-secret"));
    assert!(!uploaded_text.contains("rt-cl-secret"));

    // 2. Subsequent `asw add --alias personal` updates alias and auto-uploads again
    *slot.lock().unwrap() = None;
    let add_out = Command::new(asw_bin())
        .args(["add", "-p", "claude", "--alias", "personal"])
        .env("AUTH_SWITCH_HOME", &asw_home)
        .env("AUTH_SWITCH_FORCE_FILE_VAULT", "1")
        .env("AGY_AUTH_STORAGE", "file")
        .env("AGY_AUTH_AGY_TOKEN_FILE", dir.path().join("no-agy-token"))
        .env(
            "AGY_AUTH_AGY_SETTINGS_FILE",
            dir.path().join("no-agy-settings.json"),
        )
        .env("CLAUDE_CONFIG_DIR", &claude_dir)
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("APPDATA", &home)
        .env("LOCALAPPDATA", &home)
        .output()
        .unwrap();
    assert!(
        add_out.status.success(),
        "add stderr: {}",
        String::from_utf8_lossy(&add_out.stderr)
    );
    assert!(
        slot.lock().unwrap().is_some(),
        "auto-upload should have pushed updated bundle on `asw add`"
    );

    // 3. Restore on a clean device config dir (auto-saves backup config for future uploads)
    let restore_out = Command::new(asw_bin())
        .args([
            "restore",
            "--url",
            &url,
            "--pin-env",
            "TEST_BACKUP_PIN",
            "--passphrase-env",
            "TEST_BACKUP_PASS",
        ])
        .env("AUTH_SWITCH_HOME", &asw_home_2)
        .env("AUTH_SWITCH_FORCE_FILE_VAULT", "1")
        .env("TEST_BACKUP_PIN", "424242")
        .env("TEST_BACKUP_PASS", "super-strong-passphrase")
        .output()
        .unwrap();
    assert!(
        restore_out.status.success(),
        "restore stderr: {}",
        String::from_utf8_lossy(&restore_out.stderr)
    );

    let list_out = Command::new(asw_bin())
        .args(["list", "--json", "--skip-api"])
        .env("AUTH_SWITCH_HOME", &asw_home_2)
        .env("AUTH_SWITCH_FORCE_FILE_VAULT", "1")
        .output()
        .unwrap();
    assert!(list_out.status.success());
    let parsed: serde_json::Value = serde_json::from_slice(&list_out.stdout).unwrap();
    assert_eq!(parsed["accounts"].as_array().unwrap().len(), 1);
    assert_eq!(parsed["accounts"][0]["alias"], "personal");
    assert_eq!(parsed["accounts"][0]["email"], "bkp@example.com");

    // 4. `asw backup` on restored device works with zero flags
    *slot.lock().unwrap() = None;
    let backup_out = Command::new(asw_bin())
        .args(["backup"])
        .env("AUTH_SWITCH_HOME", &asw_home_2)
        .env("AUTH_SWITCH_FORCE_FILE_VAULT", "1")
        .output()
        .unwrap();
    assert!(
        backup_out.status.success(),
        "backup stderr: {}",
        String::from_utf8_lossy(&backup_out.stderr)
    );
    assert!(slot.lock().unwrap().is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_handoff_uploads_and_wipes_local_credentials() {
    use std::sync::{Arc, Mutex};
    use wiremock::{
        matchers::{header, method, path},
        Mock, MockServer, Request, Respond, ResponseTemplate,
    };

    struct StoreRespond {
        slot: Arc<Mutex<Option<Vec<u8>>>>,
    }
    impl Respond for StoreRespond {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            *self.slot.lock().unwrap() = Some(request.body.clone());
            ResponseTemplate::new(200)
        }
    }

    struct LoadRespond {
        slot: Arc<Mutex<Option<Vec<u8>>>>,
    }
    impl Respond for LoadRespond {
        fn respond(&self, _request: &Request) -> ResponseTemplate {
            match self.slot.lock().unwrap().as_ref() {
                Some(bytes) => ResponseTemplate::new(200).set_body_bytes(bytes.clone()),
                None => ResponseTemplate::new(404),
            }
        }
    }

    let slot: Arc<Mutex<Option<Vec<u8>>>> = Arc::new(Mutex::new(None));
    let server = MockServer::start().await;
    Mock::given(method("PUT"))
        .and(path("/backup"))
        .and(header("x-backup-pin", "998877"))
        .respond_with(StoreRespond { slot: slot.clone() })
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/backup"))
        .and(header("x-backup-pin", "998877"))
        .respond_with(LoadRespond { slot: slot.clone() })
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/fail"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let asw_home = dir.path().join("asw1");
    let asw_home_2 = dir.path().join("asw2");
    let claude_dir = home.join(".claude");
    let codex_dir = home.join(".codex");
    std::fs::create_dir_all(&claude_dir).unwrap();
    std::fs::create_dir_all(&codex_dir).unwrap();
    std::fs::write(
        claude_dir.join(".credentials.json"),
        r#"{"claudeAiOauth":{"accessToken":"at-handoff","refreshToken":"rt-handoff","subscriptionType":"max"}}"#,
    )
    .unwrap();
    std::fs::write(
        claude_dir.join(".claude.json"),
        r#"{"theme":"dark","oauthAccount":{"accountUuid":"cl-uuid-ho","emailAddress":"ho@example.com"}}"#,
    )
    .unwrap();
    std::fs::write(
        codex_dir.join("auth.json"),
        r#"{"OPENAI_API_KEY":"sk-handoff-123"}"#,
    )
    .unwrap();

    // Failed handoff must preserve local credentials
    let fail_out = Command::new(asw_bin())
        .args([
            "handoff",
            "--url",
            &format!("{}/fail", server.uri()),
            "--pin-env",
            "TEST_HO_PIN",
            "--passphrase-env",
            "TEST_HO_PASS",
            "--yes",
        ])
        .env("AUTH_SWITCH_HOME", &asw_home)
        .env("AUTH_SWITCH_FORCE_FILE_VAULT", "1")
        .env("AGY_AUTH_STORAGE", "file")
        .env("AGY_AUTH_AGY_TOKEN_FILE", dir.path().join("no-agy-token"))
        .env(
            "AGY_AUTH_AGY_SETTINGS_FILE",
            dir.path().join("no-agy-settings.json"),
        )
        .env("CLAUDE_CONFIG_DIR", &claude_dir)
        .env("CODEX_HOME", &codex_dir)
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("APPDATA", &home)
        .env("LOCALAPPDATA", &home)
        .env("TEST_HO_PIN", "998877")
        .env("TEST_HO_PASS", "handoff-passphrase")
        .output()
        .unwrap();
    assert!(!fail_out.status.success());
    assert!(claude_dir.join(".credentials.json").exists());
    assert!(codex_dir.join("auth.json").exists());

    // Successful handoff uploads bundle and wipes local asw + active CLI credentials
    let ok_out = Command::new(asw_bin())
        .args([
            "handoff",
            "--url",
            &format!("{}/backup", server.uri()),
            "--pin-env",
            "TEST_HO_PIN",
            "--passphrase-env",
            "TEST_HO_PASS",
            "--yes",
        ])
        .env("AUTH_SWITCH_HOME", &asw_home)
        .env("AUTH_SWITCH_FORCE_FILE_VAULT", "1")
        .env("AGY_AUTH_STORAGE", "file")
        .env("AGY_AUTH_AGY_TOKEN_FILE", dir.path().join("no-agy-token"))
        .env(
            "AGY_AUTH_AGY_SETTINGS_FILE",
            dir.path().join("no-agy-settings.json"),
        )
        .env("CLAUDE_CONFIG_DIR", &claude_dir)
        .env("CODEX_HOME", &codex_dir)
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("APPDATA", &home)
        .env("LOCALAPPDATA", &home)
        .env("TEST_HO_PIN", "998877")
        .env("TEST_HO_PASS", "handoff-passphrase")
        .output()
        .unwrap();
    assert!(
        ok_out.status.success(),
        "handoff stderr: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    assert!(slot.lock().unwrap().is_some());
    assert!(!claude_dir.join(".credentials.json").exists());
    assert!(!codex_dir.join("auth.json").exists());
    let claude_cfg: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(claude_dir.join(".claude.json")).unwrap())
            .unwrap();
    assert_eq!(claude_cfg["theme"], "dark");
    assert!(claude_cfg.get("oauthAccount").is_none());

    let list_old = Command::new(asw_bin())
        .args(["list", "--json", "--skip-api"])
        .env("AUTH_SWITCH_HOME", &asw_home)
        .env("AUTH_SWITCH_FORCE_FILE_VAULT", "1")
        .output()
        .unwrap();
    let parsed_old: serde_json::Value = serde_json::from_slice(&list_old.stdout).unwrap();
    assert_eq!(parsed_old["accounts"].as_array().unwrap().len(), 0);

    // Restore onto new device
    let restore_out = Command::new(asw_bin())
        .args([
            "restore",
            "--url",
            &format!("{}/backup", server.uri()),
            "--pin-env",
            "TEST_HO_PIN",
            "--passphrase-env",
            "TEST_HO_PASS",
        ])
        .env("AUTH_SWITCH_HOME", &asw_home_2)
        .env("AUTH_SWITCH_FORCE_FILE_VAULT", "1")
        .env("TEST_HO_PIN", "998877")
        .env("TEST_HO_PASS", "handoff-passphrase")
        .output()
        .unwrap();
    assert!(restore_out.status.success());

    let list_new = Command::new(asw_bin())
        .args(["list", "--json", "--skip-api"])
        .env("AUTH_SWITCH_HOME", &asw_home_2)
        .env("AUTH_SWITCH_FORCE_FILE_VAULT", "1")
        .output()
        .unwrap();
    let parsed_new: serde_json::Value = serde_json::from_slice(&list_new.stdout).unwrap();
    assert_eq!(parsed_new["accounts"].as_array().unwrap().len(), 2);
}
