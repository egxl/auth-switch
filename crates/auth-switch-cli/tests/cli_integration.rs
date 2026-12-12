use std::process::Command;

fn asw_bin() -> &'static str {
    env!("CARGO_BIN_EXE_asw")
}

#[test]
fn claude_switch_rejects_stale_and_unverified_rotated_live_credentials() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let claude = home.join(".claude");
    let asw = dir.path().join("asw");
    std::fs::create_dir_all(&claude).unwrap();
    let live = claude.join(".credentials.json");
    std::fs::write(
        claude.join(".claude.json"),
        r#"{"oauthAccount":{"accountUuid":"synthetic-user"}}"#,
    )
    .unwrap();
    std::fs::write(&live, r#"{"claudeAiOauth":{"accessToken":"new","refreshToken":"original","expiresAt":2000000000000}}"#).unwrap();
    let run = |args: &[&str]| {
        Command::new(asw_bin())
            .args(args)
            .env("AUTH_SWITCH_HOME", &asw)
            .env("AUTH_SWITCH_FORCE_FILE_VAULT", "1")
            .env("CLAUDE_CONFIG_DIR", &claude)
            .env("HOME", &home)
            .env("USERPROFILE", &home)
            .env("APPDATA", &home)
            .env("LOCALAPPDATA", &home)
            .output()
            .unwrap()
    };
    let add = run(&["add", "-p", "claude", "--alias", "personal"]);
    assert!(
        add.status.success(),
        "{}",
        String::from_utf8_lossy(&add.stderr)
    );
    let saved = std::fs::read(asw.join("vault.enc")).unwrap();
    for (credentials, expected_error) in [
        (
            r#"{"claudeAiOauth":{"accessToken":"old","refreshToken":"original","expiresAt":1900000000000}}"#,
            "cannot determine whether live Claude credentials are newer",
        ),
        (
            r#"{"claudeAiOauth":{"accessToken":"rotated","refreshToken":"different","expiresAt":2100000000000}}"#,
            "session lineage cannot be verified",
        ),
    ] {
        std::fs::write(&live, credentials).unwrap();
        let switch = run(&["switch", "-p", "claude", "personal"]);
        assert!(!switch.status.success());
        assert!(
            String::from_utf8_lossy(&switch.stderr).contains(expected_error),
            "{}",
            String::from_utf8_lossy(&switch.stderr)
        );
        assert_eq!(std::fs::read_to_string(&live).unwrap(), credentials);
        assert_eq!(std::fs::read(asw.join("vault.enc")).unwrap(), saved);
        let capture = run(&["add", "-p", "claude"]);
        assert!(!capture.status.success());
        assert!(String::from_utf8_lossy(&capture.stderr).contains(expected_error));
        assert_eq!(std::fs::read_to_string(&live).unwrap(), credentials);
        assert_eq!(std::fs::read(asw.join("vault.enc")).unwrap(), saved);
    }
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

    let dir = tempfile::tempdir().unwrap();
    let comp = Command::new(asw_bin())
        .args(["completion", "pwsh"])
        .env("AUTH_SWITCH_HOME", dir.path().join("unused"))
        .output()
        .expect("asw completion pwsh should run");
    assert!(
        comp.status.success(),
        "{}",
        String::from_utf8_lossy(&comp.stderr)
    );
    assert!(!comp.stdout.is_empty());
    assert!(!dir.path().join("unused").exists());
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

#[derive(Clone)]
struct StoredRemoteEntry {
    body: Vec<u8>,
    provider: Option<String>,
    alias: Option<String>,
    email: Option<String>,
}

async fn mount_per_account_backup_server(
    pin: &str,
) -> (
    wiremock::MockServer,
    std::sync::Arc<std::sync::Mutex<std::collections::HashMap<String, StoredRemoteEntry>>>,
) {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use wiremock::{
        matchers::{header, method, path, path_regex},
        Mock, MockServer, Request, Respond, ResponseTemplate,
    };

    let store: Arc<Mutex<HashMap<String, StoredRemoteEntry>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let server = MockServer::start().await;

    fn decode_id(req: &Request) -> String {
        let seg = req
            .url
            .path()
            .strip_prefix("/accounts/")
            .unwrap_or_default();
        seg.replace("%3A", ":")
            .replace("%3a", ":")
            .replace("%40", "@")
    }

    struct PutAcct(Arc<Mutex<HashMap<String, StoredRemoteEntry>>>);
    impl Respond for PutAcct {
        fn respond(&self, req: &Request) -> ResponseTemplate {
            let id = decode_id(req);
            let hdr = |name: &str| {
                req.headers
                    .get(name)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string)
            };
            self.0.lock().unwrap().insert(
                id,
                StoredRemoteEntry {
                    body: req.body.clone(),
                    provider: hdr("x-account-provider"),
                    alias: hdr("x-account-alias"),
                    email: hdr("x-account-email"),
                },
            );
            ResponseTemplate::new(200)
        }
    }

    struct ListAccts(Arc<Mutex<HashMap<String, StoredRemoteEntry>>>);
    impl Respond for ListAccts {
        fn respond(&self, _req: &Request) -> ResponseTemplate {
            let map = self.0.lock().unwrap();
            let accounts: Vec<serde_json::Value> = map
                .iter()
                .map(|(id, e)| {
                    serde_json::json!({
                        "id": id,
                        "provider": e.provider,
                        "alias": e.alias,
                        "email": e.email,
                        "updated_at": 1_700_000_000,
                        "size": e.body.len()
                    })
                })
                .collect();
            ResponseTemplate::new(200).set_body_json(serde_json::json!({ "accounts": accounts }))
        }
    }

    struct GetAcct(Arc<Mutex<HashMap<String, StoredRemoteEntry>>>);
    impl Respond for GetAcct {
        fn respond(&self, req: &Request) -> ResponseTemplate {
            let id = decode_id(req);
            match self.0.lock().unwrap().get(&id) {
                Some(entry) => ResponseTemplate::new(200).set_body_bytes(entry.body.clone()),
                None => ResponseTemplate::new(404),
            }
        }
    }

    struct DelAcct(Arc<Mutex<HashMap<String, StoredRemoteEntry>>>);
    impl Respond for DelAcct {
        fn respond(&self, req: &Request) -> ResponseTemplate {
            let id = decode_id(req);
            self.0.lock().unwrap().remove(&id);
            ResponseTemplate::new(200)
        }
    }

    Mock::given(method("PUT"))
        .and(path_regex("^/accounts/.+"))
        .and(header("x-backup-pin", pin))
        .respond_with(PutAcct(store.clone()))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/accounts"))
        .and(header("x-backup-pin", pin))
        .respond_with(ListAccts(store.clone()))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path_regex("^/accounts/.+"))
        .and(header("x-backup-pin", pin))
        .respond_with(GetAcct(store.clone()))
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path_regex("^/accounts/.+"))
        .and(header("x-backup-pin", pin))
        .respond_with(DelAcct(store.clone()))
        .mount(&server)
        .await;

    (server, store)
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_backup_init_auto_upload_and_restore() {
    let (server, store) = mount_per_account_backup_server("424242").await;

    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let asw_home = dir.path().join("asw1");
    let asw_home_2 = dir.path().join("asw2");
    let claude_dir = home.join(".claude");
    let codex_dir = home.join(".codex");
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

    let url = server.uri();

    // 1. Single-command `asw backup init` auto-captures active logins & uploads per-account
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
        .env("CODEX_HOME", &codex_dir)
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

    {
        let map = store.lock().unwrap();
        let entry = map
            .get("claude:cl-uuid-bkp")
            .expect("backup init should upload per-account entry");
        let uploaded_text = String::from_utf8(entry.body.clone()).unwrap();
        assert!(uploaded_text.contains("aswb-v1"));
        assert!(!uploaded_text.contains("at-cl-secret"));
        assert!(!uploaded_text.contains("rt-cl-secret"));
    }

    // 2. Capture a distinct login and auto-upload updated metadata
    std::fs::write(
        claude_dir.join(".credentials.json"),
        r#"{"claudeAiOauth":{"accessToken":"another-access","refreshToken":"another-refresh","expiresAt":1700000000000,"subscriptionType":"max"}}"#,
    )
    .unwrap();
    store.lock().unwrap().clear();
    let add_out = Command::new(asw_bin())
        .args([
            "add",
            "-p",
            "claude",
            "--alias",
            "personal",
            "--new-session",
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
        .output()
        .unwrap();
    assert!(
        add_out.status.success(),
        "add stderr: {}",
        String::from_utf8_lossy(&add_out.stderr)
    );
    assert_eq!(
        store
            .lock()
            .unwrap()
            .get("claude:cl-uuid-bkp")
            .and_then(|e| e.alias.as_deref()),
        Some("personal")
    );

    // 2b. `asw backup list --json` shows remote accounts
    let remote_list_out = Command::new(asw_bin())
        .args(["backup", "list", "--json"])
        .env("AUTH_SWITCH_HOME", &asw_home)
        .env("AUTH_SWITCH_FORCE_FILE_VAULT", "1")
        .output()
        .unwrap();
    assert!(remote_list_out.status.success());
    let remote_parsed: serde_json::Value = serde_json::from_slice(&remote_list_out.stdout).unwrap();
    assert_eq!(remote_parsed["accounts"].as_array().unwrap().len(), 1);
    assert_eq!(remote_parsed["accounts"][0]["alias"], "personal");

    // 3. Selective restore by alias onto a clean device config dir
    let restore_out = Command::new(asw_bin())
        .args([
            "restore",
            "personal",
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

    let run_sessions = |args: &[&str]| {
        let out = Command::new(asw_bin())
            .arg("sessions")
            .args(args)
            .env("AUTH_SWITCH_HOME", &asw_home_2)
            .env("AUTH_SWITCH_FORCE_FILE_VAULT", "1")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        out.stdout
    };
    let sessions = || {
        serde_json::from_slice::<Vec<serde_json::Value>>(&run_sessions(&[
            "list", "personal", "--json",
        ]))
        .unwrap()
    };
    let restored = sessions();
    assert_eq!(restored.len(), 2);
    let expired = restored
        .iter()
        .find(|s| s["access_token_expired"] == true)
        .unwrap();
    let id = expired["id"].as_str().unwrap();
    assert_eq!(expired["selected"], true);
    run_sessions(&["label", "personal", id, "old-laptop"]);
    assert!(sessions().iter().any(|s| s["label"] == "old-laptop"));
    run_sessions(&["remove", "personal", "old-laptop"]);
    let remaining = sessions();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0]["selected"], true);

    // 4. `asw backup` on restored device works with zero flags
    store.lock().unwrap().clear();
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
    assert!(store.lock().unwrap().contains_key("claude:cl-uuid-bkp"));

    // 5. `asw backup delete personal` removes remote entry
    let del_out = Command::new(asw_bin())
        .args(["backup", "delete", "personal"])
        .env("AUTH_SWITCH_HOME", &asw_home_2)
        .env("AUTH_SWITCH_FORCE_FILE_VAULT", "1")
        .output()
        .unwrap();
    assert!(del_out.status.success());
    assert!(store.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_handoff_uploads_and_wipes_local_credentials() {
    use wiremock::{
        matchers::{method, path_regex},
        Mock, ResponseTemplate,
    };

    let (server, store) = mount_per_account_backup_server("998877").await;
    Mock::given(method("PUT"))
        .and(path_regex("^/fail/.*"))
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

    // Successful handoff uploads each account separately and wipes local asw + active CLI credentials
    let ok_out = Command::new(asw_bin())
        .args([
            "handoff",
            "--url",
            &server.uri(),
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
    assert_eq!(store.lock().unwrap().len(), 2);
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

    // Restore all onto new device
    let restore_out = Command::new(asw_bin())
        .args([
            "restore",
            "--url",
            &server.uri(),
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

#[tokio::test(flavor = "multi_thread")]
async fn cli_decommission_uploads_wipes_config_and_removes_binaries() {
    use wiremock::{
        matchers::{method, path_regex},
        Mock, ResponseTemplate,
    };

    let (server, store) = mount_per_account_backup_server("554433").await;
    Mock::given(method("PUT"))
        .and(path_regex("^/fail/.*"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let asw_root = dir.path().join("appdata").join("auth-switch");
    let asw_home = asw_root.join("config");
    let claude_dir = home.join(".claude");
    std::fs::create_dir_all(&claude_dir).unwrap();
    std::fs::write(
        claude_dir.join(".credentials.json"),
        r#"{"claudeAiOauth":{"accessToken":"at-decomm","refreshToken":"rt-decomm","subscriptionType":"max"}}"#,
    )
    .unwrap();
    std::fs::write(
        claude_dir.join(".claude.json"),
        r#"{"theme":"light","oauthAccount":{"accountUuid":"cl-uuid-dc","emailAddress":"dc@example.com"}}"#,
    )
    .unwrap();

    // Install copied test binaries in an isolated dedicated auth-switch/bin folder
    let bin_root = dir.path().join("install").join("auth-switch");
    let bin_dir = bin_root.join("bin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let exe_name = if cfg!(windows) { "asw.exe" } else { "asw" };
    let alt_name = if cfg!(windows) {
        "auth-switch.exe"
    } else {
        "auth-switch"
    };
    let copied_asw = bin_dir.join(exe_name);
    let copied_alt = bin_dir.join(alt_name);
    std::fs::copy(asw_bin(), &copied_asw).unwrap();
    std::fs::copy(asw_bin(), &copied_alt).unwrap();

    // Failed upload must keep everything intact
    let fail_out = Command::new(&copied_asw)
        .args([
            "decommission",
            "--url",
            &format!("{}/fail", server.uri()),
            "--pin-env",
            "TEST_DC_PIN",
            "--passphrase-env",
            "TEST_DC_PASS",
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
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("APPDATA", &home)
        .env("LOCALAPPDATA", &home)
        .env("TEST_DC_PIN", "554433")
        .env("TEST_DC_PASS", "decomm-passphrase")
        .output()
        .unwrap();
    assert!(!fail_out.status.success());
    assert!(asw_home.exists());
    assert!(copied_asw.exists());
    assert!(claude_dir.join(".credentials.json").exists());

    // Successful decommission backs up, wipes live + config dir, and removes binaries
    let ok_out = Command::new(&copied_asw)
        .args([
            "decommission",
            "--url",
            &server.uri(),
            "--pin-env",
            "TEST_DC_PIN",
            "--passphrase-env",
            "TEST_DC_PASS",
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
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("APPDATA", &home)
        .env("LOCALAPPDATA", &home)
        .env("TEST_DC_PIN", "554433")
        .env("TEST_DC_PASS", "decomm-passphrase")
        .output()
        .unwrap();
    assert!(
        ok_out.status.success(),
        "decommission stderr: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    assert!(store.lock().unwrap().contains_key("claude:cl-uuid-dc"));
    assert!(!asw_root.exists(), "auth-switch config root should be gone");
    assert!(!claude_dir.join(".credentials.json").exists());

    let claude_cfg: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(claude_dir.join(".claude.json")).unwrap())
            .unwrap();
    assert_eq!(claude_cfg["theme"], "light");
    assert!(claude_cfg.get("oauthAccount").is_none());

    // Wait briefly for Windows background cmd self-delete to finish
    for _ in 0..30 {
        if !copied_asw.exists() && !copied_alt.exists() && !bin_root.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(150));
    }
    assert!(!copied_asw.exists(), "asw binary should be deleted");
    assert!(!copied_alt.exists(), "auth-switch binary should be deleted");
    assert!(
        !bin_root.exists(),
        "dedicated auth-switch install folder should be removed"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn switching_renews_expired_sessions_and_preserves_active_on_rejection() {
    use serde_json::{json, Value};
    use std::fs;
    use wiremock::{
        matchers::{body_string_contains, method, path},
        Mock, MockServer, ResponseTemplate,
    };

    for (provider, rejected) in [
        ("claude", false),
        ("agy", false),
        ("claude", true),
        ("agy", true),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/token"))
            .and(body_string_contains("refresh-a"))
            .respond_with(if rejected {
                ResponseTemplate::new(400).set_body_json(json!({"error":"invalid_grant"}))
            } else {
                ResponseTemplate::new(200).set_body_json(json!({
                    "access_token":"renewed", "refresh_token":"rotated", "expires_in":3600
                }))
            })
            .expect(1)
            .mount(&server)
            .await;
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("home");
        let config = temp.path().join("asw");
        let claude = home.join(".claude");
        let token = home.join("agy-token");
        fs::create_dir_all(&claude).unwrap();
        fs::create_dir_all(&config).unwrap();
        #[cfg(target_os = "macos")]
        let test_path = {
            use std::os::unix::fs::PermissionsExt;

            // This fixture writes and inspects the file-backed Claude credentials.
            let bin = temp.path().join("bin");
            fs::create_dir(&bin).unwrap();
            let security = bin.join("security");
            fs::write(&security, "#!/bin/sh\nexit 1\n").unwrap();
            fs::set_permissions(&security, fs::Permissions::from_mode(0o755)).unwrap();
            std::env::join_paths(std::iter::once(bin).chain(std::env::split_paths(
                &std::env::var_os("PATH").unwrap_or_default(),
            )))
            .unwrap()
        };
        fs::write(config.join("providers.toml"), format!("[claude]\noauth_token_url = \"{0}/token\"\n[antigravity]\noauth_token_url = \"{0}/token\"\n", server.uri())).unwrap();
        let run = |args: &[&str]| {
            let mut command = Command::new(asw_bin());
            #[cfg(target_os = "macos")]
            command.env("PATH", &test_path);
            command
                .args(args)
                .env("AUTH_SWITCH_HOME", &config)
                .env("AUTH_SWITCH_FORCE_FILE_VAULT", "1")
                .env("AGY_AUTH_STORAGE", "file")
                .env("AGY_AUTH_AGY_TOKEN_FILE", &token)
                .env("AGY_AUTH_AGY_SETTINGS_FILE", home.join("settings.json"))
                .env("AGY_AUTH_CLIENT_ID", "mock")
                .env("AGY_AUTH_CLIENT_SECRET", "mock")
                .env("CLAUDE_CONFIG_DIR", &claude)
                .env("HOME", &home)
                .env("USERPROFILE", &home)
                .env("APPDATA", &home)
                .env("LOCALAPPDATA", &home)
                .output()
                .unwrap()
        };
        let capture = |name: &str| {
            if provider == "claude" {
                fs::write(
                    claude.join(".claude.json"),
                    json!({"oauthAccount":{"accountUuid":name}}).to_string(),
                )
                .unwrap();
                fs::write(claude.join(".credentials.json"), json!({"claudeAiOauth":{"accessToken":name,"refreshToken":format!("refresh-{name}"),"expiresAt":4102444800000i64}}).to_string()).unwrap();
            } else {
                fs::write(&token, json!({"token":{"access_token":name,"refresh_token":format!("refresh-{name}"),"expiry":"2100-01-01T00:00:00Z"},"id_token_email":format!("{name}@example.test")}).to_string()).unwrap();
            }
            let out = run(&["add", "-p", provider, "--alias", name]);
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        capture("b");
        capture("a");
        let out = run(&["switch", "-p", provider, "b"]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let registry: auth_switch_core::registry::Registry =
            serde_json::from_slice(&fs::read(config.join("registry.json")).unwrap()).unwrap();
        let pid = if provider == "claude" {
            auth_switch_core::provider::ProviderId::Claude
        } else {
            auth_switch_core::provider::ProviderId::Antigravity
        };
        let account_id = &registry.previous_active[&pid];
        let vault = auth_switch_core::vault::EncryptedFileVault::new(
            config.join("vault.enc"),
            auth_switch_core::vault::EncryptedFileVault::default_passphrase_for_dir(&config)
                .unwrap(),
        );
        let mut sessions =
            auth_switch_core::credential_sessions::CredentialSessions::load(&vault, account_id)
                .unwrap();
        let session_id = sessions.selected().unwrap().id.clone();
        let saved = sessions.session_mut(&session_id).unwrap();
        saved.label = Some("saved session".into());
        saved.access_token_expires_at = Some(946684800);
        if provider == "claude" {
            saved.secret.payload["credentials_json"]["claudeAiOauth"]["expiresAt"] =
                json!(946684800000i64);
        } else {
            saved.secret.payload["token_file"]["token"]["expiry"] = json!("2000-01-01T00:00:00Z");
        }
        sessions.save(&vault, account_id, pid).unwrap();
        let live_path = if provider == "claude" {
            claude.join(".credentials.json")
        } else {
            token.clone()
        };
        let before_live = fs::read(&live_path).unwrap();
        let before_registry: Value =
            serde_json::from_slice(&fs::read(config.join("registry.json")).unwrap()).unwrap();
        if provider == "claude" && !rejected {
            // Hold the same cross-process lock that `asw run` holds while Claude runs.
            let managed_run = auth_switch_core::session::SessionManager::new(&config)
                .lock_account_run(account_id)
                .unwrap();
            let blocked = run(&["switch", "-p", provider, "-"]);
            assert!(
                !blocked.status.success(),
                "switch succeeded during a managed run"
            );
            assert!(String::from_utf8_lossy(&blocked.stderr).contains("managed Claude session"));
            assert!(server.received_requests().await.unwrap().is_empty());
            assert_eq!(fs::read(&live_path).unwrap(), before_live);
            let after: Value =
                serde_json::from_slice(&fs::read(config.join("registry.json")).unwrap()).unwrap();
            assert_eq!(after["active"], before_registry["active"]);
            assert_eq!(after["previous_active"], before_registry["previous_active"]);
            drop(managed_run);
        }
        let out = run(&["switch", "-p", provider, "-"]);
        if rejected {
            assert!(!out.status.success());
            assert!(String::from_utf8_lossy(&out.stderr).contains("fresh login"));
            assert_eq!(fs::read(&live_path).unwrap(), before_live);
            let after: Value =
                serde_json::from_slice(&fs::read(config.join("registry.json")).unwrap()).unwrap();
            assert_eq!(after["active"], before_registry["active"]);
            assert_eq!(after["previous_active"], before_registry["previous_active"]);
            continue;
        }
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let live: Value = serde_json::from_slice(
            &fs::read(if provider == "claude" {
                claude.join(".credentials.json")
            } else {
                token.clone()
            })
            .unwrap(),
        )
        .unwrap();
        let (access, refresh) = if provider == "claude" {
            (
                &live["claudeAiOauth"]["accessToken"],
                &live["claudeAiOauth"]["refreshToken"],
            )
        } else {
            (
                &live["token"]["access_token"],
                &live["token"]["refresh_token"],
            )
        };
        assert_eq!(access, "renewed");
        assert_eq!(refresh, "rotated");
        let saved =
            auth_switch_core::credential_sessions::CredentialSessions::load(&vault, account_id)
                .unwrap();
        assert_eq!(saved.selected().unwrap().id, session_id);
        assert_eq!(
            saved.selected().unwrap().label.as_deref(),
            Some("saved session")
        );

        for name in ["b", "a"] {
            let out = run(&["switch", "-p", provider, name]);
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}
