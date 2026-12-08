use std::collections::HashMap;
use std::process::Command;
use std::sync::{Arc, Mutex};

use wiremock::{
    matchers::{header, method, path_regex},
    Mock, MockServer, Request, Respond, ResponseTemplate,
};

fn decomm_bin() -> &'static str {
    env!("CARGO_BIN_EXE_asw-decommission")
}

async fn start_mock_server(pin: &str) -> (MockServer, Arc<Mutex<HashMap<String, Vec<u8>>>>) {
    let store: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
    let server = MockServer::start().await;

    struct PutAcct(Arc<Mutex<HashMap<String, Vec<u8>>>>);
    impl Respond for PutAcct {
        fn respond(&self, req: &Request) -> ResponseTemplate {
            let id = req
                .url
                .path()
                .strip_prefix("/accounts/")
                .unwrap_or_default()
                .replace("%3A", ":")
                .replace("%3a", ":");
            self.0.lock().unwrap().insert(id, req.body.clone());
            ResponseTemplate::new(200)
        }
    }

    Mock::given(method("PUT"))
        .and(path_regex("^/accounts/.+"))
        .and(header("x-backup-pin", pin))
        .respond_with(PutAcct(store.clone()))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path_regex("^/fail/.*"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;

    (server, store)
}

#[tokio::test(flavor = "multi_thread")]
async fn decommission_on_fresh_pc_uploads_clears_live_and_leaves_no_config() {
    let (server, store) = start_mock_server("778899").await;

    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let appdata_root = dir.path().join("appdata").join("auth-switch");
    let asw_home = appdata_root.join("config");
    let claude_dir = home.join(".claude");
    let codex_dir = home.join(".codex");
    std::fs::create_dir_all(&claude_dir).unwrap();
    std::fs::create_dir_all(&codex_dir).unwrap();
    std::fs::write(
        claude_dir.join(".credentials.json"),
        r#"{"claudeAiOauth":{"accessToken":"at-slim","refreshToken":"rt-slim","subscriptionType":"max"}}"#,
    )
    .unwrap();
    std::fs::write(
        claude_dir.join(".claude.json"),
        r#"{"theme":"dark","oauthAccount":{"accountUuid":"cl-slim-1","emailAddress":"slim@example.com"}}"#,
    )
    .unwrap();
    std::fs::write(
        codex_dir.join("auth.json"),
        r#"{"OPENAI_API_KEY":"sk-slim-123"}"#,
    )
    .unwrap();

    // Failed upload must leave everything untouched
    let fail = Command::new(decomm_bin())
        .args([
            "--url",
            &format!("{}/fail", server.uri()),
            "--pin",
            "778899",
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
        .output()
        .unwrap();
    assert!(!fail.status.success());
    assert!(claude_dir.join(".credentials.json").exists());
    assert!(codex_dir.join("auth.json").exists());
    assert!(!appdata_root.exists());

    // Successful run with --pin + --yes (auto-reuses PIN as passphrase)
    let ok = Command::new(decomm_bin())
        .args(["--url", &server.uri(), "--pin", "778899", "--yes"])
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
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ok.stderr)
    );

    assert_eq!(store.lock().unwrap().len(), 2);
    assert!(!claude_dir.join(".credentials.json").exists());
    assert!(!codex_dir.join("auth.json").exists());
    assert!(
        !appdata_root.exists(),
        "fresh PC must not leave auth-switch dir"
    );

    let claude_cfg: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(claude_dir.join(".claude.json")).unwrap())
            .unwrap();
    assert_eq!(claude_cfg["theme"], "dark");
    assert!(claude_cfg.get("oauthAccount").is_none());
}
