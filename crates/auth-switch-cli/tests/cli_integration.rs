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
        .env("CLAUDE_CONFIG_DIR", &claude_dir)
        .env("HOME", &home)
        .env("USERPROFILE", &home)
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
        .env("CLAUDE_CONFIG_DIR", &claude_dir)
        .env("HOME", &home)
        .env("USERPROFILE", &home)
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
