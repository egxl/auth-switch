use std::path::Path;

use tokio::process::Command;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonOutcome {
    NotRunning,
    Reloaded,
    Restarted,
    Skipped,
}

pub async fn coordinate_codex_daemon(codex_home: &Path, no_restart_daemon: bool) -> DaemonOutcome {
    let sock = codex_home
        .join("app-server-control")
        .join("app-server-control.sock");
    if !sock.exists() {
        return DaemonOutcome::NotRunning;
    }

    if no_restart_daemon {
        let out = Command::new("codex")
            .args(["app-server", "daemon", "reload-auth"])
            .env("CODEX_HOME", codex_home)
            .output()
            .await;
        if out.is_ok_and(|o| o.status.success()) {
            return DaemonOutcome::Reloaded;
        }
        return DaemonOutcome::Skipped;
    }

    let out = Command::new("codex")
        .args(["app-server", "daemon", "restart"])
        .env("CODEX_HOME", codex_home)
        .output()
        .await;
    if out.is_ok_and(|o| o.status.success()) {
        DaemonOutcome::Restarted
    } else {
        DaemonOutcome::Skipped
    }
}
