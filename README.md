# `auth-switch` (`asw`)

Unified cross-platform Rust CLI & `ratatui` dashboard combining **[realiti4/claude-swap](https://github.com/realiti4/claude-swap)**, **[loongphy/codex-auth](https://github.com/loongphy/codex-auth)**, and **[fikrilal/agy-auth](https://github.com/fikrilal/agy-auth)** for managing **Claude Code**, **OpenAI Codex**, and **Antigravity CLI** accounts side by side.

## Highlights

- **Unified Multi-Provider CLI & TUI:** Manage Claude Code, Codex, and Antigravity CLI accounts from `asw` / `auth-switch`, with `-p claude|codex|antigravity` filtering and a live `All | Claude Code | Codex | Antigravity` `ratatui` dashboard.
- **Secure Storage & Portable Backups:** Secrets are stored in the OS native keyring (Windows Credential Manager, macOS Keychain, Linux Secret Service) with an Argon2id + ChaCha20-Poly1305 encrypted file fallback, plus passphrase-encrypted `.aswb` bundles for moving devices.
- **Auto-Switching (`asw auto`):** 5 quota strategies (`best`, `weekly-first`, `consume-first`, `priority-consume-first`, `next-available`), separate 5h/7d thresholds, cooldowns, hysteresis, and `--once` cron exit codes.
- **Isolated Terminal Sessions (`asw run` & `asw map`):** Run parallel accounts per terminal (`CLAUDE_CONFIG_DIR` / `CODEX_HOME`) and bind directories to accounts.
- **Codex & Legacy Interop:** `codex app-server` daemon reload/restart, `asw reset` for Codex reset credits, `--skip-api` rollout fallback, `--cpa` CLIProxyAPI import/export, and `asw import --from claude-swap|codex-auth` migration.
- **Antigravity CLI:** Use `-p antigravity` or `-p agy` and press `4` for the Antigravity TUI tab. Import an existing `agy-auth` directory with `asw import <agy-auth-dir> --from agy-auth`. Restart `agy` after switching accounts.
- **PIN-Protected Online Backup (`asw backup` / `asw restore`):** Encrypted `.aswb` bundles can be auto-uploaded to a zero-login Cloudflare Worker (`deploy/cloudflare-worker/`) or Supabase Edge Function (`deploy/supabase-edge-function/`) on account changes, switches, and token refreshes.
- **Data-Driven Protocol Defs & Upstream Sync:** Volatile endpoints, probe model IDs, and plan aliases live in `providers.toml`, tracked against upstream baselines in `upstream/sources.toml`.

## Quick Start

**Windows one-line install (zero dependencies from GitHub Releases, or auto-installs Rust/Build Tools from source):**
```powershell
irm https://raw.githubusercontent.com/egxl/auth-switch/master/install.ps1 | iex
```

**Windows zero-install ephemeral decommission (downloads slim binary to `%TEMP%`, backs up, wipes local logins, deletes itself):**
```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/egxl/auth-switch/master/decommission.ps1))) -Url <endpoint> -Pin <pin> -Yes
```

**Or build from source:**
```bash
cargo install --path crates/auth-switch-cli
asw add                   # Snapshot active Claude Code / Codex / Antigravity CLI logins
asw list                  # View 5h/7d quotas and active accounts
asw                       # Launch unified interactive TUI
asw switch -p codex work  # Switch active Codex account
asw auto                  # Watch and auto-rotate before rate limits
asw backup init --url <endpoint>  # Configure auto-backup and upload each account
asw backup list                   # List per-account backups stored on the server
asw backup mirror --url <endpoint> # Configure an independent cloud copy
asw backup history <account> --source local
asw backup download <account> --version <id> --source mirror --out recovery.aswb
asw handoff [selector]            # Back up online, then wipe local credentials
asw decommission                  # Back up, wipe all local data/CLI logins, and uninstall asw
asw restore [selector]            # Restore one or all accounts on a new device
asw sessions list <account>       # Show login sessions and access token expiry
```

Configured backups save an encrypted local history and upload the same versions
to the primary endpoint and optional mirror. Use `asw backup status` to check for
pending cloud uploads. History supports `local`, `primary`, and `mirror` sources.
Use the full account ID to find history after removing an account.

`asw restore <account> --version <id> --source primary` merges missing sessions
without changing the active login or requesting a token refresh. Use
`--passphrase-env` with an older snapshot encrypted under a previous passphrase.
A historical refresh token may already have been rotated by the provider.
Removing an account locally keeps backup history. To remove its backups across
the configured destinations, use `asw backup delete <account> --purge-history`.

## Saved login sessions

`asw add` and `asw login` save credentials under the account. A distinct login
adds a session and becomes the selected session. Restore adds missing sessions
while preserving local credentials and the current selection.
For a distinct Claude login created outside Auth Switch, use
`asw add -p claude --new-session` to capture it explicitly.

```bash
asw sessions list work
asw sessions label work <session-id> laptop
asw sessions select work laptop
asw switch work
asw sessions remove work <expired-session-id>
```

Use a session ID, a unique ID prefix, or a label. An expired access token may
still be refreshable. Removing a session deletes its saved credential. Switching
applies the currently selected session to the provider CLI.

In the TUI, press `r` to refresh the selected account or `R` to refresh the
current tab. The **All** tab refreshes every account. Press Enter to switch
accounts. The footer shows progress while you continue navigating.
The account inspector opens by default, and expired tokens carry an
`EXPIRED` label. Press `i` to toggle the inspector, `/` to filter, or `?` for help.
