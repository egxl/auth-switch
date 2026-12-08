# Upstream Sync Playbook

`auth-switch` combines capabilities from **realiti4/claude-swap** (Python) and **loongphy/codex-auth** (Zig) into isolated Rust crates (`crates/auth-switch-claude` and `crates/auth-switch-codex`).

## 4-Step Update Workflow

1. **Detect Drift**
   Run the drift checker locally or check the weekly `upstream-sync` GitHub Issue:
   ```powershell
   powershell -File .\scripts\sync-upstream.ps1
   ```
2. **Volatile Constants (`providers.toml`)**
   If an upstream update only changed a model ID (e.g. `claude-haiku-*`), OAuth client/URL, or Codex plan tag (`plan_aliases`), update `crates/auth-switch-core/providers.toml` (or your local `<config_dir>/providers.toml` via `asw config update-defs`).
3. **Protocol / Logic Ports**
   Consult `upstream/sources.toml` to see which Rust module maps to each changed upstream file, port the delta, and add a unit/fixture test.
4. **Bump Pin & Verify**
   ```powershell
   powershell -File .\scripts\sync-upstream.ps1 -MarkSyncedRepo claude-swap -MarkSyncedSha <new_sha>
   cargo test --workspace
   ```

## Antigravity CLI

Antigravity CLI tracks [`fikrilal/agy-auth` v0.5.3](https://github.com/fikrilal/agy-auth/releases/tag/v0.5.3) at `c3aefae1ca1deee060100e4c369f7f09d261c74a`. Its file, OAuth, and quota mappings are in the `agy-auth` section of `upstream/sources.toml`.
