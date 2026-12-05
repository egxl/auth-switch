use std::path::Path;

use chrono::Utc;
use serde_json::Value;
use uuid::Uuid;

use auth_switch_core::error::{CoreError, Result};
use auth_switch_core::provider::{
    QuotaWindow, RefreshOutcome, ResetCreditCard, ResetCreditResult, UsageSnapshot, UsageSource,
};
use auth_switch_core::providers_config::ProvidersConfig;

pub async fn fetch_codex_usage_api(
    client: &reqwest::Client,
    defs: &ProvidersConfig,
    access_token: &str,
    chatgpt_account_id: Option<&str>,
) -> Result<UsageSnapshot> {
    let mut req = client
        .get(&defs.codex.usage_url)
        .header("Authorization", format!("Bearer {access_token}"));
    if let Some(acct_id) = chatgpt_account_id {
        req = req.header("ChatGPT-Account-Id", acct_id);
    }

    let resp = req.send().await?;
    let status = resp.status();
    if !status.is_success() {
        return Ok(UsageSnapshot {
            source: UsageSource::Api,
            updated_at: Some(Utc::now().timestamp()),
            refresh: RefreshOutcome {
                requested: true,
                method: Some("api".into()),
                status: "http_error".into(),
                http_status: Some(status.as_u16()),
                error_code: None,
            },
            ..Default::default()
        });
    }

    let body: Value = resp.json().await?;
    let mut snap = parse_wham_usage_json(&body, defs);

    // Best-effort reset credits list
    let mut rc_req = client
        .get(&defs.codex.reset_credits_url)
        .header("Authorization", format!("Bearer {access_token}"));
    if let Some(acct_id) = chatgpt_account_id {
        rc_req = rc_req.header("ChatGPT-Account-Id", acct_id);
    }
    if let Ok(rc_resp) = rc_req.send().await {
        if rc_resp.status().is_success() {
            if let Ok(rc_json) = rc_resp.json::<Value>().await {
                snap.reset_credits = parse_reset_credits_list(&rc_json);
            }
        }
    }

    // Best-effort team/account name refresh
    let mut acc_req = client
        .get(&defs.codex.accounts_url)
        .header("Authorization", format!("Bearer {access_token}"));
    if let Some(acct_id) = chatgpt_account_id {
        acc_req = acc_req.header("ChatGPT-Account-Id", acct_id);
    }
    if let Ok(acc_resp) = acc_req.send().await {
        if acc_resp.status().is_success() {
            if let Ok(acc_json) = acc_resp.json::<Value>().await {
                if let Some(target_id) = chatgpt_account_id {
                    snap.account_name_override = parse_account_name(&acc_json, target_id);
                }
            }
        }
    }

    Ok(snap)
}

pub fn parse_wham_usage_json(body: &Value, defs: &ProvidersConfig) -> UsageSnapshot {
    let rate_limit = body.get("rate_limit");
    let primary = rate_limit
        .and_then(|r| r.get("primary_window"))
        .and_then(|w| parse_codex_window(w, "5h", "5h", 300));
    let secondary = rate_limit
        .and_then(|r| r.get("secondary_window"))
        .and_then(|w| parse_codex_window(w, "7d", "7d", 10080));

    let plan_override = body
        .get("plan_type")
        .and_then(|v| v.as_str())
        .map(|raw| defs.normalize_codex_plan(raw));

    let reset_credits_count = body
        .get("reset_credits")
        .or_else(|| body.get("rate_limit_reset_credits"))
        .and_then(|v| v.as_u64())
        .map(|n| n as u32);

    UsageSnapshot {
        source: UsageSource::Api,
        updated_at: Some(Utc::now().timestamp()),
        primary,
        secondary,
        scoped: Vec::new(),
        reset_credits_count,
        reset_credits: Vec::new(),
        plan_override,
        account_name_override: None,
        refresh: RefreshOutcome {
            requested: true,
            method: Some("api".into()),
            status: "ok".into(),
            http_status: Some(200),
            error_code: None,
        },
    }
}

fn parse_codex_window(
    w: &Value,
    id: &str,
    label: &str,
    default_minutes: u32,
) -> Option<QuotaWindow> {
    let used_percent = w.get("used_percent").and_then(|v| v.as_f64())?;
    let window_minutes = w
        .get("limit_window_seconds")
        .and_then(|v| v.as_u64())
        .map(|s| (s / 60) as u32)
        .unwrap_or(default_minutes);
    let resets_at = w.get("reset_at").and_then(|v| v.as_i64());

    Some(QuotaWindow {
        id: id.into(),
        label: label.into(),
        used_percent: used_percent.clamp(0.0, 100.0),
        window_minutes,
        resets_at,
    })
}

pub fn parse_reset_credits_list(body: &Value) -> Vec<ResetCreditCard> {
    let Some(items) = body.get("credits").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|item| {
            let id = item.get("id")?.as_str()?.to_string();
            let status = item
                .get("status")
                .and_then(|v| v.as_str())
                .unwrap_or("available")
                .to_string();
            let expires_at = item.get("expires_at").and_then(|v| v.as_i64());
            let title = item
                .get("title")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            Some(ResetCreditCard {
                id,
                status,
                expires_at,
                title,
            })
        })
        .collect()
}

fn parse_account_name(body: &Value, target_id: &str) -> Option<String> {
    let items = body.get("items")?.as_array()?;
    for item in items {
        if item.get("id").and_then(|v| v.as_str()) == Some(target_id) {
            if let Some(name) = item.get("name").and_then(|v| v.as_str()) {
                let trimmed = name.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
        }
    }
    None
}

pub async fn consume_reset_credit(
    client: &reqwest::Client,
    defs: &ProvidersConfig,
    access_token: &str,
    chatgpt_account_id: Option<&str>,
    credit_id: &str,
) -> Result<ResetCreditResult> {
    let redeem_request_id = Uuid::new_v4().to_string();
    let payload = serde_json::json!({
        "redeem_request_id": redeem_request_id,
        "credit_id": credit_id,
    });

    let mut req = client
        .post(&defs.codex.reset_credits_consume_url)
        .header("Authorization", format!("Bearer {access_token}"))
        .header("Accept", "application/json")
        .json(&payload);
    if let Some(acct_id) = chatgpt_account_id {
        req = req.header("ChatGPT-Account-Id", acct_id);
    }

    let resp = req.send().await?;
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(CoreError::Provider(format!(
            "reset credit consume failed with HTTP {status}: {text}"
        )));
    }

    Ok(ResetCreditResult {
        credit_id: credit_id.to_string(),
        status: "redeemed".into(),
        message: "Reset credit redeemed successfully".into(),
    })
}

/// `--skip-api` local fallback: scan `$CODEX_HOME/sessions/**/rollout-*.jsonl` for latest `rate_limits`.
pub fn scan_local_rollout_usage(codex_home: &Path) -> UsageSnapshot {
    let sessions_dir = codex_home.join("sessions");
    if !sessions_dir.exists() {
        return UsageSnapshot::default();
    }

    let mut newest_file: Option<(std::time::SystemTime, std::path::PathBuf)> = None;
    collect_newest_rollout(&sessions_dir, &mut newest_file);

    let Some((_, path)) = newest_file else {
        return UsageSnapshot::default();
    };
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return UsageSnapshot::default();
    };

    for line in raw.lines().rev() {
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if let Some(rl) = v
            .get("payload")
            .and_then(|p| p.get("rate_limits"))
            .or_else(|| v.get("rate_limits"))
        {
            if rl.is_null() {
                continue;
            }
            let primary = rl
                .get("primary")
                .and_then(|w| parse_codex_window(w, "5h", "5h", 300));
            let secondary = rl
                .get("secondary")
                .and_then(|w| parse_codex_window(w, "7d", "7d", 10080));
            if primary.is_some() || secondary.is_some() {
                return UsageSnapshot {
                    source: UsageSource::Local,
                    updated_at: Some(Utc::now().timestamp()),
                    primary,
                    secondary,
                    refresh: RefreshOutcome {
                        requested: true,
                        method: Some("local".into()),
                        status: "ok".into(),
                        http_status: None,
                        error_code: None,
                    },
                    ..Default::default()
                };
            }
        }
    }

    UsageSnapshot::default()
}

fn collect_newest_rollout(
    dir: &Path,
    best: &mut Option<(std::time::SystemTime, std::path::PathBuf)>,
) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_newest_rollout(&path, best);
        } else if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            if name.starts_with("rollout-") && name.ends_with(".jsonl") {
                if let Ok(meta) = entry.metadata() {
                    if let Ok(mtime) = meta.modified() {
                        if best.as_ref().is_none_or(|(b, _)| mtime > *b) {
                            *best = Some((mtime, path));
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_wham_usage_and_rollout_fallback() {
        let defs = ProvidersConfig::load_default().unwrap();
        let body = serde_json::json!({
            "plan_type": "ent26",
            "reset_credits": 2,
            "rate_limit": {
                "primary_window": { "used_percent": 18.5, "limit_window_seconds": 18000, "reset_at": 1730010000 },
                "secondary_window": { "used_percent": 44.0, "limit_window_seconds": 604800, "reset_at": 1730500000 }
            }
        });
        let snap = parse_wham_usage_json(&body, &defs);
        assert_eq!(snap.plan_override.as_deref(), Some("enterprise"));
        assert_eq!(snap.reset_credits_count, Some(2));
        assert!((snap.primary.unwrap().used_percent - 18.5).abs() < 0.01);

        let dir = tempfile::tempdir().unwrap();
        let sess = dir.path().join("sessions/2026-12");
        std::fs::create_dir_all(&sess).unwrap();
        std::fs::write(
            sess.join("rollout-001.jsonl"),
            r#"{"payload":{"rate_limits":{"primary":{"used_percent":33.0,"reset_at":1730020000}}}}"#,
        )
        .unwrap();
        let local = scan_local_rollout_usage(dir.path());
        assert_eq!(local.source, UsageSource::Local);
        assert!((local.primary.unwrap().used_percent - 33.0).abs() < 0.01);
    }
}
