use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use chrono::Utc;
use reqwest::header::HeaderMap;
use serde_json::Value;

use auth_switch_core::error::{CoreError, Result};
use auth_switch_core::provider::{QuotaWindow, RefreshOutcome, UsageSnapshot, UsageSource};
use auth_switch_core::providers_config::ClaudeProviderDefs;

#[derive(Clone, Default)]
pub struct RefreshGate {
    locks: Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
}

impl RefreshGate {
    fn lock_for(&self, account_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut map = self.locks.lock().expect("refresh gate mutex poisoned");
        map.entry(account_id.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    pub async fn refresh_oauth_token(
        &self,
        account_id: &str,
        client: &reqwest::Client,
        defs: &ClaudeProviderDefs,
        creds: &Value,
    ) -> Result<Option<Value>> {
        let mutex = self.lock_for(account_id);
        let _guard = mutex.lock().await;

        let refresh_token = match creds
            .get("claudeAiOauth")
            .and_then(|o| o.get("refreshToken"))
            .and_then(|v| v.as_str())
        {
            Some(rt) if !rt.is_empty() => rt.to_string(),
            _ => return Ok(None),
        };

        let body = serde_json::json!({
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
            "client_id": defs.oauth_client_id,
        });

        let resp = client
            .post(&defs.oauth_token_url)
            .json(&body)
            .send()
            .await?;

        if !resp.status().is_success() {
            let status = resp.status();
            let body: Value = resp.json().await.unwrap_or_default();
            let rejected = body.get("error").and_then(|e| {
                e.as_str()
                    .or_else(|| e.get("type").and_then(|v| v.as_str()))
            }) == Some("invalid_grant");
            if status.as_u16() == 401 || (status.as_u16() == 400 && rejected) {
                return Err(CoreError::OAuthRejected(format!("Claude HTTP {status}")));
            }
            return Err(CoreError::Provider(format!(
                "Claude OAuth refresh failed with HTTP {status}"
            )));
        }

        let token_resp: Value = resp.json().await?;
        let access = token_resp
            .get("access_token")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty());
        let expiry = token_resp
            .get("expires_in")
            .and_then(|v| v.as_i64())
            .filter(|n| *n > 0)
            .and_then(|n| Utc::now().timestamp().checked_add(n))
            .and_then(|n| n.checked_mul(1000));
        let (Some(access), Some(expiry)) = (access, expiry) else {
            return Err(CoreError::Provider(
                "Claude OAuth response omitted a usable access token or expiry".into(),
            ));
        };
        let mut updated = creds.clone();
        let oauth = updated
            .as_object_mut()
            .and_then(|m| m.get_mut("claudeAiOauth"))
            .and_then(|o| o.as_object_mut())
            .ok_or_else(|| CoreError::Provider("missing claudeAiOauth object".into()))?;

        oauth.insert("accessToken".into(), Value::String(access.to_string()));
        if let Some(rt) = token_resp
            .get("refresh_token")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
        {
            oauth.insert("refreshToken".into(), Value::String(rt.to_string()));
        }
        oauth.insert("expiresAt".into(), Value::Number(expiry.into()));

        Ok(Some(updated))
    }
}

pub async fn probe_usage(
    client: &reqwest::Client,
    defs: &ClaudeProviderDefs,
    access_token: &str,
    fable_probe: bool,
) -> Result<UsageSnapshot> {
    let body = serde_json::json!({
        "model": defs.usage_probe_model,
        "max_tokens": 1,
        "system": defs.usage_probe_system,
        "messages": [{"role": "user", "content": "."}]
    });

    let resp = client
        .post(&defs.usage_probe_url)
        .header("Authorization", format!("Bearer {access_token}"))
        .header("anthropic-version", &defs.usage_probe_api_version)
        .header("anthropic-beta", &defs.oauth_beta_header)
        .json(&body)
        .send()
        .await?;

    let status = resp.status();
    let headers = resp.headers().clone();

    if !status.is_success() {
        return Ok(UsageSnapshot {
            source: UsageSource::Api,
            updated_at: Some(Utc::now().timestamp()),
            refresh: RefreshOutcome {
                requested: true,
                method: Some("header_probe".into()),
                status: "http_error".into(),
                http_status: Some(status.as_u16()),
                error_code: None,
            },
            ..Default::default()
        });
    }

    let mut snap = parse_rate_limit_headers(&headers);

    if fable_probe {
        for (model_id, prefix) in &defs.scoped_models {
            let scoped_body = serde_json::json!({
                "model": model_id,
                "max_tokens": 1,
                "system": defs.usage_probe_system,
                "messages": [{"role": "user", "content": "."}]
            });
            if let Ok(r) = client
                .post(&defs.usage_probe_url)
                .header("Authorization", format!("Bearer {access_token}"))
                .header("anthropic-version", &defs.usage_probe_api_version)
                .header("anthropic-beta", &defs.oauth_beta_header)
                .json(&scoped_body)
                .send()
                .await
            {
                if r.status().is_success() {
                    if let Some(win) = parse_window(r.headers(), prefix, prefix, 10080) {
                        snap.scoped.push(win);
                    }
                }
            }
        }
    }

    Ok(snap)
}

pub fn parse_rate_limit_headers(headers: &HeaderMap) -> UsageSnapshot {
    let primary = parse_window(headers, "5h", "5h", 300);
    let secondary = parse_window(headers, "7d", "7d", 10080);

    UsageSnapshot {
        source: UsageSource::Api,
        updated_at: Some(Utc::now().timestamp()),
        primary,
        secondary,
        scoped: Vec::new(),
        reset_credits_count: None,
        reset_credits: Vec::new(),
        plan_override: None,
        account_name_override: None,
        refresh: RefreshOutcome {
            requested: true,
            method: Some("header_probe".into()),
            status: "ok".into(),
            http_status: Some(200),
            error_code: None,
        },
    }
}

fn parse_window(
    headers: &HeaderMap,
    prefix: &str,
    label: &str,
    window_minutes: u32,
) -> Option<QuotaWindow> {
    let util_key = format!("anthropic-ratelimit-unified-{prefix}-utilization");
    let reset_key = format!("anthropic-ratelimit-unified-{prefix}-reset");

    let util_raw = headers.get(&util_key)?.to_str().ok()?;
    let util_frac: f64 = util_raw.parse().ok()?;
    let used_percent = if util_frac <= 1.0 {
        (util_frac * 100.0).clamp(0.0, 100.0)
    } else {
        util_frac.clamp(0.0, 100.0)
    };

    let resets_at = headers
        .get(&reset_key)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<i64>().ok());

    Some(QuotaWindow {
        id: prefix.to_string(),
        label: label.to_string(),
        used_percent,
        window_minutes,
        resets_at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::HeaderValue;

    #[test]
    fn parses_unified_rate_limit_headers() {
        let mut h = HeaderMap::new();
        h.insert(
            "anthropic-ratelimit-unified-5h-utilization",
            HeaderValue::from_static("0.42"),
        );
        h.insert(
            "anthropic-ratelimit-unified-5h-reset",
            HeaderValue::from_static("1730010000"),
        );
        h.insert(
            "anthropic-ratelimit-unified-7d-utilization",
            HeaderValue::from_static("0.75"),
        );
        h.insert(
            "anthropic-ratelimit-unified-7d-reset",
            HeaderValue::from_static("1730500000"),
        );

        let snap = parse_rate_limit_headers(&h);
        let p = snap.primary.unwrap();
        assert!((p.used_percent - 42.0).abs() < 0.01);
        assert_eq!(p.resets_at, Some(1730010000));

        let s = snap.secondary.unwrap();
        assert!((s.used_percent - 75.0).abs() < 0.01);
        assert_eq!(s.resets_at, Some(1730500000));
    }
}
