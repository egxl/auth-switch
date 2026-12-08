use std::path::PathBuf;

use auth_switch_core::{
    error::Result,
    provider::{QuotaWindow, UsageSnapshot, UsageSource},
    providers_config::ProvidersConfig,
};
use chrono::Utc;
use reqwest::Client;
use serde::Deserialize;
use serde_json::json;

use crate::{
    env_value,
    token::{nonempty, timestamp, AgyTokenFile},
};

fn project_id(token: &AgyTokenFile, defs: &ProvidersConfig, cache_file: PathBuf) -> String {
    token
        .project_id
        .as_deref()
        .and_then(nonempty)
        .map(str::to_owned)
        .or_else(|| {
            [
                "AGY_AUTH_PROJECT_ID",
                "ANTIGRAVITY_PROJECT_ID",
                "GEMINI_DEFAULT_PROJECT",
            ]
            .into_iter()
            .find_map(|name| env_value(name).map(|value| value.trim().to_owned()))
        })
        .or_else(|| {
            std::fs::read_to_string(cache_file)
                .ok()
                .and_then(|value| nonempty(&value).map(str::to_owned))
        })
        .unwrap_or_else(|| defs.antigravity.fallback_project_id.clone())
}

pub async fn fetch_antigravity_usage(
    http: &Client,
    defs: &ProvidersConfig,
    token: &AgyTokenFile,
    cache_file: PathBuf,
) -> Result<UsageSnapshot> {
    let project = project_id(token, defs, cache_file);
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "x86" => "386",
        arch => arch,
    };
    let method = if token.is_gcp() { "gcp" } else { "consumer" };
    let user_agent = format!(
        "{} (auth-switch; os_type={}; arch={arch}; auth_method={method})",
        defs.antigravity.user_agent_prefix,
        std::env::consts::OS
    );
    let request = |method: &str| {
        http.post(format!(
            "{}:{method}",
            defs.antigravity.usage_endpoint.trim_end_matches('/')
        ))
        .bearer_auth(&token.token.access_token)
        .header(reqwest::header::USER_AGENT, &user_agent)
    };
    let assist: Assist = request("loadCodeAssist")
        .json(&json!({
            "cloudaicompanionProject": project,
            "metadata": {
                "ideType": "IDE_UNSPECIFIED", "platform": "PLATFORM_UNSPECIFIED",
                "pluginType": "GEMINI", "duetProject": project
            }
        }))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let quota: Quota = request("retrieveUserQuotaSummary")
        .json(&json!({ "project": project }))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;

    let plan_override = if token.is_gcp() {
        Some("PayGo".into())
    } else {
        [assist.paid_tier, assist.current_tier]
            .into_iter()
            .flatten()
            .find_map(|tier| {
                defs.normalize_antigravity_tier(&tier.id)
                    .or_else(|| nonempty(&tier.name).map(str::to_owned))
            })
    };
    let mut usage = UsageSnapshot {
        source: UsageSource::Api,
        updated_at: Some(Utc::now().timestamp()),
        plan_override,
        ..UsageSnapshot::default()
    };
    for group in quota.groups {
        for bucket in group.buckets {
            let Some(fraction) = bucket.remaining_fraction else {
                continue;
            };
            let (label, minutes) = bucket.window();
            let window = QuotaWindow {
                id: bucket.bucket_id.clone(),
                label: format!("{} ({label})", group.display_name),
                used_percent: 100.0 - (fraction.clamp(0.0, 1.0) * 100.0).round(),
                window_minutes: minutes,
                resets_at: timestamp(&bucket.reset_time),
            };
            match minutes {
                300 => select_limiting(&mut usage.primary, &window),
                10080 => select_limiting(&mut usage.secondary, &window),
                _ => {}
            }
            usage.scoped.push(window);
        }
    }
    Ok(usage)
}

fn select_limiting(current: &mut Option<QuotaWindow>, candidate: &QuotaWindow) {
    if current.as_ref().is_none_or(|old| {
        candidate.used_percent > old.used_percent
            || (candidate.used_percent == old.used_percent
                && candidate.resets_at.unwrap_or(i64::MAX) < old.resets_at.unwrap_or(i64::MAX))
    }) {
        *current = Some(candidate.clone());
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Assist {
    paid_tier: Option<Tier>,
    current_tier: Option<Tier>,
}

#[derive(Deserialize)]
struct Tier {
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: String,
}

#[derive(Deserialize)]
struct Quota {
    #[serde(default)]
    groups: Vec<Group>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Group {
    #[serde(default, alias = "name")]
    display_name: String,
    #[serde(default)]
    buckets: Vec<Bucket>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Bucket {
    bucket_id: String,
    #[serde(default)]
    window: String,
    remaining_fraction: Option<f64>,
    #[serde(default)]
    reset_time: String,
}

impl Bucket {
    fn window(&self) -> (&str, u32) {
        match self.window.trim().to_ascii_lowercase().as_str() {
            "5h" | "5-hour" | "five_hour" | "five-hour" => return ("5h", 300),
            "weekly" | "week" => return ("weekly", 10080),
            _ => {}
        }
        let id = self.bucket_id.to_ascii_lowercase();
        if id.contains("weekly") || id == "week" {
            ("weekly", 10080)
        } else if id.contains("5h") || id.contains("five") {
            ("5h", 300)
        } else {
            (nonempty(&self.window).unwrap_or(&self.bucket_id), 0)
        }
    }
}
