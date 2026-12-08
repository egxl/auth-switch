use serde::Serialize;

use auth_switch_core::provider::{AccountSummary, ProviderId, ResetCreditResult, UsageSnapshot};

pub const JSON_SCHEMA_VERSION: u32 = 1;

#[derive(Serialize)]
pub struct JsonListDoc {
    pub schema_version: u32,
    pub accounts: Vec<JsonAccountEntry>,
}

#[derive(Serialize)]
pub struct JsonAccountEntry {
    pub number: usize,
    pub id: String,
    pub provider: ProviderId,
    pub email: Option<String>,
    pub alias: Option<String>,
    pub account_name: Option<String>,
    pub plan: Option<String>,
    pub auth_mode: String,
    pub priority: Option<u32>,
    pub threshold_override: Option<f64>,
    pub disabled: bool,
    pub active: bool,
    pub access_token_expires_at: Option<i64>,
    pub plan_expires_at: Option<i64>,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
    pub usage: Option<UsageSnapshot>,
}

#[derive(Serialize)]
pub struct JsonSwitchDoc {
    pub schema_version: u32,
    pub provider: ProviderId,
    pub account_id: String,
    pub email: Option<String>,
    pub alias: Option<String>,
    pub daemon_restarted: bool,
    pub daemon_reloaded: bool,
}

#[derive(Serialize)]
pub struct JsonRemoveDoc {
    pub schema_version: u32,
    pub removed_ids: Vec<String>,
}

#[derive(Serialize)]
pub struct JsonResetDoc {
    pub schema_version: u32,
    pub account_id: String,
    pub result: ResetCreditResult,
}

#[derive(Serialize)]
pub struct JsonErrorDoc {
    pub schema_version: u32,
    pub error: String,
}

pub fn make_account_entry(
    number: usize,
    acc: &AccountSummary,
    active: bool,
    usage: Option<UsageSnapshot>,
) -> JsonAccountEntry {
    JsonAccountEntry {
        number,
        id: acc.id.clone(),
        provider: acc.provider,
        email: acc.email.clone(),
        alias: acc.alias.clone(),
        account_name: acc.account_name.clone(),
        plan: usage
            .as_ref()
            .and_then(|snapshot| snapshot.plan_override.clone())
            .or_else(|| acc.plan.clone()),
        auth_mode: acc.auth_mode.to_string(),
        priority: acc.priority,
        threshold_override: acc.threshold_override,
        disabled: acc.disabled,
        active,
        access_token_expires_at: acc.access_token_expires_at,
        plan_expires_at: acc.plan_expires_at,
        created_at: acc.created_at,
        last_used_at: acc.last_used_at,
        usage,
    }
}

pub fn print_json<T: Serialize>(doc: &T) {
    if let Ok(line) = serde_json::to_string(doc) {
        println!("{line}");
    }
}
