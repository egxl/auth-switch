use std::collections::HashMap;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, Result};
use crate::provider::{AccountSummary, AuthMode, ProviderId, UsageSnapshot};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AutoSwitchStrategy {
    Best,
    WeeklyFirst,
    ConsumeFirst,
    PriorityConsumeFirst,
    NextAvailable,
}

impl FromStr for AutoSwitchStrategy {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "best" => Ok(Self::Best),
            "weekly-first" => Ok(Self::WeeklyFirst),
            "consume-first" => Ok(Self::ConsumeFirst),
            "priority-consume-first" => Ok(Self::PriorityConsumeFirst),
            "next-available" => Ok(Self::NextAvailable),
            other => Err(CoreError::InvalidArgument(format!(
                "unknown autoswitch strategy '{other}'"
            ))),
        }
    }
}

#[derive(Debug, Clone)]
pub struct AutoSwitchConfig {
    pub strategy: AutoSwitchStrategy,
    pub threshold_pct: f64,
    pub weekly_threshold_pct: f64,
    pub hysteresis_pct: f64,
    pub cooldown_secs: u64,
    pub include_api_key_accounts: bool,
    pub scoped_model: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AutoSwitchState {
    pub last_switch_at: HashMap<ProviderId, i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum AutoSwitchDecision {
    Switch {
        provider: ProviderId,
        from_id: Option<String>,
        to_id: String,
        reason: String,
    },
    Noop {
        provider: ProviderId,
        reason: String,
    },
    Blocked {
        provider: ProviderId,
        reason: String,
    },
}

impl AutoSwitchDecision {
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Switch { .. } => 0,
            Self::Noop { .. } => 2,
            Self::Blocked { .. } => 3,
        }
    }
}

pub struct AccountCandidate<'a> {
    pub summary: &'a AccountSummary,
    pub usage: Option<&'a UsageSnapshot>,
}

pub fn evaluate_provider(
    provider: ProviderId,
    active_id: Option<&str>,
    candidates: &[AccountCandidate<'_>],
    cfg: &AutoSwitchConfig,
    state: &AutoSwitchState,
    now_unix: i64,
) -> AutoSwitchDecision {
    let eligible: Vec<&AccountCandidate<'_>> = candidates
        .iter()
        .filter(|c| {
            !c.summary.disabled
                && c.summary.quarantined_reason.is_none()
                && (cfg.include_api_key_accounts || c.summary.auth_mode != AuthMode::ApiKey)
        })
        .collect();

    if eligible.is_empty() {
        return AutoSwitchDecision::Blocked {
            provider,
            reason: "no eligible accounts available".into(),
        };
    }

    let in_cooldown = state
        .last_switch_at
        .get(&provider)
        .is_some_and(|&ts| (now_unix - ts) < cfg.cooldown_secs as i64);

    let active_cand =
        active_id.and_then(|id| eligible.iter().find(|c| c.summary.id == id).copied());

    let active_over = active_cand.is_some_and(|c| is_over_lines(c, cfg, now_unix));

    if in_cooldown && !active_over {
        return AutoSwitchDecision::Noop {
            provider,
            reason: "within cooldown window".into(),
        };
    }

    // For non-proactive strategies, stay put if active account is healthy & below lines
    let proactive = matches!(
        cfg.strategy,
        AutoSwitchStrategy::ConsumeFirst | AutoSwitchStrategy::PriorityConsumeFirst
    );
    if !proactive && active_cand.is_some() && !active_over {
        return AutoSwitchDecision::Noop {
            provider,
            reason: "active account within quota thresholds".into(),
        };
    }

    let others: Vec<&AccountCandidate<'_>> = eligible
        .iter()
        .copied()
        .filter(|c| Some(c.summary.id.as_str()) != active_id)
        .collect();

    if others.is_empty() {
        return if active_over {
            AutoSwitchDecision::Blocked {
                provider,
                reason: "active account over threshold and no alternative accounts exist".into(),
            }
        } else {
            AutoSwitchDecision::Noop {
                provider,
                reason: "only one eligible account".into(),
            }
        };
    }

    let under_lines: Vec<&AccountCandidate<'_>> = others
        .iter()
        .copied()
        .filter(|c| !is_over_lines(c, cfg, now_unix))
        .collect();

    let picked = match cfg.strategy {
        AutoSwitchStrategy::Best => {
            if !under_lines.is_empty() {
                pick_most_headroom(&under_lines, cfg, now_unix)
            } else {
                pick_best_over_lines(active_cand, &others, cfg, now_unix)
            }
        }
        AutoSwitchStrategy::WeeklyFirst => {
            if !under_lines.is_empty() {
                pick_soonest_weekly(&under_lines, cfg, now_unix)
            } else {
                pick_best_over_lines(active_cand, &others, cfg, now_unix)
            }
        }
        AutoSwitchStrategy::ConsumeFirst => {
            let roomy: Vec<&AccountCandidate<'_>> = under_lines
                .iter()
                .copied()
                .filter(|c| min_room_under_lines(c, cfg, now_unix) >= cfg.hysteresis_pct)
                .collect();
            if !roomy.is_empty() {
                let best_target = pick_soonest_weekly(&roomy, cfg, now_unix);
                if !active_over {
                    if let (Some(act), Some(tgt)) = (active_cand, best_target) {
                        let act_reset = weekly_reset(act, now_unix).unwrap_or(i64::MAX);
                        let tgt_reset = weekly_reset(tgt, now_unix).unwrap_or(i64::MAX);
                        if tgt_reset >= act_reset {
                            return AutoSwitchDecision::Noop {
                                provider,
                                reason: "active account already has soonest weekly reset".into(),
                            };
                        }
                    }
                }
                best_target
            } else if active_over {
                if !under_lines.is_empty() {
                    pick_soonest_weekly(&under_lines, cfg, now_unix)
                } else {
                    pick_best_over_lines(active_cand, &others, cfg, now_unix)
                }
            } else {
                None
            }
        }
        AutoSwitchStrategy::PriorityConsumeFirst => {
            let mut sorted_under = under_lines.clone();
            sorted_under.sort_by(|a, b| {
                let pa = a.summary.priority.unwrap_or(u32::MAX);
                let pb = b.summary.priority.unwrap_or(u32::MAX);
                pa.cmp(&pb).then_with(|| {
                    weekly_reset(a, now_unix)
                        .unwrap_or(i64::MAX)
                        .cmp(&weekly_reset(b, now_unix).unwrap_or(i64::MAX))
                })
            });
            let best_target = sorted_under.first().copied();
            if !active_over {
                if let (Some(act), Some(tgt)) = (active_cand, best_target) {
                    let act_p = act.summary.priority.unwrap_or(u32::MAX);
                    let tgt_p = tgt.summary.priority.unwrap_or(u32::MAX);
                    if tgt_p > act_p {
                        return AutoSwitchDecision::Noop {
                            provider,
                            reason: "active account has higher priority tier".into(),
                        };
                    }
                    if tgt_p == act_p {
                        let act_reset = weekly_reset(act, now_unix).unwrap_or(i64::MAX);
                        let tgt_reset = weekly_reset(tgt, now_unix).unwrap_or(i64::MAX);
                        if tgt_reset >= act_reset {
                            return AutoSwitchDecision::Noop {
                                provider,
                                reason: "active account already optimal in priority tier".into(),
                            };
                        }
                    }
                }
            }
            best_target
        }
        AutoSwitchStrategy::NextAvailable => {
            if !under_lines.is_empty() {
                under_lines.first().copied()
            } else {
                None
            }
        }
    };

    match picked {
        Some(target) => AutoSwitchDecision::Switch {
            provider,
            from_id: active_id.map(str::to_string),
            to_id: target.summary.id.clone(),
            reason: format!(
                "strategy={} triggered (active_over={})",
                serde_json::to_string(&cfg.strategy).unwrap_or_default(),
                active_over
            ),
        },
        None => {
            if active_over {
                AutoSwitchDecision::Blocked {
                    provider,
                    reason: "all candidate accounts are exhausted or over threshold".into(),
                }
            } else {
                AutoSwitchDecision::Noop {
                    provider,
                    reason: "no better target satisfies hysteresis/strategy criteria".into(),
                }
            }
        }
    }
}

fn effective_5h_used(c: &AccountCandidate<'_>, now_unix: i64) -> f64 {
    c.usage
        .and_then(|u| u.primary.as_ref())
        .filter(|w| !w.is_stale(now_unix))
        .map_or(0.0, |w| w.used_percent)
}

fn effective_7d_used(c: &AccountCandidate<'_>, cfg: &AutoSwitchConfig, now_unix: i64) -> f64 {
    let base = c
        .usage
        .and_then(|u| u.secondary.as_ref())
        .filter(|w| !w.is_stale(now_unix))
        .map_or(0.0, |w| w.used_percent);
    if let Some(model) = &cfg.scoped_model {
        let scoped_used = c
            .usage
            .map(|u| {
                u.scoped
                    .iter()
                    .filter(|w| w.id == *model && !w.is_stale(now_unix))
                    .map(|w| w.used_percent)
                    .fold(0.0_f64, f64::max)
            })
            .unwrap_or(0.0);
        base.max(scoped_used)
    } else {
        base
    }
}

fn is_over_lines(c: &AccountCandidate<'_>, cfg: &AutoSwitchConfig, now_unix: i64) -> bool {
    let line_5h = c.summary.threshold_override.unwrap_or(cfg.threshold_pct);
    let line_7d = cfg.weekly_threshold_pct;
    effective_5h_used(c, now_unix) >= line_5h || effective_7d_used(c, cfg, now_unix) >= line_7d
}

fn min_room_under_lines(c: &AccountCandidate<'_>, cfg: &AutoSwitchConfig, now_unix: i64) -> f64 {
    let line_5h = c.summary.threshold_override.unwrap_or(cfg.threshold_pct);
    let room_5h = line_5h - effective_5h_used(c, now_unix);
    let room_7d = cfg.weekly_threshold_pct - effective_7d_used(c, cfg, now_unix);
    room_5h.min(room_7d)
}

fn max_used(c: &AccountCandidate<'_>, cfg: &AutoSwitchConfig, now_unix: i64) -> f64 {
    effective_5h_used(c, now_unix).max(effective_7d_used(c, cfg, now_unix))
}

fn weekly_reset(c: &AccountCandidate<'_>, now_unix: i64) -> Option<i64> {
    c.usage
        .and_then(|u| u.secondary.as_ref())
        .filter(|w| !w.is_stale(now_unix))
        .and_then(|w| w.resets_at)
}

fn pick_most_headroom<'a>(
    list: &[&'a AccountCandidate<'a>],
    cfg: &AutoSwitchConfig,
    now_unix: i64,
) -> Option<&'a AccountCandidate<'a>> {
    list.iter().copied().max_by(|a, b| {
        min_room_under_lines(a, cfg, now_unix)
            .partial_cmp(&min_room_under_lines(b, cfg, now_unix))
            .unwrap_or(std::cmp::Ordering::Equal)
    })
}

fn pick_soonest_weekly<'a>(
    list: &[&'a AccountCandidate<'a>],
    cfg: &AutoSwitchConfig,
    now_unix: i64,
) -> Option<&'a AccountCandidate<'a>> {
    list.iter().copied().min_by(|a, b| {
        let ra = weekly_reset(a, now_unix).unwrap_or(i64::MAX);
        let rb = weekly_reset(b, now_unix).unwrap_or(i64::MAX);
        ra.cmp(&rb).then_with(|| {
            min_room_under_lines(b, cfg, now_unix)
                .partial_cmp(&min_room_under_lines(a, cfg, now_unix))
                .unwrap_or(std::cmp::Ordering::Equal)
        })
    })
}

fn pick_best_over_lines<'a>(
    active: Option<&'a AccountCandidate<'a>>,
    others: &[&'a AccountCandidate<'a>],
    cfg: &AutoSwitchConfig,
    now_unix: i64,
) -> Option<&'a AccountCandidate<'a>> {
    let best = others.iter().copied().min_by(|a, b| {
        max_used(a, cfg, now_unix)
            .partial_cmp(&max_used(b, cfg, now_unix))
            .unwrap_or(std::cmp::Ordering::Equal)
    })?;
    let best_rem = (100.0 - max_used(best, cfg, now_unix)).max(0.0);
    if best_rem <= 0.0 {
        return None;
    }
    if let Some(act) = active {
        let act_rem = (100.0 - max_used(act, cfg, now_unix)).max(0.0);
        let required_gain = act_rem.min(3.0);
        if best_rem < act_rem + required_gain {
            return None;
        }
    }
    Some(best)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::{QuotaWindow, RefreshOutcome, UsageSource};

    fn mk_cand(
        id: &str,
        u5: f64,
        u7: f64,
        reset7: Option<i64>,
        priority: Option<u32>,
    ) -> (AccountSummary, UsageSnapshot) {
        let s = AccountSummary {
            id: id.into(),
            provider: ProviderId::Claude,
            email: None,
            account_name: None,
            alias: None,
            plan: None,
            auth_mode: AuthMode::OAuth,
            priority,
            threshold_override: None,
            disabled: false,
            quarantined_reason: None,
            access_token_expires_at: None,
            plan_expires_at: None,
            created_at: 0,
            last_used_at: None,
        };
        let u = UsageSnapshot {
            source: UsageSource::Api,
            updated_at: Some(1_000),
            primary: Some(QuotaWindow {
                id: "5h".into(),
                label: "5h".into(),
                used_percent: u5,
                window_minutes: 300,
                resets_at: Some(2_000),
            }),
            secondary: Some(QuotaWindow {
                id: "7d".into(),
                label: "7d".into(),
                used_percent: u7,
                window_minutes: 10080,
                resets_at: reset7,
            }),
            scoped: vec![],
            reset_credits_count: None,
            reset_credits: vec![],
            plan_override: None,
            account_name_override: None,
            refresh: RefreshOutcome::default(),
        };
        (s, u)
    }

    #[test]
    fn best_strategy_switches_at_threshold() {
        let (s1, u1) = mk_cand("a1", 92.0, 20.0, Some(5000), None);
        let (s2, u2) = mk_cand("a2", 30.0, 40.0, Some(6000), None);
        let (s3, u3) = mk_cand("a3", 10.0, 15.0, Some(7000), None);
        let cands = vec![
            AccountCandidate {
                summary: &s1,
                usage: Some(&u1),
            },
            AccountCandidate {
                summary: &s2,
                usage: Some(&u2),
            },
            AccountCandidate {
                summary: &s3,
                usage: Some(&u3),
            },
        ];
        let cfg = AutoSwitchConfig {
            strategy: AutoSwitchStrategy::Best,
            threshold_pct: 90.0,
            weekly_threshold_pct: 95.0,
            hysteresis_pct: 10.0,
            cooldown_secs: 300,
            include_api_key_accounts: false,
            scoped_model: None,
        };
        let dec = evaluate_provider(
            ProviderId::Claude,
            Some("a1"),
            &cands,
            &cfg,
            &AutoSwitchState::default(),
            1_000,
        );
        match dec {
            AutoSwitchDecision::Switch { to_id, .. } => assert_eq!(to_id, "a3"),
            other => panic!("expected switch, got {other:?}"),
        }
    }

    #[test]
    fn consume_first_prefers_soonest_weekly_reset() {
        let (s1, u1) = mk_cand("a1", 20.0, 20.0, Some(9000), None);
        let (s2, u2) = mk_cand("a2", 20.0, 20.0, Some(4000), None);
        let cands = vec![
            AccountCandidate {
                summary: &s1,
                usage: Some(&u1),
            },
            AccountCandidate {
                summary: &s2,
                usage: Some(&u2),
            },
        ];
        let cfg = AutoSwitchConfig {
            strategy: AutoSwitchStrategy::ConsumeFirst,
            threshold_pct: 90.0,
            weekly_threshold_pct: 95.0,
            hysteresis_pct: 10.0,
            cooldown_secs: 300,
            include_api_key_accounts: false,
            scoped_model: None,
        };
        let dec = evaluate_provider(
            ProviderId::Claude,
            Some("a1"),
            &cands,
            &cfg,
            &AutoSwitchState::default(),
            1_000,
        );
        match dec {
            AutoSwitchDecision::Switch { to_id, .. } => assert_eq!(to_id, "a2"),
            other => panic!("expected switch, got {other:?}"),
        }
    }
}
