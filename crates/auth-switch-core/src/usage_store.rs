use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::provider::UsageSnapshot;
use crate::vault::write_private_file;

const DEFAULT_FRESHNESS_SECS: i64 = 30;
const BASE_BACKOFF_SECS: i64 = 15;
const MAX_BACKOFF_SECS: i64 = 300;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct UsageCacheEntry {
    pub snapshot: UsageSnapshot,
    pub next_poll_after: i64,
    pub consecutive_failures: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct UsageCacheFile {
    entries: HashMap<String, UsageCacheEntry>,
}

pub struct UsageStore {
    cache_path: PathBuf,
    inflight: Arc<Mutex<HashMap<String, i64>>>,
}

impl UsageStore {
    pub fn new(config_dir: &std::path::Path) -> Self {
        Self {
            cache_path: config_dir.join("cache").join("usage.json"),
            inflight: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn load_all(&self) -> Result<HashMap<String, UsageCacheEntry>> {
        if !self.cache_path.exists() {
            return Ok(HashMap::new());
        }
        let raw = std::fs::read_to_string(&self.cache_path)?;
        let file: UsageCacheFile = serde_json::from_str(&raw)?;
        Ok(file.entries)
    }

    pub fn get(&self, account_id: &str) -> Result<Option<UsageSnapshot>> {
        Ok(self.load_all()?.get(account_id).map(|e| e.snapshot.clone()))
    }

    /// Reserve a poll lease for `account_id`. Returns `true` if caller should execute the network fetch.
    pub fn reserve(&self, account_id: &str, force: bool, now_unix: i64) -> Result<bool> {
        let mut inflight = self.inflight.lock().expect("inflight mutex poisoned");
        if let Some(&lease_until) = inflight.get(account_id) {
            if lease_until > now_unix {
                return Ok(false);
            }
        }
        if !force {
            if let Some(entry) = self.load_all()?.get(account_id) {
                if entry.next_poll_after > now_unix {
                    return Ok(false);
                }
            }
        }
        inflight.insert(account_id.to_string(), now_unix + 30);
        Ok(true)
    }

    /// Release a poll lease when the fetch ends before a snapshot can be recorded.
    pub fn release_lease(&self, account_id: &str) {
        self.inflight
            .lock()
            .expect("inflight mutex poisoned")
            .remove(account_id);
    }

    pub fn record(&self, account_id: &str, snapshot: UsageSnapshot, now_unix: i64) -> Result<()> {
        // Concurrent refreshes must serialize the cache's read-modify-write.
        let mut inflight = self.inflight.lock().expect("inflight mutex poisoned");
        inflight.remove(account_id);
        let mut entries = self.load_all()?;
        let entry = entries.entry(account_id.to_string()).or_default();

        if snapshot.refresh.status == "ok" {
            entry.snapshot = snapshot;
            entry.consecutive_failures = 0;
            entry.next_poll_after = now_unix + DEFAULT_FRESHNESS_SECS;
        } else {
            entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
            let exp = (entry.consecutive_failures - 1).min(5);
            let backoff = (BASE_BACKOFF_SECS * (1_i64 << exp)).min(MAX_BACKOFF_SECS);
            entry.next_poll_after = now_unix + backoff;
            // Preserve last good snapshot's quota windows, only updating refresh metadata
            entry.snapshot.refresh = snapshot.refresh;
        }

        let file = UsageCacheFile { entries };
        let json = serde_json::to_string_pretty(&file)?;
        write_private_file(&self.cache_path, json.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::{RefreshOutcome, UsageSource};

    #[test]
    fn failed_fetch_can_retry_immediately_after_releasing_lease() {
        let dir = tempfile::tempdir().unwrap();
        let store = UsageStore::new(dir.path());
        let now = 1_700_000_000;

        assert!(store.reserve("acc1", false, now).unwrap());
        assert!(!store.reserve("acc1", true, now).unwrap());
        store.release_lease("acc1");
        assert!(store.reserve("acc1", false, now).unwrap());
    }

    #[test]
    fn concurrent_refreshes_keep_every_accounts_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let store = UsageStore::new(dir.path());
        let barrier = std::sync::Barrier::new(8);
        let now = 1_700_000_000;

        std::thread::scope(|scope| {
            for index in 0..8 {
                let (store, barrier) = (&store, &barrier);
                scope.spawn(move || {
                    let id = format!("acc{index}");
                    assert!(store.reserve(&id, true, now).unwrap());
                    barrier.wait();
                    store
                        .record(
                            &id,
                            UsageSnapshot {
                                updated_at: Some(now),
                                refresh: RefreshOutcome {
                                    status: "ok".into(),
                                    ..Default::default()
                                },
                                ..Default::default()
                            },
                            now,
                        )
                        .unwrap();
                });
            }
        });

        let entries = store.load_all().unwrap();
        assert_eq!(entries.len(), 8);
        assert!(entries.values().all(|entry| entry.snapshot.updated_at == Some(now)));
    }

    #[test]
    fn lease_deduplication_and_backoff() {
        let dir = tempfile::tempdir().unwrap();
        let store = UsageStore::new(dir.path());
        let now = 1_700_000_000;

        assert!(store.reserve("acc1", false, now).unwrap());
        // Second concurrent reserve within lease window is denied
        assert!(!store.reserve("acc1", false, now + 5).unwrap());

        let snap = UsageSnapshot {
            source: UsageSource::Api,
            updated_at: Some(now),
            refresh: RefreshOutcome {
                requested: true,
                method: Some("api".into()),
                status: "ok".into(),
                http_status: Some(200),
                error_code: None,
            },
            ..Default::default()
        };
        store.record("acc1", snap, now).unwrap();

        // Within 30s freshness window, non-forced reserve returns false
        assert!(!store.reserve("acc1", false, now + 10).unwrap());
        // Forced reserve bypasses freshness
        assert!(store.reserve("acc1", true, now + 10).unwrap());
    }
}
