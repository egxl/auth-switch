//! Local storage for encrypted account backup versions and retryable uploads.
use chrono::Duration;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;

use crate::error::{CoreError, Result};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LocalBackupVersion {
    pub id: String,
    pub created_at: i64,
    pub size: usize,
    #[serde(default)]
    pub keyed_digest: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Default)]
struct Index {
    versions: Vec<LocalBackupVersion>,
}

/// Atomic archive of opaque, already-encrypted `.aswb` bytes.
#[derive(Debug, Clone)]
pub struct LocalBackupArchive {
    root: PathBuf,
}

impl LocalBackupArchive {
    pub fn new(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        fs::create_dir_all(&root)?;
        Ok(Self { root })
    }

    fn account_dir(&self, account_id: &str) -> PathBuf {
        // Hashing avoids interpreting remote account IDs as local paths.
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(account_id.as_bytes());
        self.root.join(format!("{:x}", digest))
    }

    fn lock_account(&self, account_id: &str) -> Result<fs::File> {
        self.lock_dir(&self.account_dir(account_id))
    }

    fn lock_dir(&self, dir: &Path) -> Result<fs::File> {
        use fs2::FileExt;
        let name = dir
            .file_name()
            .ok_or_else(|| CoreError::InvalidArgument("invalid archive account path".into()))?;
        let lock = self.root.join(format!(".{}.lock", name.to_string_lossy()));
        let file = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(lock)?;
        file.lock_exclusive()?;
        Ok(file)
    }

    pub fn store(
        &self,
        account_id: &str,
        bytes: &[u8],
        created_at: i64,
    ) -> Result<LocalBackupVersion> {
        let dir = self.account_dir(account_id);
        fs::create_dir_all(&dir)?;
        let _guard = self.lock_account(account_id)?;
        self.store_locked(account_id, bytes, created_at)
    }

    fn store_locked(
        &self,
        account_id: &str,
        bytes: &[u8],
        created_at: i64,
    ) -> Result<LocalBackupVersion> {
        let dir = self.account_dir(account_id);
        fs::create_dir_all(&dir)?;
        let existing = read_index(&dir)?;
        let created_at = existing
            .versions
            .iter()
            .map(|v| v.created_at)
            .max()
            .map_or(created_at, |last| created_at.max(last.saturating_add(1)));
        let id = Uuid::new_v4().to_string();
        atomic_write(&dir.join(format!("{id}.aswb")), bytes)?;
        let version = LocalBackupVersion {
            id,
            created_at,
            size: bytes.len(),
            keyed_digest: None,
        };
        let mut index = read_index(&dir)?;
        index.versions.push(version.clone());
        index.versions.sort_by_key(|v| (v.created_at, v.id.clone()));
        write_index(&dir, &index)?;
        Ok(version)
    }

    /// Store only when the keyed digest differs from the newest archived version.
    /// The key should be derived from the user's archive passphrase and is never persisted.
    pub fn store_if_changed(
        &self,
        account_id: &str,
        bytes: &[u8],
        created_at: i64,
        key: &[u8],
    ) -> Result<Option<LocalBackupVersion>> {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(key);
        h.update([0]);
        h.update(bytes);
        let digest = format!("{:x}", h.finalize());
        self.store_if_changed_digest(account_id, bytes, created_at, &digest)
    }

    /// Store encrypted bytes using a digest computed from the corresponding plaintext payload.
    pub fn store_if_changed_digest(
        &self,
        account_id: &str,
        bytes: &[u8],
        created_at: i64,
        digest: &str,
    ) -> Result<Option<LocalBackupVersion>> {
        let dir = self.account_dir(account_id);
        fs::create_dir_all(&dir)?;
        let _guard = self.lock_account(account_id)?;
        let index = read_index(&dir)?;
        if let Some(latest) = index
            .versions
            .iter()
            .max_by_key(|v| (v.created_at, v.id.clone()))
        {
            if latest.keyed_digest.as_deref() == Some(digest) {
                return Ok(None);
            }
        }
        let mut version = self.store_locked(account_id, bytes, created_at)?;
        version.keyed_digest = Some(digest.to_owned());
        let mut index = read_index(&dir)?;
        if let Some(entry) = index.versions.iter_mut().find(|v| v.id == version.id) {
            entry.keyed_digest = version.keyed_digest.clone();
        }
        write_index(&dir, &index)?;
        Ok(Some(version))
    }

    pub fn store_with_digest(
        &self,
        account_id: &str,
        bytes: &[u8],
        created_at: i64,
        digest: &str,
    ) -> Result<LocalBackupVersion> {
        let dir = self.account_dir(account_id);
        fs::create_dir_all(&dir)?;
        let _guard = self.lock_account(account_id)?;
        let mut version = self.store_locked(account_id, bytes, created_at)?;
        version.keyed_digest = Some(digest.to_owned());
        let mut index = read_index(&dir)?;
        if let Some(entry) = index.versions.iter_mut().find(|v| v.id == version.id) {
            entry.keyed_digest = version.keyed_digest.clone();
        }
        write_index(&dir, &index)?;
        Ok(version)
    }

    pub fn list(&self, account_id: &str) -> Result<Vec<LocalBackupVersion>> {
        let _guard = self.lock_account(account_id)?;
        let mut versions = read_index(&self.account_dir(account_id))?.versions;
        versions.sort_by_key(|v| (v.created_at, v.id.clone()));
        Ok(versions)
    }

    pub fn read(&self, account_id: &str, version_id: &str) -> Result<Vec<u8>> {
        let id = Uuid::parse_str(version_id)
            .map_err(|_| CoreError::InvalidArgument("invalid backup version ID".into()))?;
        let _guard = self.lock_account(account_id)?;
        Ok(fs::read(
            self.account_dir(account_id).join(format!("{id}.aswb")),
        )?)
    }

    /// Keep versions newer than 30 days and always retain the newest version.
    pub fn prune(&self, now: i64) -> Result<usize> {
        let cutoff = now.saturating_sub(Duration::days(30).num_seconds());
        let mut removed = 0;
        if !self.root.exists() {
            return Ok(0);
        }
        for entry in fs::read_dir(&self.root)? {
            let dir = entry?.path();
            if !dir.is_dir() {
                continue;
            }
            let _guard = self.lock_dir(&dir)?;
            let mut index = read_index(&dir)?;
            let newest = index
                .versions
                .iter()
                .max_by_key(|v| (v.created_at, v.id.clone()))
                .map(|v| v.id.clone());
            index.versions.retain(|v| {
                let keep = v.created_at >= cutoff || newest.as_deref() == Some(v.id.as_str());
                if !keep {
                    let _ = fs::remove_file(dir.join(format!("{}.aswb", v.id)));
                    removed += 1;
                }
                keep
            });
            write_index(&dir, &index)?;
        }
        Ok(removed)
    }
    pub fn purge(&self, account_id: &str) -> Result<usize> {
        let dir = self.account_dir(account_id);
        let _guard = self.lock_account(account_id)?;
        if !dir.exists() {
            return Ok(0);
        }
        let count = read_index(&dir)?.versions.len();
        fs::remove_dir_all(dir)?;
        Ok(count)
    }
}

fn read_index(dir: &Path) -> Result<Index> {
    let path = dir.join("index.json");
    if !path.exists() {
        return Ok(Index::default());
    }
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}
fn write_index(dir: &Path, index: &Index) -> Result<()> {
    atomic_write(&dir.join("index.json"), &serde_json::to_vec(index)?)
}
fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| CoreError::InvalidArgument("archive path has no parent".into()))?;
    fs::create_dir_all(parent)?;
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    use std::io::Write;
    temp.write_all(bytes)?;
    temp.as_file().sync_all()?;
    temp.persist(path).map_err(|e| CoreError::Io(e.error))?;
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueuedBackupUpload {
    pub id: String,
    pub endpoint: String,
    pub account_id: String,
    pub version_id: String,
    pub bundle: Vec<u8>,
    pub attempts: u32,
    pub last_error: Option<String>,
    #[serde(default)]
    pub completed: bool,
    #[serde(default)]
    pub in_flight: bool,
    #[serde(default)]
    pub claimed_at: Option<i64>,
    #[serde(default)]
    pub summary: Option<crate::provider::AccountSummary>,
}

/// Durable queue. Entries are isolated by endpoint/account/version, so one failed target does not block others.
#[derive(Debug, Clone)]
pub struct BackupUploadQueue {
    path: PathBuf,
}
impl BackupUploadQueue {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }
    fn lock(&self) -> Result<fs::File> {
        use fs2::FileExt;
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let lock_path = self.path.with_extension("lock");
        let file = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(lock_path)?;
        file.lock_exclusive()?;
        Ok(file)
    }
    fn load(&self) -> Result<Vec<QueuedBackupUpload>> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        Ok(serde_json::from_slice(&fs::read(&self.path)?)?)
    }
    fn save(&self, q: &[QueuedBackupUpload]) -> Result<()> {
        atomic_write(&self.path, &serde_json::to_vec(q)?)
    }
    pub fn enqueue(
        &self,
        endpoint: &str,
        account_id: &str,
        version_id: &str,
        bundle: &[u8],
    ) -> Result<String> {
        self.enqueue_with_summary(endpoint, account_id, version_id, bundle, None)
    }
    pub fn enqueue_with_summary(
        &self,
        endpoint: &str,
        account_id: &str,
        version_id: &str,
        bundle: &[u8],
        summary: Option<crate::provider::AccountSummary>,
    ) -> Result<String> {
        let _guard = self.lock()?;
        let mut q = self.load()?;
        if let Some(existing) = q.iter().find(|e| {
            e.endpoint == endpoint && e.account_id == account_id && e.version_id == version_id
        }) {
            return Ok(existing.id.clone());
        }
        let id = Uuid::new_v4().to_string();
        q.push(QueuedBackupUpload {
            id: id.clone(),
            endpoint: endpoint.into(),
            account_id: account_id.into(),
            version_id: version_id.into(),
            bundle: bundle.into(),
            attempts: 0,
            last_error: None,
            completed: false,
            in_flight: false,
            claimed_at: None,
            summary,
        });
        self.save(&q)?;
        Ok(id)
    }
    pub fn pending(&self) -> Result<Vec<QueuedBackupUpload>> {
        Ok(self.load()?.into_iter().filter(|e| !e.completed).collect())
    }
    /// Atomically claim the oldest eligible row for each endpoint/account pair.
    pub fn claim_pending_except(
        &self,
        excluded: &std::collections::HashSet<(String, String)>,
    ) -> Result<Vec<QueuedBackupUpload>> {
        let _guard = self.lock()?;
        let mut q = self.load()?;
        let mut claimed_scopes = std::collections::HashSet::new();
        let mut claimed = Vec::new();
        let now = chrono::Utc::now().timestamp();
        for row in &mut q {
            if row.completed {
                continue;
            }
            let scope = (row.endpoint.clone(), row.account_id.clone());
            if excluded.contains(&scope) || !claimed_scopes.insert(scope) {
                continue;
            }
            if row.in_flight && row.claimed_at.unwrap_or(now) > now.saturating_sub(15 * 60) {
                continue;
            }
            row.in_flight = true;
            row.claimed_at = Some(now);
            claimed.push(row.clone());
        }
        self.save(&q)?;
        Ok(claimed)
    }
    pub fn is_delivered(&self, endpoint: &str, account_id: &str, version_id: &str) -> Result<bool> {
        Ok(self.load()?.iter().any(|e| {
            e.endpoint == endpoint
                && e.account_id == account_id
                && e.version_id == version_id
                && e.completed
        }))
    }
    pub fn mark_succeeded(&self, id: &str) -> Result<()> {
        let _guard = self.lock()?;
        let mut q = self.load()?;
        if let Some(e) = q.iter_mut().find(|e| e.id == id) {
            e.completed = true;
            e.in_flight = false;
            e.claimed_at = None;
            e.last_error = None;
            e.bundle.clear();
            e.summary = None;
        }
        self.save(&q)
    }
    pub fn mark_failed(&self, id: &str, error: &str) -> Result<()> {
        let _guard = self.lock()?;
        let mut q = self.load()?;
        let entry = q
            .iter_mut()
            .find(|e| e.id == id)
            .ok_or_else(|| CoreError::InvalidArgument("queued backup upload not found".into()))?;
        entry.attempts = entry.attempts.saturating_add(1);
        entry.in_flight = false;
        entry.claimed_at = None;
        entry.last_error = Some(error.into());
        self.save(&q)
    }
    pub fn release_claim(&self, id: &str) -> Result<()> {
        let _guard = self.lock()?;
        let mut q = self.load()?;
        if let Some(entry) = q.iter_mut().find(|e| e.id == id) {
            entry.in_flight = false;
            entry.claimed_at = None;
        }
        self.save(&q)
    }
    pub fn purge_account(&self, account_id: &str) -> Result<usize> {
        let _guard = self.lock()?;
        let mut q = self.load()?;
        if q.iter()
            .any(|entry| entry.account_id == account_id && entry.in_flight && !entry.completed)
        {
            return Err(CoreError::Provider(
                "a backup upload is in progress for this account".into(),
            ));
        }
        let before = q.len();
        q.retain(|e| e.account_id != account_id);
        self.save(&q)?;
        Ok(before - q.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn archive_is_atomic_readable_and_retains_latest() {
        let temp = tempfile::tempdir().unwrap();
        let archive = LocalBackupArchive::new(temp.path()).unwrap();
        let old = archive
            .store("provider:a/b", b"encrypted-old", 1_000)
            .unwrap();
        let recent = archive
            .store("provider:a/b", b"encrypted-new", 2_700_000)
            .unwrap();
        assert_eq!(
            archive.read("provider:a/b", &recent.id).unwrap(),
            b"encrypted-new"
        );
        assert_eq!(archive.prune(2_700_000).unwrap(), 1);
        assert_eq!(archive.list("provider:a/b").unwrap(), vec![recent]);
        assert!(archive.read("provider:a/b", &old.id).is_err());
    }

    #[test]
    fn keyed_plaintext_digest_dedupes_ciphertext_and_forced_version_is_monotonic() {
        let temp = tempfile::tempdir().unwrap();
        let archive = LocalBackupArchive::new(temp.path()).unwrap();
        let first = archive
            .store_if_changed_digest("acct", b"ciphertext-random-1", 100, "digest")
            .unwrap()
            .unwrap();
        assert!(archive
            .store_if_changed_digest("acct", b"ciphertext-random-2", 101, "digest")
            .unwrap()
            .is_none());
        let forced = archive
            .store_with_digest("acct", b"ciphertext-random-3", 101, "digest")
            .unwrap();
        assert!(forced.created_at > first.created_at);
        assert_eq!(archive.list("acct").unwrap().last().unwrap().id, forced.id);
    }

    #[test]
    fn concurrent_archive_writers_preserve_every_version() {
        let temp = tempfile::tempdir().unwrap();
        let archive = LocalBackupArchive::new(temp.path()).unwrap();
        let mut workers = Vec::new();
        for i in 0..12 {
            let archive = archive.clone();
            workers.push(std::thread::spawn(move || {
                archive
                    .store("same-account", format!("encrypted-{i}").as_bytes(), 100)
                    .unwrap();
            }));
        }
        for worker in workers {
            worker.join().unwrap();
        }
        let versions = archive.list("same-account").unwrap();
        assert_eq!(versions.len(), 12);
        assert!(versions
            .windows(2)
            .all(|pair| pair[0].created_at < pair[1].created_at));
    }
    #[test]
    fn durable_queue_tracks_endpoints_independently_and_deduplicates() {
        let temp = tempfile::tempdir().unwrap();
        let q = BackupUploadQueue::new(temp.path().join("queue.json"));
        let one = q.enqueue("https://one", "a", "v1", b"bundle").unwrap();
        assert_eq!(q.enqueue("https://one", "a", "v1", b"bundle").unwrap(), one);
        let two = q.enqueue("https://two", "a", "v1", b"bundle").unwrap();
        let v2 = q.enqueue("https://one", "a", "v2", b"bundle2").unwrap();
        let claim = q
            .claim_pending_except(&std::collections::HashSet::new())
            .unwrap();
        assert_eq!(
            claim.iter().filter(|e| e.endpoint == "https://one").count(),
            1
        );
        assert_eq!(
            claim
                .iter()
                .find(|e| e.endpoint == "https://one")
                .unwrap()
                .id,
            one
        );
        assert!(q
            .claim_pending_except(&std::collections::HashSet::new())
            .unwrap()
            .iter()
            .all(|e| e.endpoint != "https://one"));
        q.mark_failed(&one, "offline").unwrap();
        assert_eq!(
            q.pending()
                .unwrap()
                .iter()
                .find(|e| e.id == one)
                .unwrap()
                .attempts,
            1
        );
        q.mark_succeeded(&two).unwrap();
        assert_eq!(q.pending().unwrap().len(), 2);
        assert_eq!(q.pending().unwrap()[0].id, one);
        assert_eq!(
            q.claim_pending_except(&std::collections::HashSet::new())
                .unwrap()
                .iter()
                .find(|e| e.endpoint == "https://one")
                .unwrap()
                .id,
            one
        );
        assert_ne!(v2, one);
    }
}
