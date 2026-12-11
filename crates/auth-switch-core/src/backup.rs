use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::error::{CoreError, Result};
use crate::provider::{AccountSummary, SecretBlob};
use crate::vault::{encrypt_bundle_bytes, ExportedAccountEntry, PortableBundlePayload};

pub const BACKUP_PIN_HEADER: &str = "x-backup-pin";
pub const ACCOUNT_PROVIDER_HEADER: &str = "x-account-provider";
pub const ACCOUNT_ALIAS_HEADER: &str = "x-account-alias";
pub const ACCOUNT_EMAIL_HEADER: &str = "x-account-email";
pub const BACKUP_VERSION_HEADER: &str = "x-backup-version";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RemoteAccountBackup {
    pub id: String,
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub alias: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub updated_at: Option<i64>,
    #[serde(default)]
    pub size: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct RemoteAccountsListResponse {
    accounts: Vec<RemoteAccountBackup>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RemoteBackupVersion {
    pub id: String,
    pub created_at: i64,
    pub size: usize,
}
#[derive(Debug, Deserialize)]
struct RemoteVersionsListResponse {
    versions: Vec<RemoteBackupVersion>,
}

/// Validate that the backup endpoint URL uses HTTP or HTTPS.
pub fn validate_backup_url(raw: &str) -> Result<&str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CoreError::InvalidArgument(
            "backup URL cannot be empty".into(),
        ));
    }
    if !trimmed.starts_with("https://") && !trimmed.starts_with("http://") {
        return Err(CoreError::InvalidArgument(
            "backup URL must start with https:// or http://".into(),
        ));
    }
    Ok(trimmed)
}

fn account_endpoint(base_url: &str, account_id: &str) -> Result<String> {
    let base = validate_backup_url(base_url)?.trim_end_matches('/');
    Ok(format!(
        "{base}/accounts/{}",
        encode_path_segment(account_id)
    ))
}

fn accounts_index_endpoint(base_url: &str) -> Result<String> {
    let base = validate_backup_url(base_url)?.trim_end_matches('/');
    Ok(format!("{base}/accounts"))
}

fn encode_path_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(*b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn validate_pin(pin: &str) -> Result<()> {
    if pin.trim().is_empty() {
        return Err(CoreError::InvalidArgument(
            "backup PIN cannot be empty".into(),
        ));
    }
    Ok(())
}

/// Upload an encrypted `.aswb` bundle to a PIN-protected backup endpoint via HTTP PUT.
pub async fn upload_backup(
    client: &reqwest::Client,
    url: &str,
    pin: &str,
    bundle_bytes: &[u8],
) -> Result<()> {
    let url = validate_backup_url(url)?;
    validate_pin(pin)?;

    let resp = client
        .put(url)
        .header(BACKUP_PIN_HEADER, pin)
        .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
        .body(bundle_bytes.to_vec())
        .send()
        .await?;

    map_backup_status("upload", resp).await?;
    Ok(())
}

/// Download an encrypted `.aswb` bundle from a PIN-protected backup endpoint via HTTP GET.
pub async fn download_backup(client: &reqwest::Client, url: &str, pin: &str) -> Result<String> {
    let url = validate_backup_url(url)?;
    validate_pin(pin)?;

    let resp = client
        .get(url)
        .header(BACKUP_PIN_HEADER, pin)
        .send()
        .await?;

    let resp = map_backup_status("download", resp).await?;
    Ok(resp.text().await?)
}

/// Encrypt and upload each `(AccountSummary, SecretBlob)` pair individually to `/accounts/<id>`.
pub async fn upload_captured_accounts(
    client: &reqwest::Client,
    base_url: &str,
    pin: &str,
    passphrase: &str,
    accounts: &[(AccountSummary, SecretBlob)],
) -> Result<usize> {
    let mut uploaded = 0usize;
    let now = Utc::now().timestamp();
    for (summary, secret) in accounts {
        let payload = PortableBundlePayload {
            exported_at: now,
            accounts: vec![ExportedAccountEntry::from_vault_secret(
                summary.clone(),
                secret.clone(),
            )?],
        };
        let bytes = encrypt_bundle_bytes(&payload, passphrase)?;
        upload_account_backup(client, base_url, pin, summary, &bytes).await?;
        uploaded += 1;
    }
    Ok(uploaded)
}

/// Archive and mirror encrypted account snapshots. All queued work is attempted even after
/// an individual endpoint fails; failed items remain durable for a later retry.
pub async fn upload_versioned_accounts(
    client: &reqwest::Client,
    data_dir: impl AsRef<std::path::Path>,
    destinations: &[(String, String)],
    passphrase: &str,
    accounts: &[(AccountSummary, SecretBlob)],
    force: bool,
) -> Result<usize> {
    use sha2::{Digest, Sha256};
    let data_dir = data_dir.as_ref();
    let archive = crate::backup_archive::LocalBackupArchive::new(data_dir.join("backup-history"))?;
    let queue = crate::backup_archive::BackupUploadQueue::new(data_dir.join("backup-uploads.json"));
    let digest_key = Sha256::digest(passphrase.as_bytes()).to_vec();
    let now = Utc::now().timestamp();
    for (summary, secret) in accounts {
        let payload = PortableBundlePayload {
            exported_at: now,
            accounts: vec![ExportedAccountEntry::from_vault_secret(
                summary.clone(),
                secret.clone(),
            )?],
        };
        let bytes = encrypt_bundle_bytes(&payload, passphrase)?;
        let mut digest = Sha256::new();
        digest.update(&digest_key);
        digest.update([0]);
        let mut digest_payload = payload.clone();
        digest_payload.exported_at = 0;
        digest.update(serde_json::to_vec(&digest_payload)?);
        let digest = format!("{:x}", digest.finalize());
        if force {
            archive.store_with_digest(&summary.id, &bytes, now, &digest)?;
        } else {
            archive.store_if_changed_digest(&summary.id, &bytes, now, &digest)?;
        }
        let latest = archive
            .list(&summary.id)?
            .into_iter()
            .max_by_key(|v| (v.created_at, v.id.clone()));
        if let Some(version) = latest {
            let archived = archive.read(&summary.id, &version.id)?;
            for (endpoint, _) in destinations {
                if !queue.is_delivered(endpoint, &summary.id, &version.id)? {
                    queue.enqueue_with_summary(
                        endpoint,
                        &summary.id,
                        &version.id,
                        &archived,
                        Some(summary.clone()),
                    )?;
                }
            }
        }
    }

    archive.prune(now)?;
    let mut failures = Vec::new();
    let mut blocked = std::collections::HashSet::new();
    // Claim one oldest version per endpoint/account, then continue after acknowledgements.
    loop {
        let batch = queue.claim_pending_except(&blocked)?;
        if batch.is_empty() {
            break;
        }
        for item in batch {
            let scope = (item.endpoint.clone(), item.account_id.clone());
            let Some((_, pin)) = destinations.iter().find(|(url, _)| url == &item.endpoint) else {
                queue.release_claim(&item.id)?;
                blocked.insert(scope);
                continue;
            };
            let summary = item.summary.as_ref().or_else(|| {
                accounts
                    .iter()
                    .find(|(s, _)| s.id == item.account_id)
                    .map(|(s, _)| s)
            });
            let Some(summary) = summary else {
                queue.release_claim(&item.id)?;
                blocked.insert(scope);
                continue;
            };
            match upload_account_backup_version(
                client,
                &item.endpoint,
                pin,
                summary,
                &item.version_id,
                &item.bundle,
            )
            .await
            {
                Ok(()) => queue.mark_succeeded(&item.id)?,
                Err(err) => {
                    queue.mark_failed(&item.id, &err.to_string())?;
                    failures.push(format!("{}: {err}", item.endpoint));
                    blocked.insert(scope);
                }
            }
        }
    }
    // Count each input account once when every configured endpoint has acknowledged its latest version.
    let mut covered = 0;
    for (summary, _) in accounts {
        if let Some(latest) = archive
            .list(&summary.id)?
            .into_iter()
            .max_by_key(|v| (v.created_at, v.id.clone()))
        {
            let mut all = true;
            for (endpoint, _) in destinations {
                all &= queue.is_delivered(endpoint, &summary.id, &latest.id)?;
            }
            if all {
                covered += 1;
            }
        }
    }
    if failures.is_empty() {
        Ok(covered)
    } else {
        Err(CoreError::Provider(format!(
            "one or more backup destinations failed: {}",
            failures.join("; ")
        )))
    }
}

/// Upload a single account's encrypted `.aswb` bundle to `/accounts/<id>`.
pub async fn upload_account_backup(
    client: &reqwest::Client,
    base_url: &str,
    pin: &str,
    summary: &AccountSummary,
    bundle_bytes: &[u8],
) -> Result<()> {
    upload_account_backup_version(
        client,
        base_url,
        pin,
        summary,
        &uuid::Uuid::new_v4().to_string(),
        bundle_bytes,
    )
    .await
}

/// Upload an account bundle while preserving its local archive version ID remotely.
pub async fn upload_account_backup_version(
    client: &reqwest::Client,
    base_url: &str,
    pin: &str,
    summary: &AccountSummary,
    version_id: &str,
    bundle_bytes: &[u8],
) -> Result<()> {
    let endpoint = account_endpoint(base_url, &summary.id)?;
    validate_pin(pin)?;
    uuid::Uuid::parse_str(version_id)
        .map_err(|_| CoreError::InvalidArgument("invalid backup version ID".into()))?;

    let mut req = client
        .put(&endpoint)
        .header(BACKUP_PIN_HEADER, pin)
        .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
        .header(BACKUP_VERSION_HEADER, version_id)
        .header(ACCOUNT_PROVIDER_HEADER, summary.provider.to_string());
    if let Some(alias) = &summary.alias {
        req = req.header(ACCOUNT_ALIAS_HEADER, alias);
    }
    if let Some(email) = &summary.email {
        req = req.header(ACCOUNT_EMAIL_HEADER, email);
    }

    let resp = req.body(bundle_bytes.to_vec()).send().await?;
    map_backup_status("upload", resp).await?;
    Ok(())
}

/// Queue a newly archived version for each configured endpoint. The version UUID is shared.
pub fn archive_and_enqueue_mirrors(
    archive: &crate::backup_archive::LocalBackupArchive,
    queue: &crate::backup_archive::BackupUploadQueue,
    account_id: &str,
    bytes: &[u8],
    created_at: i64,
    digest_key: &[u8],
    endpoints: &[String],
) -> Result<Option<crate::backup_archive::LocalBackupVersion>> {
    let Some(version) = archive.store_if_changed(account_id, bytes, created_at, digest_key)? else {
        return Ok(None);
    };
    for endpoint in endpoints {
        queue.enqueue(endpoint, account_id, &version.id, bytes)?;
    }
    Ok(Some(version))
}

/// List immutable versions for one account from `GET /accounts/<id>/versions`.
pub async fn list_account_backup_versions(
    client: &reqwest::Client,
    base_url: &str,
    pin: &str,
    account_id: &str,
) -> Result<Vec<RemoteBackupVersion>> {
    let endpoint = format!("{}/versions", account_endpoint(base_url, account_id)?);
    validate_pin(pin)?;
    let resp = client
        .get(endpoint)
        .header(BACKUP_PIN_HEADER, pin)
        .send()
        .await?;
    let resp = map_backup_status("version list", resp).await?;
    Ok(resp.json::<RemoteVersionsListResponse>().await?.versions)
}

/// Download an immutable account version as raw encrypted bundle bytes.
pub async fn download_account_backup_version(
    client: &reqwest::Client,
    base_url: &str,
    pin: &str,
    account_id: &str,
    version_id: &str,
) -> Result<Vec<u8>> {
    if version_id.is_empty()
        || version_id.len() > 100
        || !version_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(CoreError::InvalidArgument(
            "invalid backup version ID".into(),
        ));
    }
    let endpoint = format!(
        "{}/versions/{version_id}",
        account_endpoint(base_url, account_id)?
    );
    validate_pin(pin)?;
    let resp = client
        .get(endpoint)
        .header(BACKUP_PIN_HEADER, pin)
        .send()
        .await?;
    Ok(map_backup_status("version download", resp)
        .await?
        .bytes()
        .await?
        .to_vec())
}

/// List per-account backups stored on the server via `GET /accounts`.
pub async fn list_remote_accounts(
    client: &reqwest::Client,
    base_url: &str,
    pin: &str,
) -> Result<Vec<RemoteAccountBackup>> {
    let endpoint = accounts_index_endpoint(base_url)?;
    validate_pin(pin)?;

    let resp = client
        .get(&endpoint)
        .header(BACKUP_PIN_HEADER, pin)
        .send()
        .await?;
    let resp = map_backup_status("list", resp).await?;
    let parsed: RemoteAccountsListResponse = resp.json().await?;
    Ok(parsed.accounts)
}

/// Download a single account's encrypted `.aswb` bundle from `GET /accounts/<id>`.
pub async fn download_account_backup(
    client: &reqwest::Client,
    base_url: &str,
    pin: &str,
    account_id: &str,
) -> Result<String> {
    let endpoint = account_endpoint(base_url, account_id)?;
    download_backup(client, &endpoint, pin).await
}

/// Delete a single account's backup from `DELETE /accounts/<id>`.
pub async fn delete_remote_account(
    client: &reqwest::Client,
    base_url: &str,
    pin: &str,
    account_id: &str,
) -> Result<()> {
    let endpoint = account_endpoint(base_url, account_id)?;
    validate_pin(pin)?;

    let resp = client
        .delete(&endpoint)
        .header(BACKUP_PIN_HEADER, pin)
        .send()
        .await?;
    map_backup_status("delete", resp).await?;
    Ok(())
}

/// Delete all immutable versions for one account from `DELETE /accounts/<id>/versions`.
pub async fn delete_account_backup_versions(
    client: &reqwest::Client,
    base_url: &str,
    pin: &str,
    account_id: &str,
) -> Result<()> {
    let endpoint = format!("{}/versions", account_endpoint(base_url, account_id)?);
    validate_pin(pin)?;
    let resp = client
        .delete(endpoint)
        .header(BACKUP_PIN_HEADER, pin)
        .send()
        .await?;
    map_backup_status("version delete", resp).await?;
    Ok(())
}

async fn map_backup_status(op: &str, resp: reqwest::Response) -> Result<reqwest::Response> {
    let status = resp.status();
    if status.is_success() {
        return Ok(resp);
    }
    let body = resp.text().await.unwrap_or_default();
    let detail = body.trim();
    let msg = match status.as_u16() {
        401 | 403 => format!("backup {op} rejected (invalid PIN or unauthorized): {status}"),
        429 => format!("backup {op} rate-limited (too many PIN attempts): {status}"),
        _ if detail.is_empty() => format!("backup {op} failed with HTTP {status}"),
        _ => format!("backup {op} failed with HTTP {status}: {detail}"),
    };
    Err(CoreError::Provider(msg))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::build_http_client;
    use crate::provider::{AuthMode, ProviderId};
    use wiremock::matchers::{body_bytes, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn upload_and_download_backup_roundtrip() {
        let server = MockServer::start().await;
        let payload = br#"{"format":"aswb-v1","ciphertext":"abc"}"#;

        Mock::given(method("PUT"))
            .and(path("/backup"))
            .and(header(BACKUP_PIN_HEADER, "847291"))
            .and(body_bytes(payload.as_slice()))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/backup"))
            .and(header(BACKUP_PIN_HEADER, "847291"))
            .respond_with(
                ResponseTemplate::new(200).set_body_string(std::str::from_utf8(payload).unwrap()),
            )
            .mount(&server)
            .await;

        let client = build_http_client(10).unwrap();
        let endpoint = format!("{}/backup", server.uri());

        upload_backup(&client, &endpoint, "847291", payload)
            .await
            .unwrap();
        let fetched = download_backup(&client, &endpoint, "847291").await.unwrap();
        assert_eq!(fetched.as_bytes(), payload);
    }

    #[tokio::test]
    async fn backup_rejects_bad_pin_and_rate_limit() {
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path("/backup"))
            .respond_with(ResponseTemplate::new(401))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/backup"))
            .respond_with(ResponseTemplate::new(429))
            .mount(&server)
            .await;

        let client = build_http_client(10).unwrap();
        let endpoint = format!("{}/backup", server.uri());

        let err = upload_backup(&client, &endpoint, "0000", b"{}")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("invalid PIN"));

        let err = download_backup(&client, &endpoint, "0000")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("rate-limited"));
    }

    #[tokio::test]
    async fn per_account_upload_list_download_and_delete() {
        let server = MockServer::start().await;
        let payload = br#"{"format":"aswb-v1","ciphertext":"acct1"}"#;
        let summary = AccountSummary {
            id: "claude:acct-1".into(),
            provider: ProviderId::Claude,
            email: Some("work@example.com".into()),
            account_name: None,
            alias: Some("work".into()),
            plan: None,
            auth_mode: AuthMode::OAuth,
            priority: None,
            threshold_override: None,
            disabled: false,
            quarantined_reason: None,
            access_token_expires_at: None,
            plan_expires_at: None,
            created_at: 1_700_000_000,
            last_used_at: None,
        };

        Mock::given(method("PUT"))
            .and(path("/accounts/claude%3Aacct-1"))
            .and(header(BACKUP_PIN_HEADER, "847291"))
            .and(header(ACCOUNT_PROVIDER_HEADER, "claude"))
            .and(header(ACCOUNT_ALIAS_HEADER, "work"))
            .and(header(ACCOUNT_EMAIL_HEADER, "work@example.com"))
            .and(body_bytes(payload.as_slice()))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/accounts"))
            .and(header(BACKUP_PIN_HEADER, "847291"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "accounts": [{
                    "id": "claude:acct-1",
                    "provider": "claude",
                    "alias": "work",
                    "email": "work@example.com",
                    "updated_at": 1_700_000_500,
                    "size": payload.len()
                }]
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/accounts/claude%3Aacct-1"))
            .and(header(BACKUP_PIN_HEADER, "847291"))
            .respond_with(
                ResponseTemplate::new(200).set_body_string(std::str::from_utf8(payload).unwrap()),
            )
            .mount(&server)
            .await;

        Mock::given(method("DELETE"))
            .and(path("/accounts/claude%3Aacct-1"))
            .and(header(BACKUP_PIN_HEADER, "847291"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        let client = build_http_client(10).unwrap();
        let base = server.uri();

        upload_account_backup(&client, &base, "847291", &summary, payload)
            .await
            .unwrap();
        let listed = list_remote_accounts(&client, &base, "847291")
            .await
            .unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, "claude:acct-1");
        assert_eq!(listed[0].alias.as_deref(), Some("work"));

        let fetched = download_account_backup(&client, &base, "847291", "claude:acct-1")
            .await
            .unwrap();
        assert_eq!(fetched.as_bytes(), payload);

        delete_remote_account(&client, &base, "847291", "claude:acct-1")
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn version_history_lists_downloads_and_deletes_with_encoded_account_id() {
        let server = MockServer::start().await;
        let version = "baseline-12";
        let payload = b"opaque encrypted bundle";
        Mock::given(method("GET"))
            .and(path("/accounts/a%2Fb/versions"))
            .and(header(BACKUP_PIN_HEADER, "847291"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "versions": [{"id": version.to_string(), "created_at": 12, "size": payload.len()}]
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/accounts/a%2Fb/versions/{version}")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(payload.to_vec()))
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/accounts/a%2Fb/versions"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;

        let client = build_http_client(10).unwrap();
        let base = server.uri();
        let versions = list_account_backup_versions(&client, &base, "847291", "a/b")
            .await
            .unwrap();
        assert_eq!(versions.len(), 1);
        assert_eq!(versions[0].id, version);
        assert_eq!(
            download_account_backup_version(&client, &base, "847291", "a/b", version)
                .await
                .unwrap(),
            payload
        );
        delete_account_backup_versions(&client, &base, "847291", "a/b")
            .await
            .unwrap();
    }
}
