use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::error::{CoreError, Result};
use crate::provider::{AccountSummary, SecretBlob};
use crate::vault::{encrypt_bundle_bytes, ExportedAccountEntry, PortableBundlePayload};

pub const BACKUP_PIN_HEADER: &str = "x-backup-pin";
pub const ACCOUNT_PROVIDER_HEADER: &str = "x-account-provider";
pub const ACCOUNT_ALIAS_HEADER: &str = "x-account-alias";
pub const ACCOUNT_EMAIL_HEADER: &str = "x-account-email";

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

/// Upload a single account's encrypted `.aswb` bundle to `/accounts/<id>`.
pub async fn upload_account_backup(
    client: &reqwest::Client,
    base_url: &str,
    pin: &str,
    summary: &AccountSummary,
    bundle_bytes: &[u8],
) -> Result<()> {
    let endpoint = account_endpoint(base_url, &summary.id)?;
    validate_pin(pin)?;

    let mut req = client
        .put(&endpoint)
        .header(BACKUP_PIN_HEADER, pin)
        .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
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
}
