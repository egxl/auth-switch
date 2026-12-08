use crate::error::{CoreError, Result};

pub const BACKUP_PIN_HEADER: &str = "x-backup-pin";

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

/// Upload an encrypted `.aswb` bundle to a PIN-protected backup endpoint via HTTP PUT.
pub async fn upload_backup(
    client: &reqwest::Client,
    url: &str,
    pin: &str,
    bundle_bytes: &[u8],
) -> Result<()> {
    let url = validate_backup_url(url)?;
    if pin.trim().is_empty() {
        return Err(CoreError::InvalidArgument(
            "backup PIN cannot be empty".into(),
        ));
    }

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
pub async fn download_backup(
    client: &reqwest::Client,
    url: &str,
    pin: &str,
) -> Result<String> {
    let url = validate_backup_url(url)?;
    if pin.trim().is_empty() {
        return Err(CoreError::InvalidArgument(
            "backup PIN cannot be empty".into(),
        ));
    }

    let resp = client
        .get(url)
        .header(BACKUP_PIN_HEADER, pin)
        .send()
        .await?;

    let resp = map_backup_status("download", resp).await?;
    Ok(resp.text().await?)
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
            .respond_with(ResponseTemplate::new(200).set_body_string(
                std::str::from_utf8(payload).unwrap(),
            ))
            .mount(&server)
            .await;

        let client = build_http_client(10).unwrap();
        let endpoint = format!("{}/backup", server.uri());

        upload_backup(&client, &endpoint, "847291", payload)
            .await
            .unwrap();
        let fetched = download_backup(&client, &endpoint, "847291")
            .await
            .unwrap();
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
}
