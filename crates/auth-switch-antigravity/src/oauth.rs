use std::{
    fs::File,
    io::{Read, Result as IoResult},
    path::{Path, PathBuf},
};

use auth_switch_core::{
    error::{CoreError, Result},
    providers_config::AntigravityProviderDefs,
    vault::sha256_hex,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rand::{rngs::OsRng, RngCore};
use reqwest::{Client, Url};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::{env_value, token::nonempty};

const CHUNK: usize = 1024 * 1024;
const CARRY: usize = 128;
const ID_SUFFIX: &[u8] = b".apps.googleusercontent.com";
const SECRET_PREFIX: &[u8] = b"GOCSPX-";

fn random_parameter() -> String {
    let mut bytes = [0; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn new_state() -> String {
    random_parameter()
}
pub fn new_verifier() -> String {
    random_parameter()
}
pub fn code_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

fn is_gcp(method: &str) -> bool {
    method.trim().eq_ignore_ascii_case("gcp")
}

pub fn discover_oauth_client(
    defs: &AntigravityProviderDefs,
    method: &str,
) -> Result<(String, String)> {
    let (id_env, secret_env, id_hash, secret_hashes) = if is_gcp(method) {
        (
            "AGY_AUTH_GCP_CLIENT_ID",
            "AGY_AUTH_GCP_CLIENT_SECRET",
            &defs.gcp_client_id_hash,
            &defs.gcp_client_secret_hashes,
        )
    } else {
        (
            "AGY_AUTH_CLIENT_ID",
            "AGY_AUTH_CLIENT_SECRET",
            &defs.client_id_hash,
            &defs.client_secret_hashes,
        )
    };
    match (env_value(id_env), env_value(secret_env)) {
        (Some(id), Some(secret)) => return Ok((id.trim().into(), secret.trim().into())),
        (None, None) => {}
        _ => {
            return Err(CoreError::InvalidArgument(format!(
                "set both {id_env} and {secret_env}"
            )))
        }
    }

    let path = env_value("AGY_AUTH_AGY_PATH")
        .map(PathBuf::from)
        .or_else(find_on_path);
    if let Some(path) = path {
        let matched = resolve_binary(path)
            .and_then(File::open)
            .and_then(|file| scan_candidates(file, id_hash, secret_hashes));
        if let Ok(Some(client)) = matched {
            return Ok(client);
        }
    }

    Err(CoreError::Provider(format!(
        "could not discover the Antigravity OAuth client. Set {id_env} and {secret_env}, or sign in with agy and run asw add -p antigravity"
    )))
}

fn find_on_path() -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    let name = if cfg!(windows) { "agy.exe" } else { "agy" };
    std::env::split_paths(&path)
        .map(|directory| directory.join(name))
        .find(|path| path.is_file())
}

fn resolve_binary(mut path: PathBuf) -> IoResult<PathBuf> {
    for _ in 0..3 {
        let resolved = path.canonicalize()?;
        let mut head = Vec::new();
        File::open(&resolved)?
            .take(16 * 1024)
            .read_to_end(&mut head)?;
        let head = head.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&head);
        if !head.starts_with(b"#!") {
            return Ok(resolved);
        }
        let script = String::from_utf8_lossy(head);
        let Some(target) = script.lines().find_map(wrapper_exec_target) else {
            return Ok(resolved);
        };
        path = resolved
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(target);
    }
    Ok(path)
}

fn wrapper_exec_target(line: &str) -> Option<String> {
    let tokens = shlex::split(line)?;
    let mut tokens = tokens.iter().map(String::as_str).skip_while(|token| {
        token.split_once('=').is_some_and(|(name, _)| {
            !name.is_empty()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        })
    });
    if tokens.next()? != "exec" {
        return None;
    }
    while let Some(token) = tokens.next() {
        let candidate = match token {
            "-a" => {
                tokens.next()?;
                continue;
            }
            "--" => tokens.next()?,
            flag if flag.starts_with('-') => continue,
            path => path,
        };
        return (!candidate.contains(['$', '`']) && !candidate.is_empty())
            .then(|| candidate.to_owned());
    }
    None
}

fn scan_candidates(
    mut reader: impl Read,
    id_hash: &str,
    secret_hashes: &[String],
) -> IoResult<Option<(String, String)>> {
    let mut buffer = vec![0; CHUNK + CARRY];
    let mut carry = 0;
    let mut id = None;
    let mut secret = None;
    loop {
        let read = reader.read(&mut buffer[carry..])?;
        if read == 0 {
            return Ok(None);
        }
        let data = &buffer[..carry + read];
        if id.is_none() {
            id = data
                .windows(ID_SUFFIX.len())
                .enumerate()
                .filter(|(_, window)| *window == ID_SUFFIX)
                .find_map(|(start, _)| {
                    let preceding = data[..start]
                        .iter()
                        .rev()
                        .take(CARRY - ID_SUFFIX.len())
                        .take_while(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || **b == b'-')
                        .count();
                    let end = start + ID_SUFFIX.len();
                    (1..=preceding)
                        .rev()
                        .map(|len| &data[start - len..end])
                        .find(|candidate| sha256_hex(candidate) == id_hash)
                })
                .map(|value| String::from_utf8_lossy(value).into_owned());
        }
        if secret.is_none() {
            secret = data
                .windows(SECRET_PREFIX.len())
                .enumerate()
                .filter(|(_, window)| *window == SECRET_PREFIX)
                .find_map(|(start, _)| {
                    let length = data[start..]
                        .iter()
                        .take(CARRY)
                        .take_while(|b| b.is_ascii_alphanumeric() || matches!(**b, b'-' | b'_'))
                        .count();
                    (SECRET_PREFIX.len() + 1..=length)
                        .rev()
                        .map(|length| &data[start..start + length])
                        .find(|candidate| secret_hashes.contains(&sha256_hex(candidate)))
                })
                .map(|value| String::from_utf8_lossy(value).into_owned());
        }
        if id.is_some() && secret.is_some() {
            return Ok(id.zip(secret));
        }
        carry = data.len().min(CARRY);
        let end = data.len();
        buffer.copy_within(end - carry..end, 0);
    }
}

pub fn build_auth_url(
    defs: &AntigravityProviderDefs,
    client_id: &str,
    state: &str,
    verifier: &str,
    method: &str,
) -> Result<Url> {
    let mut url = Url::parse(&defs.oauth_auth_url)
        .map_err(|_| CoreError::Provider("invalid Antigravity authorization endpoint".into()))?;
    let scopes = if is_gcp(method) {
        &defs.gcp_scopes
    } else {
        &defs.consumer_scopes
    };
    url.query_pairs_mut().extend_pairs([
        ("access_type", "offline"),
        ("client_id", client_id),
        ("code_challenge", &code_challenge(verifier)),
        ("code_challenge_method", "S256"),
        ("prompt", "consent"),
        ("redirect_uri", &defs.oauth_redirect_uri),
        ("response_type", "code"),
        ("scope", scopes),
        ("state", state),
    ]);
    Ok(url)
}

pub fn normalize_auth_code(raw: &str, expected_state: &str) -> Result<String> {
    let invalid = || {
        CoreError::InvalidArgument("enter an Antigravity authorization code or callback URL".into())
    };
    let raw = nonempty(raw).ok_or_else(invalid)?;
    if !raw.contains("://") {
        return if raw.contains(char::is_whitespace) {
            Err(invalid())
        } else {
            Ok(raw.into())
        };
    }
    let url = Url::parse(raw).map_err(|_| invalid())?;
    let mut code = None;
    let mut state_seen = false;
    for (key, value) in url.query_pairs() {
        match key.as_ref() {
            "code" if code.is_none() => code = Some(value.into_owned()),
            "state" if !state_seen && value == expected_state => state_seen = true,
            "state" => {
                return Err(CoreError::InvalidArgument(
                    "Antigravity OAuth callback state mismatch".into(),
                ))
            }
            "code" | "error" => return Err(invalid()),
            _ => {}
        }
    }
    code.filter(|code| nonempty(code).is_some())
        .ok_or_else(invalid)
}

#[derive(Deserialize)]
pub struct TokenResponse {
    pub access_token: String,
    #[serde(default)]
    pub expires_in: i64,
    pub refresh_token: Option<String>,
    pub token_type: Option<String>,
    pub id_token: Option<String>,
}

pub async fn exchange_code(
    http: &Client,
    defs: &AntigravityProviderDefs,
    client_id: &str,
    client_secret: &str,
    code: &str,
    verifier: &str,
) -> Result<TokenResponse> {
    token_request(
        http,
        defs,
        &[
            ("grant_type", "authorization_code"),
            ("client_id", client_id),
            ("client_secret", client_secret),
            ("code", code),
            ("redirect_uri", &defs.oauth_redirect_uri),
            ("code_verifier", verifier),
        ],
    )
    .await
}

pub async fn refresh_access_token(
    http: &Client,
    defs: &AntigravityProviderDefs,
    refresh_token: &str,
    method: &str,
) -> Result<TokenResponse> {
    let (id, secret) = discover_oauth_client(defs, method)?;
    token_request(
        http,
        defs,
        &[
            ("grant_type", "refresh_token"),
            ("client_id", &id),
            ("client_secret", &secret),
            ("refresh_token", refresh_token),
        ],
    )
    .await
}

async fn token_request(
    http: &Client,
    defs: &AntigravityProviderDefs,
    form: &[(&str, &str)],
) -> Result<TokenResponse> {
    let response = http.post(&defs.oauth_token_url).form(form).send().await?;
    let status = response.status();
    if !status.is_success() {
        let body: serde_json::Value = response.json().await.unwrap_or_default();
        let rejected = body.get("error").and_then(|e| {
            e.as_str()
                .or_else(|| e.get("type").and_then(|v| v.as_str()))
        }) == Some("invalid_grant");
        if status.as_u16() == 401 || (status.as_u16() == 400 && rejected) {
            return Err(CoreError::OAuthRejected(format!(
                "Antigravity HTTP {status}"
            )));
        }
        return Err(CoreError::Provider(format!(
            "Antigravity OAuth request failed with HTTP {status}"
        )));
    }
    let response: TokenResponse = response.json().await?;
    if nonempty(&response.access_token).is_none() {
        return Err(CoreError::Provider(
            "Antigravity OAuth response omitted the access token".into(),
        ));
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_and_callback() {
        assert_eq!(
            code_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
        assert_eq!(
            normalize_auth_code("  raw-code ", "expected").unwrap(),
            "raw-code"
        );
        assert_eq!(
            normalize_auth_code(
                "https://example.test/callback?code=a%2Bb&state=expected",
                "expected"
            )
            .unwrap(),
            "a+b"
        );
        assert!(normalize_auth_code(
            "https://example.test/callback?code=a&state=wrong",
            "expected"
        )
        .is_err());
    }

    #[test]
    fn discovers_only_hash_matched_candidates_across_chunks_and_wrappers() {
        let id = "123-test-client.apps.googleusercontent.com";
        let secret = "GOCSPX-synthetic_test_client";
        let mut bytes = vec![0; CHUNK - 4];
        bytes.extend_from_slice(format!("preceding{id}following {secret}trailing").as_bytes());
        let temp = tempfile::tempdir().unwrap();
        let binary = temp.path().join("fake agy");
        let wrapper = temp.path().join("wrapper");
        std::fs::write(&binary, &bytes).unwrap();
        std::fs::write(&wrapper, "#!/bin/sh\nexec -- 'fake agy' \"$@\"\n").unwrap();
        let resolved = resolve_binary(wrapper).unwrap();
        assert_eq!(resolved, binary.canonicalize().unwrap());
        let hashes = [sha256_hex(secret.as_bytes())];
        assert_eq!(
            scan_candidates(
                File::open(resolved).unwrap(),
                &sha256_hex(id.as_bytes()),
                &hashes
            )
            .unwrap(),
            Some((id.into(), secret.into()))
        );
        assert_eq!(
            scan_candidates(bytes.as_slice(), "no-match", &hashes).unwrap(),
            None
        );
    }
}
