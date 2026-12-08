use std::collections::HashMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::Result;

const EMBEDDED_PROVIDERS_TOML: &str = include_str!("../providers.toml");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProvidersConfig {
    pub claude: ClaudeProviderDefs,
    pub codex: CodexProviderDefs,
    pub antigravity: AntigravityProviderDefs,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaudeProviderDefs {
    pub oauth_token_url: String,
    pub oauth_client_id: String,
    pub oauth_beta_header: String,
    pub usage_probe_url: String,
    pub usage_probe_model: String,
    pub usage_probe_api_version: String,
    pub usage_probe_system: String,
    #[serde(default)]
    pub scoped_models: HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodexProviderDefs {
    pub usage_url: String,
    pub reset_credits_url: String,
    pub reset_credits_consume_url: String,
    pub accounts_url: String,
    #[serde(default)]
    pub plan_aliases: HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AntigravityProviderDefs {
    pub oauth_auth_url: String,
    pub oauth_token_url: String,
    pub oauth_redirect_uri: String,
    pub consumer_scopes: String,
    pub gcp_scopes: String,
    pub usage_endpoint: String,
    pub fallback_project_id: String,
    pub user_agent_prefix: String,
    pub keyring_service: String,
    pub keyring_user: String,
    pub client_id_hash: String,
    pub client_secret_hashes: Vec<String>,
    pub gcp_client_id_hash: String,
    pub gcp_client_secret_hashes: Vec<String>,
    pub tier_labels: HashMap<String, String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
struct PartialProvidersConfig {
    claude: Option<PartialClaudeDefs>,
    codex: Option<PartialCodexDefs>,
    antigravity: Option<PartialAntigravityDefs>,
}

#[derive(Debug, Clone, Deserialize, Default)]
struct PartialClaudeDefs {
    oauth_token_url: Option<String>,
    oauth_client_id: Option<String>,
    oauth_beta_header: Option<String>,
    usage_probe_url: Option<String>,
    usage_probe_model: Option<String>,
    usage_probe_api_version: Option<String>,
    usage_probe_system: Option<String>,
    scoped_models: Option<HashMap<String, String>>,
}

#[derive(Debug, Clone, Deserialize, Default)]
struct PartialCodexDefs {
    usage_url: Option<String>,
    reset_credits_url: Option<String>,
    reset_credits_consume_url: Option<String>,
    accounts_url: Option<String>,
    plan_aliases: Option<HashMap<String, String>>,
}

#[derive(Debug, Clone, Deserialize, Default)]
struct PartialAntigravityDefs {
    oauth_auth_url: Option<String>,
    oauth_token_url: Option<String>,
    oauth_redirect_uri: Option<String>,
    consumer_scopes: Option<String>,
    gcp_scopes: Option<String>,
    usage_endpoint: Option<String>,
    fallback_project_id: Option<String>,
    user_agent_prefix: Option<String>,
    keyring_service: Option<String>,
    keyring_user: Option<String>,
    client_id_hash: Option<String>,
    client_secret_hashes: Option<Vec<String>>,
    gcp_client_id_hash: Option<String>,
    gcp_client_secret_hashes: Option<Vec<String>>,
    tier_labels: Option<HashMap<String, String>>,
}

impl ProvidersConfig {
    pub fn load_default() -> Result<Self> {
        Ok(toml::from_str(EMBEDDED_PROVIDERS_TOML)?)
    }

    pub fn load_with_override(config_dir: &Path) -> Result<Self> {
        let mut base = Self::load_default()?;
        let override_path = config_dir.join("providers.toml");
        if override_path.exists() {
            let raw = std::fs::read_to_string(&override_path)?;
            base.apply_override_str(&raw)?;
        }
        Ok(base)
    }

    pub fn apply_override_str(&mut self, toml_str: &str) -> Result<()> {
        let ov: PartialProvidersConfig = toml::from_str(toml_str)?;
        if let Some(c) = ov.claude {
            if let Some(v) = c.oauth_token_url {
                self.claude.oauth_token_url = v;
            }
            if let Some(v) = c.oauth_client_id {
                self.claude.oauth_client_id = v;
            }
            if let Some(v) = c.oauth_beta_header {
                self.claude.oauth_beta_header = v;
            }
            if let Some(v) = c.usage_probe_url {
                self.claude.usage_probe_url = v;
            }
            if let Some(v) = c.usage_probe_model {
                self.claude.usage_probe_model = v;
            }
            if let Some(v) = c.usage_probe_api_version {
                self.claude.usage_probe_api_version = v;
            }
            if let Some(v) = c.usage_probe_system {
                self.claude.usage_probe_system = v;
            }
            if let Some(map) = c.scoped_models {
                for (k, v) in map {
                    self.claude.scoped_models.insert(k, v);
                }
            }
        }
        if let Some(x) = ov.codex {
            if let Some(v) = x.usage_url {
                self.codex.usage_url = v;
            }
            if let Some(v) = x.reset_credits_url {
                self.codex.reset_credits_url = v;
            }
            if let Some(v) = x.reset_credits_consume_url {
                self.codex.reset_credits_consume_url = v;
            }
            if let Some(v) = x.accounts_url {
                self.codex.accounts_url = v;
            }
            if let Some(map) = x.plan_aliases {
                for (k, v) in map {
                    self.codex.plan_aliases.insert(k, v);
                }
            }
        }
        if let Some(agy) = ov.antigravity {
            if let Some(value) = agy.oauth_auth_url {
                self.antigravity.oauth_auth_url = value;
            }
            if let Some(value) = agy.oauth_token_url {
                self.antigravity.oauth_token_url = value;
            }
            if let Some(value) = agy.oauth_redirect_uri {
                self.antigravity.oauth_redirect_uri = value;
            }
            if let Some(value) = agy.consumer_scopes {
                self.antigravity.consumer_scopes = value;
            }
            if let Some(value) = agy.gcp_scopes {
                self.antigravity.gcp_scopes = value;
            }
            if let Some(value) = agy.usage_endpoint {
                self.antigravity.usage_endpoint = value;
            }
            if let Some(value) = agy.fallback_project_id {
                self.antigravity.fallback_project_id = value;
            }
            if let Some(value) = agy.user_agent_prefix {
                self.antigravity.user_agent_prefix = value;
            }
            if let Some(value) = agy.keyring_service {
                self.antigravity.keyring_service = value;
            }
            if let Some(value) = agy.keyring_user {
                self.antigravity.keyring_user = value;
            }
            if let Some(value) = agy.client_id_hash {
                self.antigravity.client_id_hash = value;
            }
            if let Some(value) = agy.client_secret_hashes {
                self.antigravity.client_secret_hashes = value;
            }
            if let Some(value) = agy.gcp_client_id_hash {
                self.antigravity.gcp_client_id_hash = value;
            }
            if let Some(value) = agy.gcp_client_secret_hashes {
                self.antigravity.gcp_client_secret_hashes = value;
            }
            self.antigravity
                .tier_labels
                .extend(agy.tier_labels.unwrap_or_default());
        }
        Ok(())
    }

    pub fn normalize_antigravity_tier(&self, raw: &str) -> Option<String> {
        self.antigravity
            .tier_labels
            .get(&raw.trim().to_ascii_lowercase())
            .cloned()
    }

    pub fn normalize_codex_plan(&self, raw: &str) -> String {
        let key = raw.trim().to_ascii_lowercase();
        self.codex.plan_aliases.get(&key).cloned().unwrap_or(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_defaults_and_override_merge() {
        let mut cfg =
            ProvidersConfig::load_default().expect("embedded providers.toml should parse");
        assert_eq!(cfg.claude.usage_probe_model, "claude-haiku-5-5");
        assert_eq!(cfg.normalize_codex_plan("team"), "business");
        assert_eq!(cfg.normalize_codex_plan("ent26"), "enterprise");
        assert_eq!(
            cfg.normalize_antigravity_tier("g1-pro-tier").as_deref(),
            Some("Pro")
        );

        cfg.apply_override_str(
            r#"
[claude]
usage_probe_model = "claude-haiku-6-0"

[codex.plan_aliases]
custom_tier = "enterprise"
"#,
        )
        .expect("override should apply");

        assert_eq!(cfg.claude.usage_probe_model, "claude-haiku-6-0");
        assert_eq!(cfg.normalize_codex_plan("custom_tier"), "enterprise");
        cfg.apply_override_str(
            r#"
[antigravity]
fallback_project_id = "local-project"
[antigravity.tier_labels]
g1-pro-tier = "Custom Pro"
"#,
        )
        .unwrap();
        assert_eq!(cfg.antigravity.fallback_project_id, "local-project");
        assert_eq!(cfg.antigravity.keyring_service, "gemini");
        assert_eq!(
            cfg.normalize_antigravity_tier(" G1-PRO-TIER ").as_deref(),
            Some("Custom Pro")
        );
        assert_eq!(
            cfg.normalize_antigravity_tier("free-tier").as_deref(),
            Some("Free")
        );
        // Unmodified keys stay intact
        assert_eq!(cfg.normalize_codex_plan("team"), "business");
    }
}
