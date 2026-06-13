use serde::Deserialize;
use std::path::PathBuf;
use crate::error::{GardianError, Result};

#[derive(Debug, Deserialize)]
pub struct GardianConfig {
    pub mode: ModeConfig,
    pub auth: AuthConfig,
    pub backend: BackendConfig,
    pub token: TokenConfig,
    pub audit: AuditConfig,
}

#[derive(Debug, Deserialize)]
pub struct ModeConfig {
    #[serde(rename = "type")]
    pub kind: String,                       // "embedded" | "client"
    pub base_url: Option<String>,           // required for client mode
}

#[derive(Debug, Deserialize)]
pub struct AuthConfig {
    #[serde(rename = "type")]
    pub kind: String,                       // "api_key" | "human_oidc" | "workload_oidc"
    pub key: Option<String>,               // for api_key, may be ${ENV_VAR}
}

impl AuthConfig {
    pub fn resolved_key(&self) -> Option<String> {
        self.key.as_ref().map(|k| {
            if k.starts_with("${") && k.ends_with('}') {
                let var = &k[2..k.len()-1];
                std::env::var(var).unwrap_or_default()
            } else {
                k.clone()
            }
        })
    }
}

#[derive(Debug, Deserialize)]
pub struct BackendConfig {
    #[serde(rename = "type")]
    pub kind: String,                       // "env" | "vault" | "aws" | "keeper"
    pub path: Option<PathBuf>,             // for env backend
    pub addr: Option<String>,              // for vault
    pub mount: Option<String>,             // for vault
    pub region: Option<String>,            // for aws
    pub prefix: Option<String>,            // for aws
}

#[derive(Debug, Deserialize)]
pub struct TokenConfig {
    pub ttl_seconds: i64,
    pub refresh_at_remaining_seconds: i64,
}

impl Default for TokenConfig {
    fn default() -> Self {
        Self { ttl_seconds: 3600, refresh_at_remaining_seconds: 300 }
    }
}

#[derive(Debug, Deserialize)]
pub struct AuditConfig {
    pub destination: String,               // "file" | "stdout" | "farga"
    pub path: Option<PathBuf>,            // for file destination
}

impl GardianConfig {
    pub fn from_file(path: &std::path::Path) -> Result<Self> {
        let content = std::fs::read_to_string(path)?;
        toml::from_str(&content).map_err(|e| GardianError::Config(e.to_string()))
    }
}
