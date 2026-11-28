use async_trait::async_trait;
use reqwest::{Client, Method, StatusCode};
use serde_json::Value;

use crate::backend::SecretBackend;
use crate::error::{GardianError, Result};
use crate::types::{SecretPath, SecretValue};

/// Secret backend backed by an OpenBao (or Vault) KV v2 engine over HTTP.
///
/// A `SecretPath` maps directly to a KV path under the configured `mount`, and
/// `get` returns the configured `field` from that secret. Store secrets as
/// `{ "<field>": "<value>" }`, e.g. `bao kv put secret/occitan/anthropic value=sk-ant-...`.
pub struct OpenBaoBackend {
    client: Client,
    addr: String,
    token: String,
    mount: String,
    field: String,
}

impl OpenBaoBackend {
    pub fn new(addr: String, token: String, mount: String, field: String) -> Self {
        Self {
            client: Client::new(),
            addr: addr.trim_end_matches('/').to_string(),
            token,
            mount,
            field,
        }
    }

    /// Build from environment, returning `None` if `BAO_ADDR` is unset.
    /// `BAO_TOKEN`, `BAO_MOUNT` (default `secret`), `BAO_FIELD` (default `value`).
    pub fn from_env() -> Option<Self> {
        let addr = std::env::var("BAO_ADDR").ok()?;
        let token = std::env::var("BAO_TOKEN").unwrap_or_default();
        let mount = std::env::var("BAO_MOUNT").unwrap_or_else(|_| "secret".into());
        let field = std::env::var("BAO_FIELD").unwrap_or_else(|_| "value".into());
        Some(Self::new(addr, token, mount, field))
    }

    fn data_url(&self, path: &str) -> String {
        format!(
            "{}/v1/{}/data/{}",
            self.addr,
            self.mount,
            path.trim_start_matches('/')
        )
    }

    fn metadata_url(&self, prefix: &str) -> String {
        format!(
            "{}/v1/{}/metadata/{}",
            self.addr,
            self.mount,
            prefix.trim_start_matches('/')
        )
    }
}

/// KV v2 nests the secret map under `data.data`.
fn extract_field(body: &Value, field: &str) -> Option<String> {
    body.get("data")?
        .get("data")?
        .get(field)?
        .as_str()
        .map(str::to_string)
}

/// A KV v2 LIST response carries the child keys under `data.keys`.
fn extract_keys(body: &Value) -> Vec<String> {
    body.get("data")
        .and_then(|d| d.get("keys"))
        .and_then(|k| k.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

#[async_trait]
impl SecretBackend for OpenBaoBackend {
    async fn get(&self, path: &SecretPath) -> Result<SecretValue> {
        let resp = self
            .client
            .get(self.data_url(&path.0))
            .header("X-Vault-Token", &self.token)
            .send()
            .await
            .map_err(|e| GardianError::BackendUnavailable(e.to_string()))?;

        if resp.status() == StatusCode::NOT_FOUND {
            return Err(GardianError::SecretNotFound(path.0.clone()));
        }
        if !resp.status().is_success() {
            return Err(GardianError::BackendUnavailable(format!(
                "openbao returned {} for {}",
                resp.status(),
                path.0
            )));
        }

        let body: Value = resp
            .json()
            .await
            .map_err(|e| GardianError::Config(format!("openbao response parse: {}", e)))?;

        extract_field(&body, &self.field)
            .map(SecretValue)
            .ok_or_else(|| GardianError::SecretNotFound(format!("{}#{}", path.0, self.field)))
    }

    async fn list(&self, prefix: &str) -> Result<Vec<SecretPath>> {
        let resp = self
            .client
            .request(
                Method::from_bytes(b"LIST").unwrap(),
                self.metadata_url(prefix),
            )
            .header("X-Vault-Token", &self.token)
            .send()
            .await
            .map_err(|e| GardianError::BackendUnavailable(e.to_string()))?;

        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(vec![]);
        }
        if !resp.status().is_success() {
            return Err(GardianError::BackendUnavailable(format!(
                "openbao returned {} for list {}",
                resp.status(),
                prefix
            )));
        }

        let body: Value = resp
            .json()
            .await
            .map_err(|e| GardianError::Config(format!("openbao list parse: {}", e)))?;

        Ok(extract_keys(&body)
            .into_iter()
            .map(|k| SecretPath(format!("{}{}", prefix, k)))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn extract_field_reads_kv_v2_nested_data() {
        let body = json!({"data": {"data": {"value": "sk-ant-xxx", "other": "y"}, "metadata": {}}});
        assert_eq!(
            extract_field(&body, "value"),
            Some("sk-ant-xxx".to_string())
        );
        assert_eq!(extract_field(&body, "missing"), None);
    }

    #[test]
    fn extract_keys_reads_list_response() {
        let body = json!({"data": {"keys": ["anthropic", "postgres/"]}});
        assert_eq!(
            extract_keys(&body),
            vec!["anthropic".to_string(), "postgres/".to_string()]
        );
        assert!(extract_keys(&json!({"data": {}})).is_empty());
    }

    #[test]
    fn urls_build_kv_v2_paths_and_trim_slashes() {
        let b = OpenBaoBackend::new(
            "http://openbao:8200/".into(),
            "t".into(),
            "secret".into(),
            "value".into(),
        );
        assert_eq!(
            b.data_url("occitan/anthropic"),
            "http://openbao:8200/v1/secret/data/occitan/anthropic"
        );
        assert_eq!(
            b.data_url("/occitan/anthropic"),
            "http://openbao:8200/v1/secret/data/occitan/anthropic"
        );
        assert_eq!(
            b.metadata_url("occitan/"),
            "http://openbao:8200/v1/secret/metadata/occitan/"
        );
    }
}
