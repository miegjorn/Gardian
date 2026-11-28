use async_trait::async_trait;
use gardian_core::backend::SecretBackend;
use gardian_core::error::{GardianError, Result};
use gardian_core::types::{SecretPath, SecretValue};
use reqwest::Client;

pub struct VaultBackend {
    client: Client,
    addr: String,
    mount: String,
    token: String,
}

impl VaultBackend {
    pub fn new(addr: String, mount: String, token: String) -> Self {
        Self {
            client: Client::new(),
            addr,
            mount,
            token,
        }
    }

    fn vault_path(&self, secret_path: &SecretPath) -> String {
        format!("{}/v1/{}/data/{}", self.addr, self.mount, secret_path.0)
    }
}

#[async_trait]
impl SecretBackend for VaultBackend {
    async fn get(&self, path: &SecretPath) -> Result<SecretValue> {
        let url = self.vault_path(path);
        let resp = self
            .client
            .get(&url)
            .header("X-Vault-Token", &self.token)
            .send()
            .await
            .map_err(|e| GardianError::BackendUnavailable(e.to_string()))?;

        if resp.status() == 404 {
            return Err(GardianError::SecretNotFound(path.0.clone()));
        }
        if !resp.status().is_success() {
            return Err(GardianError::BackendUnavailable(format!(
                "vault returned {}",
                resp.status()
            )));
        }

        let body: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| GardianError::BackendUnavailable(e.to_string()))?;

        // Vault KV v2: data.data.<key>
        // The last segment of the path is the secret key name
        let key = path.0.split('/').next_back().unwrap_or("");
        let value = body["data"]["data"][key]
            .as_str()
            .ok_or_else(|| GardianError::SecretNotFound(path.0.clone()))?;

        Ok(SecretValue(value.to_string()))
    }

    async fn list(&self, prefix: &str) -> Result<Vec<SecretPath>> {
        let url = format!(
            "{}/v1/{}/metadata/{}?list=true",
            self.addr, self.mount, prefix
        );
        let resp = self
            .client
            .get(&url)
            .header("X-Vault-Token", &self.token)
            .send()
            .await
            .map_err(|e| GardianError::BackendUnavailable(e.to_string()))?;

        if !resp.status().is_success() {
            return Ok(vec![]);
        }

        let body: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| GardianError::BackendUnavailable(e.to_string()))?;

        let keys = body["data"]["keys"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str())
                    .map(|k| SecretPath(format!("{}/{}", prefix, k)))
                    .collect()
            })
            .unwrap_or_default();

        Ok(keys)
    }
}
