//! OpenBao (KV v2) backed token store.
//!
//! Layout under `<mount>/<prefix>/`:
//! - `by-value/<sha256(token value)>` → the token record **without its value**
//! - `by-id/<token id>` → `{ "hash": "<sha256>" }` (so revocation by id is O(1))
//!
//! The bearer value itself is never written to OpenBao: only its SHA-256. A reader of the KV
//! store (or a backup of it) therefore cannot replay a token. Lookups hash the presented value.
//!
//! Failure policy: any transport/HTTP error is returned as `Err` (callers fail closed); a 404 is
//! `Ok(None)`. Revocation is a hard delete of both keys (all KV versions via the metadata path),
//! so a revoked token can never reappear.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use reqwest::{Client, Method, StatusCode};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::{TokenKind, TokenStore};
use crate::error::{GardianError, Result};
use crate::types::{AgentToken, RootToken, TokenId};

pub struct OpenBaoTokenStore {
    client: Client,
    addr: String,
    token: String,
    mount: String,
    prefix: String,
}

fn hash(value: &str) -> String {
    Sha256::digest(value.as_bytes())
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect()
}

fn unavailable<E: std::fmt::Display>(e: E) -> GardianError {
    GardianError::BackendUnavailable(format!("token store: {}", e))
}

impl OpenBaoTokenStore {
    pub fn new(addr: String, token: String, mount: String, prefix: String) -> Self {
        Self {
            client: Client::new(),
            addr: addr.trim_end_matches('/').to_string(),
            token,
            mount,
            prefix: prefix.trim_matches('/').to_string(),
        }
    }

    /// `BAO_ADDR` / `BAO_TOKEN` / `BAO_MOUNT` as for the secret backend; prefix from
    /// `GARDIAN_TOKEN_PREFIX` (default `_gardian/tokens`). `None` if `BAO_ADDR` is unset.
    pub fn from_env() -> Option<Self> {
        let addr = std::env::var("BAO_ADDR").ok()?;
        let token = std::env::var("BAO_TOKEN").unwrap_or_default();
        let mount = std::env::var("BAO_MOUNT").unwrap_or_else(|_| "secret".into());
        let prefix =
            std::env::var("GARDIAN_TOKEN_PREFIX").unwrap_or_else(|_| "_gardian/tokens".into());
        Some(Self::new(addr, token, mount, prefix))
    }

    fn data_url(&self, rel: &str) -> String {
        format!(
            "{}/v1/{}/data/{}/{}",
            self.addr, self.mount, self.prefix, rel
        )
    }
    fn meta_url(&self, rel: &str) -> String {
        format!(
            "{}/v1/{}/metadata/{}/{}",
            self.addr, self.mount, self.prefix, rel
        )
    }

    /// Verify connectivity and write permission at startup so misconfiguration fails loudly.
    pub async fn health_check(&self) -> Result<()> {
        let rel = format!("by-id/_healthcheck-{}", TokenId::new().0);
        self.put(&rel, &json!({ "ok": true })).await?;
        self.delete(&rel).await
    }

    async fn put(&self, rel: &str, data: &Value) -> Result<()> {
        let resp = self
            .client
            .post(self.data_url(rel))
            .header("X-Vault-Token", &self.token)
            .json(&json!({ "data": data }))
            .send()
            .await
            .map_err(unavailable)?;
        if !resp.status().is_success() {
            return Err(unavailable(format!("write {} -> {}", rel, resp.status())));
        }
        Ok(())
    }

    async fn get(&self, rel: &str) -> Result<Option<Value>> {
        let resp = self
            .client
            .get(self.data_url(rel))
            .header("X-Vault-Token", &self.token)
            .send()
            .await
            .map_err(unavailable)?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(unavailable(format!("read {} -> {}", rel, resp.status())));
        }
        let body: Value = resp.json().await.map_err(unavailable)?;
        Ok(body.get("data").and_then(|d| d.get("data")).cloned())
    }

    /// Hard delete (all versions + metadata). Deleting a missing key is not an error.
    async fn delete(&self, rel: &str) -> Result<()> {
        let resp = self
            .client
            .delete(self.meta_url(rel))
            .header("X-Vault-Token", &self.token)
            .send()
            .await
            .map_err(unavailable)?;
        if !resp.status().is_success() && resp.status() != StatusCode::NOT_FOUND {
            return Err(unavailable(format!("delete {} -> {}", rel, resp.status())));
        }
        Ok(())
    }

    async fn list(&self, rel: &str) -> Result<Vec<String>> {
        let resp = self
            .client
            .request(Method::from_bytes(b"LIST").unwrap(), self.meta_url(rel))
            .header("X-Vault-Token", &self.token)
            .send()
            .await
            .map_err(unavailable)?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(vec![]);
        }
        if !resp.status().is_success() {
            return Err(unavailable(format!("list {} -> {}", rel, resp.status())));
        }
        let body: Value = resp.json().await.map_err(unavailable)?;
        Ok(body
            .get("data")
            .and_then(|d| d.get("keys"))
            .and_then(|k| k.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default())
    }

    async fn store(&self, id: &TokenId, value: &str, mut record: Value) -> Result<()> {
        // Never persist the bearer value.
        record["value"] = Value::String(String::new());
        let h = hash(value);
        // Write the id index first: an orphaned index is harmless, an unrevocable token is not.
        self.put(&format!("by-id/{}", id.0), &json!({ "hash": h }))
            .await?;
        self.put(&format!("by-value/{}", h), &record).await
    }

    async fn load(&self, value: &str) -> Result<Option<Value>> {
        self.get(&format!("by-value/{}", hash(value))).await
    }

    async fn drop_record(&self, id: &str, h: &str) -> Result<()> {
        self.delete(&format!("by-value/{}", h)).await?;
        self.delete(&format!("by-id/{}", id)).await
    }
}

fn expires_at(record: &Value) -> Option<DateTime<Utc>> {
    record
        .get("expires_at")
        .and_then(|v| v.as_str())
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|d| d.with_timezone(&Utc))
}

#[async_trait]
impl TokenStore for OpenBaoTokenStore {
    async fn put_root(&self, token: &RootToken) -> Result<()> {
        let mut rec = serde_json::to_value(token).map_err(unavailable)?;
        rec["kind"] = json!(TokenKind::Root);
        self.store(&token.id, &token.value, rec).await
    }

    async fn get_root(&self, value: &str) -> Result<Option<RootToken>> {
        let Some(rec) = self.load(value).await? else {
            return Ok(None);
        };
        if rec.get("kind") != Some(&json!(TokenKind::Root)) {
            return Ok(None);
        }
        let mut token: RootToken = serde_json::from_value(rec).map_err(unavailable)?;
        if token.expires_at <= Utc::now() {
            let _ = self.drop_record(&token.id.0, &hash(value)).await;
            return Ok(None);
        }
        token.value = value.to_string();
        Ok(Some(token))
    }

    async fn put_agent(&self, token: &AgentToken, issued_by: Option<&TokenId>) -> Result<()> {
        let mut rec = serde_json::to_value(token).map_err(unavailable)?;
        rec["kind"] = json!(TokenKind::Agent);
        if let Some(parent) = issued_by {
            rec["issued_by"] = json!(parent.0);
        }
        self.store(&token.id, &token.value, rec).await
    }

    async fn get_agent(&self, value: &str) -> Result<Option<AgentToken>> {
        let Some(rec) = self.load(value).await? else {
            return Ok(None);
        };
        if rec.get("kind") != Some(&json!(TokenKind::Agent)) {
            return Ok(None);
        }
        let mut token: AgentToken = serde_json::from_value(rec).map_err(unavailable)?;
        if token.is_expired() {
            let _ = self.drop_record(&token.id.0, &hash(value)).await;
            return Ok(None);
        }
        token.value = value.to_string();
        Ok(Some(token))
    }

    async fn revoke(&self, id: &TokenId) -> Result<Option<TokenKind>> {
        let Some(idx) = self.get(&format!("by-id/{}", id.0)).await? else {
            return Ok(None);
        };
        let Some(h) = idx.get("hash").and_then(|v| v.as_str()) else {
            return Ok(None);
        };
        let kind = self
            .get(&format!("by-value/{}", h))
            .await?
            .and_then(|r| serde_json::from_value::<TokenKind>(r.get("kind")?.clone()).ok());
        // Delete the value record first: that is what actually invalidates the token.
        self.drop_record(&id.0, h).await?;
        Ok(kind)
    }

    async fn purge_expired(&self) -> Result<usize> {
        let now = Utc::now();
        let mut n = 0;
        for key in self.list("by-value").await? {
            let h = key.trim_end_matches('/');
            let Some(rec) = self.get(&format!("by-value/{}", h)).await? else {
                continue;
            };
            if expires_at(&rec).map(|e| e <= now).unwrap_or(false) {
                if let Some(id) = rec.get("id").and_then(|v| v.as_str()) {
                    self.drop_record(id, h).await?;
                } else {
                    self.delete(&format!("by-value/{}", h)).await?;
                }
                n += 1;
            }
        }
        Ok(n)
    }
}
