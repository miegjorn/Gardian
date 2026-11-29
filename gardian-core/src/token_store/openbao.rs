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

use super::{RevokeOutcome, TokenKind, TokenStore};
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
            client: Client::builder()
                .timeout(std::time::Duration::from_secs(10))
                .connect_timeout(std::time::Duration::from_secs(5))
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .build()
                .expect("static reqwest client config is valid"),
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

    /// Create-only write using KV v2 check-and-set (`cas: 0`): succeeds only if the key does not
    /// exist (or was hard-deleted). Atomic on the server, so it is race-free across replicas.
    /// Returns `Ok(false)` when the key already exists.
    async fn put_if_absent(&self, rel: &str, data: &Value) -> Result<bool> {
        let resp = self
            .client
            .post(self.data_url(rel))
            .header("X-Vault-Token", &self.token)
            .json(&json!({ "options": { "cas": 0 }, "data": data }))
            .send()
            .await
            .map_err(unavailable)?;
        let status = resp.status();
        if status.is_success() {
            return Ok(true);
        }
        let body = resp.text().await.unwrap_or_default();
        if status == StatusCode::BAD_REQUEST && body.contains("check-and-set") {
            return Ok(false);
        }
        Err(unavailable(format!("cas write {} -> {}", rel, status)))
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

    /// Delete a token's records (value, id index, parent index). Order matters: the value record
    /// is what actually invalidates the token, so it goes first.
    async fn drop_record(&self, id: &str, h: &str, parent: Option<&str>) -> Result<()> {
        self.delete(&format!("by-value/{}", h)).await?;
        self.delete(&format!("by-id/{}", id)).await?;
        if let Some(p) = parent.filter(|p| valid_id(p)) {
            self.delete(&format!("by-parent/{}/{}", p, id)).await?;
        }
        Ok(())
    }

    /// Remove every child recorded under `parent`. Returns how many were removed.
    async fn cascade(&self, parent: &str) -> Result<usize> {
        let mut n = 0;
        for key in self.list(&format!("by-parent/{}", parent)).await? {
            let child = key.trim_end_matches('/');
            if !valid_id(child) {
                continue;
            }
            let rel = format!("by-parent/{}/{}", parent, child);
            if let Some(idx) = self.get(&rel).await? {
                if let Some(h) = idx
                    .get("hash")
                    .and_then(|v| v.as_str())
                    .filter(|h| valid_hash(h))
                {
                    self.delete(&format!("by-value/{}", h)).await?;
                    n += 1;
                }
            }
            self.delete(&format!("by-id/{}", child)).await?;
            self.delete(&rel).await?;
        }
        Ok(n)
    }
}

/// Token ids are UUIDs. Anything else must never be interpolated into a KV path (`/`, `..`, `?`,
/// `#`, `%2F` ... would otherwise reach the OpenBao URL).
fn valid_id(s: &str) -> bool {
    uuid::Uuid::parse_str(s).is_ok()
}

fn valid_hash(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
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
            let _ = self.drop_record(&token.id.0, &hash(value), None).await;
            return Ok(None);
        }
        token.value = value.to_string();
        Ok(Some(token))
    }

    async fn put_agent(&self, token: &AgentToken, issued_by: Option<&TokenId>) -> Result<()> {
        let mut rec = serde_json::to_value(token).map_err(unavailable)?;
        rec["kind"] = json!(TokenKind::Agent);
        if let Some(parent) = issued_by {
            if !valid_id(&parent.0) {
                return Err(GardianError::AuthFailed("invalid issuing token id".into()));
            }
            rec["issued_by"] = json!(parent.0);
        }
        self.store(&token.id, &token.value, rec).await?;
        if let Some(parent) = issued_by {
            let h = hash(&token.value);
            // Index first, then re-check the parent: if the root is revoked before the check we
            // undo the mint; if it is revoked after, its cascade sees this index entry.
            self.put(
                &format!("by-parent/{}/{}", parent.0, token.id.0),
                &json!({ "hash": h }),
            )
            .await?;
            if self.get(&format!("by-id/{}", parent.0)).await?.is_none() {
                self.drop_record(&token.id.0, &h, Some(&parent.0)).await?;
                return Err(GardianError::AuthFailed(
                    "issuing root token revoked or expired".into(),
                ));
            }
        }
        Ok(())
    }

    async fn get_agent(&self, value: &str) -> Result<Option<AgentToken>> {
        let Some(rec) = self.load(value).await? else {
            return Ok(None);
        };
        if rec.get("kind") != Some(&json!(TokenKind::Agent)) {
            return Ok(None);
        }
        let parent = rec
            .get("issued_by")
            .and_then(|v| v.as_str())
            .map(String::from);
        let mut token: AgentToken = serde_json::from_value(rec).map_err(unavailable)?;
        if token.is_expired() {
            let _ = self
                .drop_record(&token.id.0, &hash(value), parent.as_deref())
                .await;
            return Ok(None);
        }
        token.value = value.to_string();
        Ok(Some(token))
    }

    async fn revoke(&self, id: &TokenId) -> Result<RevokeOutcome> {
        if !valid_id(&id.0) {
            return Ok(RevokeOutcome::NotFound);
        }
        let Some(idx) = self.get(&format!("by-id/{}", id.0)).await? else {
            return Ok(RevokeOutcome::NotFound);
        };
        let Some(h) = idx
            .get("hash")
            .and_then(|v| v.as_str())
            .filter(|h| valid_hash(h))
        else {
            self.delete(&format!("by-id/{}", id.0)).await?;
            return Ok(RevokeOutcome::StaleIndex);
        };
        let rec = self.get(&format!("by-value/{}", h)).await?;
        let kind = rec
            .as_ref()
            .and_then(|r| serde_json::from_value::<TokenKind>(r.get("kind")?.clone()).ok());
        let parent = rec
            .as_ref()
            .and_then(|r| r.get("issued_by")?.as_str().map(String::from));
        self.drop_record(&id.0, h, parent.as_deref()).await?;
        let Some(kind) = kind else {
            return Ok(RevokeOutcome::StaleIndex);
        };
        let cascaded = if kind == TokenKind::Root {
            self.cascade(&id.0).await?
        } else {
            0
        };
        Ok(RevokeOutcome::Revoked { kind, cascaded })
    }

    /// Continues past per-record errors so one bad record cannot stall the sweep; returns the
    /// number removed, or the first error if nothing could be purged because of errors.
    async fn consume_id_token(&self, key: &str, retain_until: DateTime<Utc>) -> Result<bool> {
        if !valid_hash(key) {
            return Err(GardianError::AuthFailed("invalid replay key".into()));
        }
        // An expired leftover record (not yet purged) must not block a legitimately new token
        // that happens to share the key; replace it, then fall through to create-only.
        let rel = format!("by-jti/{}", key);
        if let Some(rec) = self.get(&rel).await? {
            let stale = rec
                .get("retain_until")
                .and_then(|v| v.as_str())
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                .map(|d| d.with_timezone(&Utc) <= Utc::now())
                .unwrap_or(false);
            if !stale {
                return Ok(false);
            }
            self.delete(&rel).await?;
        }
        self.put_if_absent(&rel, &json!({ "retain_until": retain_until.to_rfc3339() }))
            .await
    }

    async fn purge_expired(&self) -> Result<usize> {
        let now = Utc::now();
        let mut n = 0;
        let mut first_err = None;
        for key in self.list("by-value").await? {
            let h = key.trim_end_matches('/').to_string();
            if !valid_hash(&h) {
                continue;
            }
            let step: Result<bool> = async {
                let Some(rec) = self.get(&format!("by-value/{}", h)).await? else {
                    return Ok(false);
                };
                if !expires_at(&rec).map(|e| e <= now).unwrap_or(false) {
                    return Ok(false);
                }
                let parent = rec.get("issued_by").and_then(|v| v.as_str());
                match rec
                    .get("id")
                    .and_then(|v| v.as_str())
                    .filter(|i| valid_id(i))
                {
                    Some(id) => self.drop_record(id, &h, parent).await?,
                    None => self.delete(&format!("by-value/{}", h)).await?,
                }
                Ok(true)
            }
            .await;
            match step {
                Ok(true) => n += 1,
                Ok(false) => {}
                Err(e) => {
                    tracing::warn!("token purge: skipping record: {}", e);
                    first_err.get_or_insert(e);
                }
            }
        }
        // Single-use ID-token records (Gardian#29): forget them once past their retention time.
        match self.list("by-jti").await {
            Ok(keys) => {
                for key in keys {
                    let k = key.trim_end_matches('/').to_string();
                    if !valid_hash(&k) {
                        continue;
                    }
                    let rel = format!("by-jti/{}", k);
                    let expired = match self.get(&rel).await {
                        Ok(Some(rec)) => rec
                            .get("retain_until")
                            .and_then(|v| v.as_str())
                            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                            .map(|d| d.with_timezone(&Utc) <= now)
                            .unwrap_or(false),
                        Ok(None) => false,
                        Err(e) => {
                            tracing::warn!("token purge: skipping jti record: {}", e);
                            first_err.get_or_insert(e);
                            continue;
                        }
                    };
                    if expired {
                        match self.delete(&rel).await {
                            Ok(()) => n += 1,
                            Err(e) => {
                                first_err.get_or_insert(e);
                            }
                        }
                    }
                }
            }
            Err(e) => {
                first_err.get_or_insert(e);
            }
        }
        match first_err {
            Some(e) if n == 0 => Err(e),
            _ => Ok(n),
        }
    }
}
