use std::collections::HashMap;

use async_trait::async_trait;
use chrono::Utc;
use tokio::sync::RwLock;

use super::{RevokeOutcome, TokenKind, TokenStore};
use crate::error::{GardianError, Result};
use crate::types::{AgentToken, RootToken, TokenId};

#[derive(Default)]
struct Inner {
    root: HashMap<String, RootToken>,
    /// value -> (token, issuing root id)
    agent: HashMap<String, (AgentToken, Option<TokenId>)>,
    /// replay key -> retain until
    used_id_tokens: HashMap<String, chrono::DateTime<Utc>>,
}

/// Process-local store. Tokens are lost on restart.
#[derive(Default)]
pub struct MemoryTokenStore {
    inner: RwLock<Inner>,
}

impl MemoryTokenStore {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl TokenStore for MemoryTokenStore {
    async fn put_root(&self, token: &RootToken) -> Result<()> {
        self.inner
            .write()
            .await
            .root
            .insert(token.value.clone(), token.clone());
        Ok(())
    }

    async fn get_root(&self, value: &str) -> Result<Option<RootToken>> {
        Ok(self
            .inner
            .read()
            .await
            .root
            .get(value)
            .filter(|t| t.expires_at > Utc::now())
            .cloned())
    }

    async fn put_agent(&self, token: &AgentToken, issued_by: Option<&TokenId>) -> Result<()> {
        let mut g = self.inner.write().await;
        if let Some(parent) = issued_by {
            let live = g
                .root
                .values()
                .any(|r| &r.id == parent && r.expires_at > Utc::now());
            if !live {
                return Err(GardianError::AuthFailed(
                    "issuing root token revoked or expired".into(),
                ));
            }
        }
        g.agent
            .insert(token.value.clone(), (token.clone(), issued_by.cloned()));
        Ok(())
    }

    async fn get_agent(&self, value: &str) -> Result<Option<AgentToken>> {
        Ok(self
            .inner
            .read()
            .await
            .agent
            .get(value)
            .map(|(t, _)| t)
            .filter(|t| !t.is_expired())
            .cloned())
    }

    async fn revoke(&self, id: &TokenId) -> Result<RevokeOutcome> {
        let mut g = self.inner.write().await;
        if let Some(k) = g
            .root
            .iter()
            .find(|(_, t)| &t.id == id)
            .map(|(k, _)| k.clone())
        {
            g.root.remove(&k);
            let before = g.agent.len();
            g.agent.retain(|_, (_, parent)| parent.as_ref() != Some(id));
            return Ok(RevokeOutcome::Revoked {
                kind: TokenKind::Root,
                cascaded: before - g.agent.len(),
            });
        }
        if let Some(k) = g
            .agent
            .iter()
            .find(|(_, (t, _))| &t.id == id)
            .map(|(k, _)| k.clone())
        {
            g.agent.remove(&k);
            return Ok(RevokeOutcome::Revoked {
                kind: TokenKind::Agent,
                cascaded: 0,
            });
        }
        Ok(RevokeOutcome::NotFound)
    }

    async fn consume_id_token(
        &self,
        key: &str,
        retain_until: chrono::DateTime<Utc>,
    ) -> Result<bool> {
        let mut g = self.inner.write().await;
        let now = Utc::now();
        match g.used_id_tokens.get(key) {
            Some(until) if *until > now => Ok(false),
            _ => {
                g.used_id_tokens.insert(key.to_string(), retain_until);
                Ok(true)
            }
        }
    }

    async fn purge_expired(&self) -> Result<usize> {
        let now = Utc::now();
        let mut g = self.inner.write().await;
        let before = g.root.len() + g.agent.len() + g.used_id_tokens.len();
        g.root.retain(|_, t| t.expires_at > now);
        g.agent.retain(|_, (t, _)| !t.is_expired());
        g.used_id_tokens.retain(|_, until| *until > now);
        Ok(before - g.root.len() - g.agent.len() - g.used_id_tokens.len())
    }
}
