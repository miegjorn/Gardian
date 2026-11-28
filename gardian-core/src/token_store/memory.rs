use std::collections::HashMap;

use async_trait::async_trait;
use chrono::Utc;
use tokio::sync::RwLock;

use super::{TokenKind, TokenStore};
use crate::error::Result;
use crate::types::{AgentToken, RootToken, TokenId};

/// Process-local store. Tokens are lost on restart.
#[derive(Default)]
pub struct MemoryTokenStore {
    root: RwLock<HashMap<String, RootToken>>,
    agent: RwLock<HashMap<String, AgentToken>>,
}

impl MemoryTokenStore {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl TokenStore for MemoryTokenStore {
    async fn put_root(&self, token: &RootToken) -> Result<()> {
        self.root
            .write()
            .await
            .insert(token.value.clone(), token.clone());
        Ok(())
    }

    async fn get_root(&self, value: &str) -> Result<Option<RootToken>> {
        Ok(self
            .root
            .read()
            .await
            .get(value)
            .filter(|t| t.expires_at > Utc::now())
            .cloned())
    }

    async fn put_agent(&self, token: &AgentToken, _issued_by: Option<&TokenId>) -> Result<()> {
        self.agent
            .write()
            .await
            .insert(token.value.clone(), token.clone());
        Ok(())
    }

    async fn get_agent(&self, value: &str) -> Result<Option<AgentToken>> {
        Ok(self
            .agent
            .read()
            .await
            .get(value)
            .filter(|t| !t.is_expired())
            .cloned())
    }

    async fn revoke(&self, id: &TokenId) -> Result<Option<TokenKind>> {
        let mut root = self.root.write().await;
        if let Some(k) = root
            .iter()
            .find(|(_, t)| &t.id == id)
            .map(|(k, _)| k.clone())
        {
            root.remove(&k);
            return Ok(Some(TokenKind::Root));
        }
        drop(root);
        let mut agent = self.agent.write().await;
        if let Some(k) = agent
            .iter()
            .find(|(_, t)| &t.id == id)
            .map(|(k, _)| k.clone())
        {
            agent.remove(&k);
            return Ok(Some(TokenKind::Agent));
        }
        Ok(None)
    }

    async fn purge_expired(&self) -> Result<usize> {
        let now = Utc::now();
        let mut n = 0;
        let mut root = self.root.write().await;
        let before = root.len();
        root.retain(|_, t| t.expires_at > now);
        n += before - root.len();
        drop(root);
        let mut agent = self.agent.write().await;
        let before = agent.len();
        agent.retain(|_, t| !t.is_expired());
        n += before - agent.len();
        Ok(n)
    }
}
