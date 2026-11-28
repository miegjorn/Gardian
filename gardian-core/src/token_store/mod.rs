//! Persistent, revocable store for RootTokens and AgentTokens (Gardian#20).
//!
//! Two implementations:
//! - [`MemoryTokenStore`] — process-local; tokens vanish on restart (the historical behaviour,
//!   still the default).
//! - [`OpenBaoTokenStore`] — KV v2 in OpenBao; survives restarts, supports revocation by id.
//!
//! Contract shared by both:
//! - `get_*` returns `Ok(None)` for unknown, revoked **and expired** tokens. Callers treat
//!   `None` as 401. An `Err` means the store is unreachable and callers must fail closed.
//! - `revoke(id)` removes the token so that every later `get_*` returns `None`.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::types::{AgentToken, RootToken, TokenId};

pub mod memory;
pub mod openbao;

pub use memory::MemoryTokenStore;
pub use openbao::OpenBaoTokenStore;

/// Which kind of token a revocation removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TokenKind {
    Root,
    Agent,
}

#[async_trait]
pub trait TokenStore: Send + Sync {
    async fn put_root(&self, token: &RootToken) -> Result<()>;
    async fn get_root(&self, value: &str) -> Result<Option<RootToken>>;
    /// `issued_by` is the id of the RootToken that minted this token (recorded, not enforced).
    async fn put_agent(&self, token: &AgentToken, issued_by: Option<&TokenId>) -> Result<()>;
    async fn get_agent(&self, value: &str) -> Result<Option<AgentToken>>;
    /// Remove a token by id. Returns the kind removed, or `None` if the id is unknown
    /// (never issued, already revoked, or already purged after expiry).
    async fn revoke(&self, id: &TokenId) -> Result<Option<TokenKind>>;
    /// Delete expired records. Returns how many were removed.
    async fn purge_expired(&self) -> Result<usize>;
}
