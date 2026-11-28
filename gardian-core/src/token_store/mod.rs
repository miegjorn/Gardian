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
use chrono::{DateTime, Utc};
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

/// Result of [`TokenStore::revoke`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevokeOutcome {
    /// A live token was removed. Revoking a RootToken also removes every AgentToken it minted;
    /// `cascaded` counts those.
    Revoked { kind: TokenKind, cascaded: usize },
    /// An id index existed but its token record was already gone (expired and purged, or a prior
    /// partial delete). Nothing live was revoked; the stale index was cleaned up.
    StaleIndex,
    /// Unknown id (never issued, already revoked, or malformed).
    NotFound,
}

#[async_trait]
pub trait TokenStore: Send + Sync {
    async fn put_root(&self, token: &RootToken) -> Result<()>;
    async fn get_root(&self, value: &str) -> Result<Option<RootToken>>;
    /// `issued_by` is the id of the RootToken that minted this token. If that root is no longer
    /// live (revoked, expired or purged) the write is refused with `AuthFailed`, so a request that
    /// fetched a root just before it was revoked cannot mint a surviving child. Revoking the root
    /// later removes the child.
    async fn put_agent(&self, token: &AgentToken, issued_by: Option<&TokenId>) -> Result<()>;
    async fn get_agent(&self, value: &str) -> Result<Option<AgentToken>>;
    /// Remove a token by id (cascading to children for a RootToken).
    async fn revoke(&self, id: &TokenId) -> Result<RevokeOutcome>;
    /// Atomically mark an ID token as used (single-use enforcement, Gardian#29). `key` is the
    /// non-reversible replay key from `OidcAuth::authenticate_detailed`; `retain_until` is when the
    /// record may be forgotten. Returns `true` for the first use and `false` for every later one,
    /// across replicas when the store is shared. `Err` means the store is unreachable and the
    /// caller must fail closed.
    async fn consume_id_token(&self, key: &str, retain_until: DateTime<Utc>) -> Result<bool>;
    /// Delete expired records. Returns how many were removed.
    async fn purge_expired(&self) -> Result<usize>;
}
