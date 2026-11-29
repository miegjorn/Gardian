use crate::address::CompositionAddress;
use crate::error::Result;
use crate::types::{AuditOutcome, CallerContext, CapabilityId, TokenId};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// What a minting capability did, for audit. Never contains a token or a private key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MintedAudit {
    /// `"github_app"`.
    pub provider: String,
    pub app_id: String,
    pub installation_id: String,
    pub repositories: Vec<String>,
    pub permissions: std::collections::BTreeMap<String, String>,
    /// The shared secret paths read to mint (paths only, never values).
    pub secret_paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub timestamp: DateTime<Utc>,
    pub caller: CompositionAddress,
    pub caller_context: CallerContext,
    pub capability: CapabilityId,
    pub outcome: AuditOutcome,
    pub secret_paths: Vec<String>, // paths accessed — never values
    pub token_id: TokenId,
    /// Set when the credential was minted just in time (Gardian#39).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minted: Option<MintedAudit>,
}

/// Audit record for token administration: revocation (Gardian#20) and RootToken issuance
/// (Gardian#28), I-4. Never contains token values.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminAuditEntry {
    pub timestamp: DateTime<Utc>,
    pub action: String,
    /// `None` when no token exists (a denied issuance).
    pub token_id: Option<TokenId>,
    /// `"root"` / `"agent"` when known.
    pub token_kind: Option<String>,
    /// `attempt` (written *before* acting), then `revoked` / `not_found` / `stale_index` /
    /// `store_error`.
    pub outcome: String,
    /// Authenticated principal. Revocation is gated by the single shared root bearer, so this is
    /// `"root-bearer"`; the request id and source address are what distinguish callers.
    pub actor: String,
    /// Correlates the `attempt` and result entries of one request.
    pub request_id: String,
    /// Peer socket address (not `X-Forwarded-For`, which is caller-controlled).
    pub source_ip: Option<String>,
    /// Children removed by a RootToken revocation.
    pub cascaded: Option<usize>,
    /// Issuance only: validated OIDC `sub` the token was issued to (`None` for API-key issuance
    /// and for denials — claims of an unvalidated token are never recorded).
    #[serde(default)]
    pub subject: Option<String>,
    /// Issuance only: the scope string recorded on the token.
    #[serde(default)]
    pub scopes: Option<String>,
    /// Issuance only: RFC 3339 expiry of the issued token.
    #[serde(default)]
    pub expires_at: Option<String>,
    /// Issuance only: `"oidc"` or `"api_key"`.
    #[serde(default)]
    pub auth_method: Option<String>,
    /// Denials only: coarse, non-leaking reason (`invalid_credentials`, `idp_unavailable`,
    /// `too-short-lived`, `replay`, `store_error`).
    #[serde(default)]
    pub reason: Option<String>,
}

#[async_trait]
pub trait AuditWriter: Send + Sync {
    async fn write(&self, entry: AuditEntry) -> Result<()>;

    /// Record a token-administration event. Default: one JSON line on stdout.
    async fn write_admin(&self, entry: AdminAuditEntry) -> Result<()> {
        println!("{}", serde_json::to_string(&entry).unwrap());
        Ok(())
    }
}

pub struct FileAuditWriter {
    path: PathBuf,
}

impl FileAuditWriter {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }
}

#[async_trait]
impl AuditWriter for FileAuditWriter {
    async fn write(&self, entry: AuditEntry) -> Result<()> {
        use std::io::Write;
        let line = serde_json::to_string(&entry).unwrap();
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        writeln!(file, "{}", line)?;
        Ok(())
    }

    async fn write_admin(&self, entry: AdminAuditEntry) -> Result<()> {
        use std::io::Write;
        let line = serde_json::to_string(&entry).unwrap();
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        writeln!(file, "{}", line)?;
        Ok(())
    }
}

pub struct StdoutAuditWriter;

#[async_trait]
impl AuditWriter for StdoutAuditWriter {
    async fn write(&self, entry: AuditEntry) -> Result<()> {
        println!("{}", serde_json::to_string(&entry).unwrap());
        Ok(())
    }
}
