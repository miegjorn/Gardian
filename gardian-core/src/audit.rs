use crate::address::CompositionAddress;
use crate::error::Result;
use crate::types::{AuditOutcome, CallerContext, CapabilityId, TokenId};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub timestamp: DateTime<Utc>,
    pub caller: CompositionAddress,
    pub caller_context: CallerContext,
    pub capability: CapabilityId,
    pub outcome: AuditOutcome,
    pub secret_paths: Vec<String>, // paths accessed — never values
    pub token_id: TokenId,
}

/// Audit record for token administration (currently revocation), Gardian#20 / I-4.
/// Never contains token values.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminAuditEntry {
    pub timestamp: DateTime<Utc>,
    pub action: String,
    pub token_id: TokenId,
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
