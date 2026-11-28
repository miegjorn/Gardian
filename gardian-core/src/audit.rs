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

#[async_trait]
pub trait AuditWriter: Send + Sync {
    async fn write(&self, entry: AuditEntry) -> Result<()>;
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
}

pub struct StdoutAuditWriter;

#[async_trait]
impl AuditWriter for StdoutAuditWriter {
    async fn write(&self, entry: AuditEntry) -> Result<()> {
        println!("{}", serde_json::to_string(&entry).unwrap());
        Ok(())
    }
}
