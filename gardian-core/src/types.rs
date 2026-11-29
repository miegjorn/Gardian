use crate::address::CompositionAddress;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RootToken {
    pub id: TokenId,
    pub value: String,
    pub expires_at: DateTime<Utc>,
    pub scope: String,
    /// Authenticated identity this token was issued to (OIDC `sub`). `None` for API-key tokens.
    /// Metadata only, never a secret.
    #[serde(default)]
    pub subject: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentToken {
    pub id: TokenId,
    pub value: String,
    pub address: CompositionAddress,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl AgentToken {
    pub fn is_expired(&self) -> bool {
        Utc::now() >= self.expires_at
    }

    pub fn seconds_remaining(&self) -> i64 {
        (self.expires_at - Utc::now()).num_seconds().max(0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TokenId(pub String);

impl TokenId {
    pub fn new() -> Self {
        Self(Uuid::new_v4().to_string())
    }
}

impl Default for TokenId {
    fn default() -> Self {
        Self::new()
    }
}

pub type CapabilityId = String;
pub type ToolId = String;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretPath(pub String);

impl SecretPath {
    pub fn new(org: &str, project: Option<&str>, role: &str, key: &str) -> Self {
        match project {
            Some(p) => Self(format!("{}/{}/{}/{}", org, p, role, key)),
            None => Self(format!("{}/org/{}/{}", org, role, key)),
        }
    }

    pub fn starts_with_prefix(&self, prefix: &str) -> bool {
        self.0.starts_with(prefix)
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct SecretValue(pub String);

/// Never print the value, so a `{:?}` in a log line or a panic message cannot leak a secret.
impl std::fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretValue(<redacted>)")
    }
}

pub type CredentialMap = std::collections::HashMap<String, SecretValue>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum CallerContext {
    ChatRoom { room_id: String },
    ClaudeCodeSession,
    Daemon { name: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AuditOutcome {
    Resolved,
    Degraded,
    Denied,
    /// The credential could not be produced (upstream or store unavailable).
    Unavailable,
    /// Written *before* a minting call, so a failing audit sink stops it (Gardian#44).
    Attempt,
}
