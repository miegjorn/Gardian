pub mod api_key;
pub mod oidc;

pub use api_key::ApiKeyAuth;
pub use oidc::{OidcAuth, OidcAuthResult, OidcPolicy, REPLAY_RETENTION_SKEW_SECONDS};

use crate::error::Result;
use crate::types::{RootToken, TokenId};
use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};

#[derive(Debug, Clone)]
pub enum CallerIdentity {
    ApiKey(String),
    HumanOidc { token: String },
    WorkloadOidc { jwt: String, issuer: String },
}

#[async_trait]
pub trait AuthBackend: Send + Sync {
    async fn authenticate(&self, identity: &CallerIdentity) -> Result<RootToken>;
    async fn refresh(&self, root_token: &RootToken) -> Result<RootToken>;
}

/// Issue a RootToken with a TTL measured from now.
pub fn make_root_token(scope: &str, ttl_seconds: i64) -> RootToken {
    RootToken {
        id: TokenId::new(),
        value: uuid::Uuid::new_v4().to_string(),
        expires_at: Utc::now() + Duration::seconds(ttl_seconds),
        scope: scope.to_string(),
        subject: None,
    }
}

/// Issue a RootToken with an explicit expiry (used by OIDC to honour
/// `min(oidc_exp, server_max_ttl)`).
pub fn make_root_token_with_expiry(scope: &str, expires_at: DateTime<Utc>) -> RootToken {
    RootToken {
        id: TokenId::new(),
        value: uuid::Uuid::new_v4().to_string(),
        expires_at,
        scope: scope.to_string(),
        subject: None,
    }
}
