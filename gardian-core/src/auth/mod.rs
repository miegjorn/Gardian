pub mod api_key;

pub use api_key::ApiKeyAuth;

use async_trait::async_trait;
use crate::error::Result;
use crate::types::{RootToken, TokenId};
use chrono::{Duration, Utc};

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

pub fn make_root_token(scope: &str, ttl_seconds: i64) -> RootToken {
    RootToken {
        id: TokenId::new(),
        value: uuid::Uuid::new_v4().to_string(),
        expires_at: Utc::now() + Duration::seconds(ttl_seconds),
        scope: scope.to_string(),
    }
}
