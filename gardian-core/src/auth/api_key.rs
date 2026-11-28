use crate::auth::{make_root_token, AuthBackend, CallerIdentity};
use crate::error::{GardianError, Result};
use crate::types::RootToken;
use async_trait::async_trait;
use std::collections::HashMap;

pub struct ApiKeyAuth {
    valid_keys: HashMap<String, String>,
}

impl ApiKeyAuth {
    pub fn new(keys: Vec<(String, String)>) -> Self {
        Self {
            valid_keys: keys.into_iter().collect(),
        }
    }
}

#[async_trait]
impl AuthBackend for ApiKeyAuth {
    async fn authenticate(&self, identity: &CallerIdentity) -> Result<RootToken> {
        match identity {
            CallerIdentity::ApiKey(key) => {
                let scope = self
                    .valid_keys
                    .get(key)
                    .ok_or_else(|| GardianError::AuthFailed("invalid API key".into()))?;
                Ok(make_root_token(scope, 3600))
            }
            _ => Err(GardianError::AuthFailed(
                "ApiKeyAuth only accepts ApiKey identity".into(),
            )),
        }
    }

    async fn refresh(&self, root_token: &RootToken) -> Result<RootToken> {
        Ok(make_root_token(&root_token.scope, 3600))
    }
}
