use crate::address::CompositionAddress;
use crate::auth::{AuthBackend, CallerIdentity};
use crate::backend::SecretBackend;
use crate::convention::{
    CapabilityConvention, CredentialResult, DegradationReason, DisabledCapability,
};
use crate::error::Result;
use crate::types::{AgentToken, CredentialMap, RootToken, SecretPath, TokenId};
use chrono::{Duration, Utc};
use std::sync::Arc;

pub struct Gardian {
    auth: Arc<dyn AuthBackend>,
    backend: Arc<dyn SecretBackend>,
    convention: CapabilityConvention,
    org: String,
    ttl_seconds: i64,
    refresh_at_remaining: i64,
}

impl Gardian {
    pub fn new_embedded(
        auth: Arc<dyn AuthBackend>,
        backend: Arc<dyn SecretBackend>,
        convention: CapabilityConvention,
        org: String,
        ttl_seconds: i64,
        refresh_at_remaining: i64,
    ) -> Self {
        Self {
            auth,
            backend,
            convention,
            org,
            ttl_seconds,
            refresh_at_remaining,
        }
    }

    pub async fn authenticate(&self, identity: CallerIdentity) -> Result<RootToken> {
        self.auth.authenticate(&identity).await
    }

    pub async fn issue_agent_token(
        &self,
        _root: &RootToken,
        address: &CompositionAddress,
    ) -> Result<AgentToken> {
        Ok(AgentToken {
            id: TokenId::new(),
            value: uuid::Uuid::new_v4().to_string(),
            address: address.clone(),
            issued_at: Utc::now(),
            expires_at: Utc::now() + Duration::seconds(self.ttl_seconds),
        })
    }

    pub async fn resolve_credentials(
        &self,
        token: &AgentToken,
        capability: &str,
    ) -> CredentialResult {
        // Per-address policy first: a restricted identity gets "scope exceeded" for anything else,
        // whether or not that capability exists or its secrets are present under its path.
        if !self
            .convention
            .is_permitted(&token.address.policy_key(), capability)
        {
            return CredentialResult::Degraded(vec![DisabledCapability {
                capability: capability.to_string(),
                reason: DegradationReason::ScopeExceeded,
                affected_tools: vec![],
            }]);
        }

        let cap_def = match self.convention.get(capability) {
            Some(c) => c,
            None => {
                return CredentialResult::Degraded(vec![DisabledCapability {
                    capability: capability.to_string(),
                    reason: DegradationReason::SecretNotFound,
                    affected_tools: vec![],
                }])
            }
        };

        // Scope check: project-scoped capability needs a project in the address
        if cap_def.scope == "project" {
            let has_project = matches!(&token.address,
                CompositionAddress::Composed { project, .. } if !project.is_empty()
            );
            if !has_project {
                return CredentialResult::Degraded(vec![DisabledCapability {
                    capability: capability.to_string(),
                    reason: DegradationReason::ScopeExceeded,
                    affected_tools: vec![],
                }]);
            }
        }

        // Shared-path capabilities read org-wide secrets; the policy check above is what keeps
        // other identities out (they are default-deny).
        let prefix = match &cap_def.secrets_path {
            Some(shared) => shared.replace("{org}", &self.org),
            None => token.address.scope_prefix(&self.org),
        };
        let mut map = CredentialMap::new();

        for secret_key in &cap_def.secrets {
            let path = SecretPath(format!("{}/{}", prefix, secret_key));
            match self.backend.get(&path).await {
                Ok(val) => {
                    map.insert(secret_key.clone(), val);
                }
                Err(_) => {
                    return CredentialResult::Degraded(vec![DisabledCapability {
                        capability: capability.to_string(),
                        reason: DegradationReason::SecretNotFound,
                        affected_tools: vec![],
                    }]);
                }
            }
        }

        CredentialResult::Resolved(map)
    }

    pub fn needs_refresh(&self, token: &AgentToken) -> bool {
        token.seconds_remaining() <= self.refresh_at_remaining
    }
}
