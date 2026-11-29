use crate::address::CompositionAddress;
use crate::audit::MintedAudit;
use crate::auth::{AuthBackend, CallerIdentity};
use crate::backend::SecretBackend;
use crate::convention::{
    CapabilityConvention, CapabilityDef, CapabilityKind, CredentialResult, DegradationReason,
    DisabledCapability,
};
use crate::error::{GardianError, Result};
use crate::github_app::{GithubAppMinter, MintError, MintRequest};
use crate::types::{AgentToken, CredentialMap, RootToken, SecretPath, SecretValue, TokenId};
use chrono::{Duration, Utc};
use std::sync::Arc;

/// At most this many GitHub App tokens are minted at once; others wait briefly, then get a 503.
const MAX_CONCURRENT_MINTS: usize = 4;

pub struct Gardian {
    auth: Arc<dyn AuthBackend>,
    backend: Arc<dyn SecretBackend>,
    convention: CapabilityConvention,
    org: String,
    ttl_seconds: i64,
    refresh_at_remaining: i64,
    github: GithubAppMinter,
    /// Bounds concurrent GitHub mints (a cheap guard until real rate limiting, Gardian#41).
    mint_permits: Arc<tokio::sync::Semaphore>,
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
            github: GithubAppMinter::default(),
            mint_permits: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_MINTS)),
        }
    }

    /// Point the GitHub App minter at another API base URL (GitHub Enterprise, or a mock in tests).
    ///
    /// The base is validated: https only, and plain http to loopback only when
    /// `allow_loopback_http` is set (tests). Returns the reason if it is refused.
    pub fn try_with_github_api_base(
        mut self,
        base: &str,
        allow_loopback_http: bool,
    ) -> std::result::Result<Self, &'static str> {
        self.github = GithubAppMinter::try_new(base, allow_loopback_http)?;
        Ok(self)
    }

    /// `true` if resolving `capability` for `address` would mint a token (the capability is a
    /// minting one and the address is permitted). The server writes an audit *attempt* before
    /// such a resolve, so a failing audit sink stops it before GitHub is contacted.
    pub fn would_mint(&self, address: &CompositionAddress, capability: &str) -> bool {
        self.convention
            .get(capability)
            .is_some_and(|d| d.kind == CapabilityKind::GithubAppToken)
            && self
                .convention
                .is_permitted(&address.policy_key(), capability)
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

        if cap_def.kind == CapabilityKind::GithubAppToken {
            return self
                .mint_github_app_token(capability, cap_def, &prefix)
                .await;
        }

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

    /// `kind: github_app_token`: read the App credentials from the capability's shared path and
    /// mint a token limited to the configured repositories and permissions. The caller was already
    /// authorised by the default-deny policy check in `resolve_credentials`.
    async fn mint_github_app_token(
        &self,
        capability: &str,
        def: &CapabilityDef,
        prefix: &str,
    ) -> CredentialResult {
        let degraded = |reason| {
            CredentialResult::Degraded(vec![DisabledCapability {
                capability: capability.to_string(),
                reason,
                affected_tools: vec![],
            }])
        };
        let Some(spec) = def.github.as_ref() else {
            return CredentialResult::Unavailable(GardianError::Config(
                "github_app_token capability without `github` section".into(),
            ));
        };

        // Bounded concurrency: wait a few seconds for a slot, then fail closed. Taken BEFORE the
        // secrets are read, so the App key is not held in memory while waiting.
        let _permit = match tokio::time::timeout(
            std::time::Duration::from_secs(5),
            self.mint_permits.clone().acquire_owned(),
        )
        .await
        {
            Ok(Ok(p)) => p,
            _ => {
                return CredentialResult::Unavailable(GardianError::BackendUnavailable(
                    "too many concurrent token mints".to_string(),
                ))
            }
        };
        let mut values = Vec::with_capacity(3);
        let mut secret_paths = Vec::with_capacity(3);
        for name in [
            &spec.app_id_secret,
            &spec.installation_id_secret,
            &spec.private_key_secret,
        ] {
            let path = format!("{}/{}", prefix, name);
            secret_paths.push(path.clone());
            match self.backend.get(&SecretPath(path)).await {
                Ok(SecretValue(v)) => values.push(v),
                Err(GardianError::SecretNotFound(_)) => {
                    return degraded(DegradationReason::SecretNotFound)
                }
                Err(e) => return CredentialResult::Unavailable(e),
            }
        }
        let (app_id, installation_id, private_key) =
            (values[0].trim(), values[1].trim(), values[2].as_str());

        let minted = self
            .github
            .mint(&MintRequest {
                app_id,
                installation_id,
                private_key_pem: private_key,
                repositories: &spec.repositories,
                permissions: &spec.permissions,
            })
            .await;
        match minted {
            Ok(t) => {
                let mut credentials = CredentialMap::new();
                credentials.insert("github_token".to_string(), SecretValue(t.token));
                CredentialResult::Minted {
                    credentials,
                    expires_at: t.expires_at,
                    audit: MintedAudit {
                        provider: "github_app".into(),
                        app_id: app_id.to_string(),
                        installation_id: installation_id.to_string(),
                        repositories: spec.repositories.clone(),
                        permissions: spec.permissions.clone(),
                        secret_paths,
                    },
                }
            }
            Err(MintError::Rejected(why)) => degraded(DegradationReason::UpstreamRejected(why)),
            Err(e) => CredentialResult::Unavailable(GardianError::BackendUnavailable(
                e.reason().to_string(),
            )),
        }
    }

    pub fn needs_refresh(&self, token: &AgentToken) -> bool {
        token.seconds_remaining() <= self.refresh_at_remaining
    }
}
