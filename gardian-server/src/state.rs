use gardian_core::audit::AuditWriter;
use gardian_core::auth::OidcAuth;
use gardian_core::chain::Gardian;
use gardian_core::token_store::TokenStore;
use std::sync::Arc;

#[derive(Clone)]
pub struct AppState {
    pub gardian: Arc<Gardian>,
    pub audit: Arc<dyn AuditWriter>,
    /// RootToken / AgentToken store. In-memory by default; OpenBao-backed (persistent,
    /// revocable across restarts) when `GARDIAN_TOKEN_STORE=openbao`.
    pub tokens: Arc<dyn TokenStore>,
    /// OIDC backend — `None` when `GARDIAN_OIDC_POLICY_PATH` is not set or the
    /// policy file is absent. POST /authorize returns 501 in that case.
    pub oidc: Option<Arc<OidcAuth>>,
}
