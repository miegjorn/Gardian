use gardian_core::audit::AuditWriter;
use gardian_core::auth::OidcAuth;
use gardian_core::chain::Gardian;
use gardian_core::types::{AgentToken, RootToken};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;

#[derive(Clone)]
pub struct AppState {
    pub gardian: Arc<Gardian>,
    pub audit: Arc<dyn AuditWriter>,
    pub root_tokens: Arc<RwLock<HashMap<String, RootToken>>>,
    pub agent_tokens: Arc<RwLock<HashMap<String, AgentToken>>>,
    /// OIDC backend — `None` when `GARDIAN_OIDC_POLICY_PATH` is not set or the
    /// policy file is absent. POST /authorize returns 501 in that case.
    pub oidc: Option<Arc<OidcAuth>>,
}
