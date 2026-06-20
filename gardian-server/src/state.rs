use std::collections::HashMap;
use std::sync::Arc;
use gardian_core::chain::Gardian;
use gardian_core::audit::AuditWriter;
use gardian_core::types::{AgentToken, RootToken};
use tokio::sync::RwLock;

#[derive(Clone)]
pub struct AppState {
    pub gardian: Arc<Gardian>,
    pub audit: Arc<dyn AuditWriter>,
    pub root_tokens: Arc<RwLock<HashMap<String, RootToken>>>,
    pub agent_tokens: Arc<RwLock<HashMap<String, AgentToken>>>,
}
