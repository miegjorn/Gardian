use std::sync::Arc;
use gardian_core::chain::Gardian;
use gardian_core::audit::AuditWriter;

#[derive(Clone)]
pub struct AppState {
    pub gardian: Arc<Gardian>,
    pub audit: Arc<dyn AuditWriter>,
}
