mod routes;
mod state;

use std::sync::Arc;
use gardian_core::{
    auth::ApiKeyAuth,
    backend::EnvFileBackend,
    chain::Gardian,
    convention::CapabilityConvention,
    audit::StdoutAuditWriter,
};
use state::AppState;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt::init();

    // Load from gardian.toml in production; use env defaults for now
    let auth = Arc::new(ApiKeyAuth::new(vec![]));
    let backend = Arc::new(EnvFileBackend::new(".env".into()));
    let convention = CapabilityConvention::from_yaml("capabilities: {}")?;
    let gardian = Arc::new(Gardian::new_embedded(
        auth, backend, convention, "org".into(), 3600, 300
    ));
    let audit = Arc::new(StdoutAuditWriter);
    let state = AppState { gardian, audit };

    let app = routes::router(state);
    let listener = tokio::net::TcpListener::bind("0.0.0.0:7400").await?;
    tracing::info!("gardian-server listening on :7400");
    axum::serve(listener, app).await?;
    Ok(())
}
