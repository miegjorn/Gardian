mod auth_mw;
mod routes;
mod state;

use std::sync::Arc;
use gardian_core::{
    auth::ApiKeyAuth,
    backend::{EnvFileBackend, OpenBaoBackend, SecretBackend},
    chain::Gardian,
    convention::CapabilityConvention,
    audit::StdoutAuditWriter,
};
use auth_mw::RootAuth;
use state::AppState;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt::init();

    // Load from gardian.toml in production; use env defaults for now
    let auth = Arc::new(ApiKeyAuth::new(vec![]));
    // Prefer OpenBao when BAO_ADDR is set; otherwise fall back to the local .env file.
    let backend: Arc<dyn SecretBackend> = match OpenBaoBackend::from_env() {
        Some(b) => {
            tracing::info!("secret backend: OpenBao at {}", std::env::var("BAO_ADDR").unwrap_or_default());
            Arc::new(b)
        }
        None => {
            tracing::info!("secret backend: EnvFileBackend (.env)");
            Arc::new(EnvFileBackend::new(".env".into()))
        }
    };
    let convention = CapabilityConvention::from_yaml("capabilities: {}")?;
    let gardian = Arc::new(Gardian::new_embedded(
        auth, backend, convention, "org".into(), 3600, 300
    ));
    let audit = Arc::new(StdoutAuditWriter);
    let state = AppState {
        gardian,
        audit,
        root_tokens: Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new())),
        agent_tokens: Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new())),
    };

    let root_auth = RootAuth::from_env();
    let app = routes::router(state, root_auth);
    let port = std::env::var("GARDIAN_PORT")
        .ok()
        .and_then(|p| p.parse::<u16>().ok())
        .unwrap_or(7400);
    let listener = tokio::net::TcpListener::bind(format!("0.0.0.0:{}", port)).await?;
    tracing::info!("gardian-server listening on :{}", port);
    axum::serve(listener, app).await?;
    Ok(())
}
