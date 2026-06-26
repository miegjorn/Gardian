use std::sync::Arc;
use gardian_core::{
    auth::ApiKeyAuth,
    backend::{EnvFileBackend, OpenBaoBackend, SecretBackend},
    chain::Gardian,
    convention::CapabilityConvention,
    audit::StdoutAuditWriter,
};
use gardian_server::{auth_mw::RootAuth, resolve_port, routes, state::AppState};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt::init();

    let auth = Arc::new(ApiKeyAuth::new(vec![]));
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
    let port = resolve_port(std::env::var("GARDIAN_PORT").ok());
    let listener = tokio::net::TcpListener::bind(format!("0.0.0.0:{}", port)).await?;
    tracing::info!("gardian-server listening on :{}", port);
    axum::serve(listener, app).await?;
    Ok(())
}
