use std::sync::Arc;
use gardian_core::{
    auth::{ApiKeyAuth, OidcAuth, OidcPolicy},
    backend::{EnvFileBackend, OpenBaoBackend, SecretBackend},
    chain::Gardian,
    convention::CapabilityConvention,
    audit::StdoutAuditWriter,
};
use gardian_server::{auth_mw::RootAuth, resolve_port, routes, state::AppState};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt::init();

    // Org from env (default: "occitan")
    let org = std::env::var("GARDIAN_ORG").unwrap_or_else(|_| "occitan".into());

    // API key auth — warn if unset (server starts unauthenticated)
    let api_keys: Vec<(String, String)> = std::env::var("GARDIAN_API_KEY")
        .ok()
        .map(|k| vec![(k, org.clone())])
        .unwrap_or_else(|| {
            tracing::warn!("GARDIAN_API_KEY not set — POST /auth will return 401 for all requests");
            vec![]
        });
    let auth = Arc::new(ApiKeyAuth::new(api_keys));

    // Secret backend — OpenBao if BAO_ADDR is set, otherwise env file
    let backend: Arc<dyn SecretBackend> = match OpenBaoBackend::from_env() {
        Some(b) => {
            tracing::info!(
                addr = %std::env::var("BAO_ADDR").unwrap_or_default(),
                "secret backend: OpenBao"
            );
            Arc::new(b)
        }
        None => {
            tracing::info!("secret backend: EnvFileBackend (.env)");
            Arc::new(EnvFileBackend::new(".env".into()))
        }
    };

    // Capability conventions
    let caps_path = std::env::var("GARDIAN_CAPABILITIES_PATH")
        .unwrap_or_else(|_| "conventions/capabilities.yaml".into());
    let convention = if std::path::Path::new(&caps_path).exists() {
        match CapabilityConvention::from_file(std::path::Path::new(&caps_path)) {
            Ok(c) => {
                tracing::info!(path = %caps_path, "loaded capability conventions");
                c
            }
            Err(e) => {
                tracing::warn!(
                    path = %caps_path,
                    error = %e,
                    "capabilities parse failed — using empty convention"
                );
                CapabilityConvention::from_yaml("capabilities: {}")?
            }
        }
    } else {
        tracing::warn!(
            path = %caps_path,
            "capabilities file not found — all capability checks return degraded. \
             Set GARDIAN_CAPABILITIES_PATH or place conventions/capabilities.yaml in the working directory."
        );
        CapabilityConvention::from_yaml("capabilities: {}")?
    };

    // OIDC backend — optional; POST /authorize returns 501 when not configured.
    // Set GARDIAN_OIDC_POLICY_PATH (default: conventions/oidc-policy.yaml).
    let oidc_path = std::env::var("GARDIAN_OIDC_POLICY_PATH")
        .unwrap_or_else(|_| "conventions/oidc-policy.yaml".into());
    let oidc: Option<Arc<OidcAuth>> = if std::path::Path::new(&oidc_path).exists() {
        match OidcPolicy::from_file(std::path::Path::new(&oidc_path)) {
            Ok(policy) => {
                tracing::info!(
                    issuer = %policy.issuer,
                    audience = %policy.audience,
                    "OIDC enabled — POST /authorize active"
                );
                Some(Arc::new(OidcAuth::new(policy, 3600)))
            }
            Err(e) => {
                tracing::warn!(
                    path = %oidc_path,
                    error = %e,
                    "OIDC policy parse failed — POST /authorize disabled"
                );
                None
            }
        }
    } else {
        tracing::info!(
            path = %oidc_path,
            "OIDC policy not found — POST /authorize disabled"
        );
        None
    };

    let gardian = Arc::new(Gardian::new_embedded(
        auth, backend, convention, org, 3600, 300,
    ));
    let audit = Arc::new(StdoutAuditWriter);
    let state = AppState {
        gardian,
        audit,
        root_tokens: Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new())),
        agent_tokens: Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new())),
        oidc,
    };

    let root_auth = RootAuth::from_env();
    let app = routes::router(state, root_auth);
    let port = resolve_port(std::env::var("GARDIAN_PORT").ok());
    let listener = tokio::net::TcpListener::bind(format!("0.0.0.0:{}", port)).await?;
    tracing::info!(port = port, "gardian-server listening");
    axum::serve(listener, app).await?;
    Ok(())
}
