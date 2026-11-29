use gardian_core::{
    audit::StdoutAuditWriter,
    auth::{ApiKeyAuth, OidcAuth},
    backend::{EnvFileBackend, OpenBaoBackend, SecretBackend},
    chain::Gardian,
    token_store::{MemoryTokenStore, OpenBaoTokenStore, TokenStore},
};
use gardian_server::{auth_mw::RootAuth, config, resolve_port, routes, state::AppState};
use std::sync::Arc;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt::init();

    // `gardian-server --check-config`: verify the runtime files exist and parse, then exit.
    // Used by CI against the built image so a missing file can never ship again (Gardian#36).
    if std::env::args().any(|a| a == "--check-config") {
        match config::check(
            std::env::var("GARDIAN_CAPABILITIES_PATH").ok().as_deref(),
            std::env::var("GARDIAN_OIDC_POLICY_PATH").ok().as_deref(),
            std::env::var("GARDIAN_GITHUB_API_URL").ok().as_deref(),
            std::env::var("GARDIAN_GITHUB_API_ALLOW_HTTP_LOOPBACK")
                .ok()
                .as_deref(),
        ) {
            Ok(summary) => {
                println!("{summary}");
                return Ok(());
            }
            Err(e) => {
                eprintln!("config check FAILED: {e:#}");
                std::process::exit(1);
            }
        }
    }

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

    // Capability conventions and OIDC policy. A path that was explicitly configured must load
    // (Gardian#36); see `gardian_server::config`.
    let convention =
        config::load_convention(std::env::var("GARDIAN_CAPABILITIES_PATH").ok().as_deref())?;
    let oidc: Option<Arc<OidcAuth>> = config::load_oidc(
        std::env::var("GARDIAN_OIDC_POLICY_PATH").ok().as_deref(),
    )?
    .map(|policy| {
        tracing::info!("OIDC enabled; POST /authorize active");
        Arc::new(OidcAuth::new(policy, 3600))
    });

    let mut gardian = Gardian::new_embedded(auth, backend, convention, org, 3600, 300);
    // GitHub App token minting talks to api.github.com unless overridden (GitHub Enterprise).
    let allow_http_loopback = std::env::var("GARDIAN_GITHUB_API_ALLOW_HTTP_LOOPBACK").ok();
    if let Some(base) = config::load_github_api_base(
        std::env::var("GARDIAN_GITHUB_API_URL").ok().as_deref(),
        allow_http_loopback.as_deref(),
    )? {
        // log the host only: never the full URL
        let host = gardian_core::github_app::api_base_host(&base).unwrap_or_default();
        tracing::info!(host = %host, "GitHub API base overridden");
        // already validated by `load_github_api_base`; `try_with_github_api_base` re-checks
        gardian = gardian
            .try_with_github_api_base(&base, allow_http_loopback.as_deref() == Some("1"))
            .map_err(|e| anyhow::anyhow!("GARDIAN_GITHUB_API_URL: {e}"))?;
    }
    let gardian = Arc::new(gardian);
    let audit = Arc::new(StdoutAuditWriter);

    // Token store — GARDIAN_TOKEN_STORE=openbao persists tokens in OpenBao KV (restart-safe,
    // revocable); anything else (default) keeps them in memory. Fail closed at startup if the
    // OpenBao store is requested but unusable.
    let tokens: Arc<dyn TokenStore> = match std::env::var("GARDIAN_TOKEN_STORE").as_deref() {
        Ok("openbao") => {
            let store = OpenBaoTokenStore::from_env()
                .ok_or_else(|| anyhow::anyhow!("GARDIAN_TOKEN_STORE=openbao requires BAO_ADDR"))?;
            store
                .health_check()
                .await
                .map_err(|e| anyhow::anyhow!("token store (OpenBao) unusable: {}", e))?;
            tracing::info!("token store: OpenBao (persistent, revocable)");
            Arc::new(store)
        }
        _ => {
            tracing::warn!(
                "token store: in-memory; tokens are lost on restart (set GARDIAN_TOKEN_STORE=openbao)"
            );
            Arc::new(MemoryTokenStore::new())
        }
    };
    {
        let tokens = tokens.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(600));
            loop {
                tick.tick().await;
                match tokens.purge_expired().await {
                    Ok(n) if n > 0 => tracing::info!(purged = n, "purged expired tokens"),
                    Ok(_) => {}
                    Err(e) => tracing::warn!("token purge failed: {}", e),
                }
            }
        });
    }
    let state = AppState {
        gardian,
        audit,
        tokens,
        oidc,
    };

    let root_auth = RootAuth::from_env();
    let app = routes::router(state, root_auth);
    let port = resolve_port(std::env::var("GARDIAN_PORT").ok());
    let listener = tokio::net::TcpListener::bind(format!("0.0.0.0:{}", port)).await?;
    tracing::info!(port = port, "gardian-server listening");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .await?;
    Ok(())
}
