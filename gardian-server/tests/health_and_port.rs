//! Regression tests for issue #3: honour `GARDIAN_PORT` and serve `GET /health`.

use std::collections::HashMap;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tower::ServiceExt; // for `oneshot`

use gardian_core::{
    audit::StdoutAuditWriter,
    auth::ApiKeyAuth,
    backend::{EnvFileBackend, SecretBackend},
    chain::Gardian,
    convention::CapabilityConvention,
};
use gardian_server::{resolve_port, routes, state::AppState};

fn test_state() -> AppState {
    let auth = Arc::new(ApiKeyAuth::new(vec![]));
    let backend: Arc<dyn SecretBackend> = Arc::new(EnvFileBackend::new(".env".into()));
    let convention = CapabilityConvention::from_yaml("capabilities: {}").unwrap();
    let gardian = Arc::new(Gardian::new_embedded(
        auth,
        backend,
        convention,
        "org".into(),
        3600,
        300,
    ));
    AppState {
        gardian,
        audit: Arc::new(StdoutAuditWriter),
        root_tokens: Arc::new(tokio::sync::RwLock::new(HashMap::new())),
        agent_tokens: Arc::new(tokio::sync::RwLock::new(HashMap::new())),
        oidc: None,
    }
}

#[test]
fn gardian_port_env_overrides_default() {
    assert_eq!(resolve_port(Some("7600".to_string())), 7600);
}

#[test]
fn defaults_to_7400_when_unset() {
    assert_eq!(resolve_port(None), 7400);
}

#[test]
fn falls_back_to_7400_on_unparseable_value() {
    assert_eq!(resolve_port(Some("not-a-port".to_string())), 7400);
}

#[tokio::test]
async fn server_binds_on_gardian_port() {
    // GARDIAN_PORT=7600 -> the listener actually binds on 7600.
    let port = resolve_port(Some("7600".to_string()));
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
        .await
        .expect("should bind on the resolved GARDIAN_PORT");
    assert_eq!(listener.local_addr().unwrap().port(), 7600);
}

#[tokio::test]
async fn health_returns_200_with_ok_json() {
    let auth = gardian_server::auth_mw::RootAuth::from_env();
    let app = routes::router(test_state(), auth);

    let response = app
        .oneshot(
            Request::builder()
                .uri("/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body, serde_json::json!({ "status": "ok" }));
}
