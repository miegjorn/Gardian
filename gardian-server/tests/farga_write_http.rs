//! `/credentials/resolve` with the shipped convention: the scoped identity resolves only
//! `farga_write` (Gardian#30).

use axum::body::Body;
use axum::http::{Request, StatusCode};
use chrono::{Duration, Utc};
use gardian_core::audit::StdoutAuditWriter;
use gardian_core::auth::ApiKeyAuth;
use gardian_core::backend::EnvFileBackend;
use gardian_core::chain::Gardian;
use gardian_core::convention::CapabilityConvention;
use gardian_core::token_store::{MemoryTokenStore, TokenStore};
use gardian_core::types::{AgentToken, TokenId};
use gardian_server::{auth_mw::RootAuth, routes, state::AppState};
use http_body_util::BodyExt;
use std::io::Write;
use std::sync::Arc;
use tower::ServiceExt;

async fn call(cap: &str) -> (StatusCode, serde_json::Value) {
    let mut f = tempfile::NamedTempFile::new().unwrap();
    writeln!(
        f,
        "OCCITAN_ORG_OCCITAN_FARGA_WRITER_FARGA_API_TOKEN=farga-secret-xyz"
    )
    .unwrap();
    writeln!(f, "OCCITAN_ORG_OCCITAN_FARGA_WRITER_GITHUB_TOKEN=gh-tok").unwrap();
    let convention = CapabilityConvention::from_file(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../conventions/capabilities.yaml"),
    )
    .unwrap();
    let tokens = Arc::new(MemoryTokenStore::new());
    tokens
        .put_agent(
            &AgentToken {
                id: TokenId::new(),
                value: "writer-tok".into(),
                address: "occitan/farga-writer".parse().unwrap(),
                issued_at: Utc::now(),
                expires_at: Utc::now() + Duration::seconds(300),
            },
            None,
        )
        .await
        .unwrap();
    let state = AppState {
        gardian: Arc::new(Gardian::new_embedded(
            Arc::new(ApiKeyAuth::new(vec![])),
            Arc::new(EnvFileBackend::new(f.path().to_path_buf())),
            convention,
            "occitan".into(),
            3600,
            300,
        )),
        audit: Arc::new(StdoutAuditWriter),
        tokens,
        oidc: None,
    };
    let req = Request::builder()
        .method("POST")
        .uri("/credentials/resolve")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({"agent_token":"writer-tok","capability":cap}).to_string(),
        ))
        .unwrap();
    let res = routes::router(state, RootAuth::from_env())
        .oneshot(req)
        .await
        .unwrap();
    let status = res.status();
    let body = res.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&body).unwrap())
}

#[tokio::test]
async fn writer_resolves_farga_write_over_http() {
    let (s, b) = call("farga_write").await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b["status"], "resolved");
    assert_eq!(b["credentials"]["farga_api_token"], "farga-secret-xyz");
}

#[tokio::test]
async fn writer_is_denied_other_capabilities_over_http() {
    // NB: a denial is HTTP 200 with status "degraded" and no credentials; callers MUST check status.
    let (s, b) = call("github_access").await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b["status"], "degraded");
    assert!(b["credentials"].as_object().unwrap().is_empty());
    assert!(!b.to_string().contains("gh-tok"));
}
