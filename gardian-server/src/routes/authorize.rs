//! POST /authorize — OIDC identity → scoped RootToken.
//!
//! Accepts an Authentik-issued OIDC ID token, validates it, derives Gardian
//! scopes from the configured policy, and issues a RootToken. Returns 501 when
//! OIDC is not configured (GARDIAN_OIDC_POLICY_PATH absent or invalid).
//!
//! The issued RootToken is stored in the in-memory store and is usable at
//! POST /tokens (along with GARDIAN_ROOT_TOKEN in the Authorization header).

use crate::routes::root_audit::Request as IssuanceAudit;
use crate::state::AppState;
use axum::{
    extract::{ConnectInfo, State},
    http::StatusCode,
    Json,
};
use gardian_core::auth::CallerIdentity;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

#[derive(Deserialize)]
pub struct AuthorizeRequest {
    /// Authentik OIDC ID token (raw JWT string).
    pub id_token: String,
}

#[derive(Serialize)]
pub struct AuthorizeResponse {
    pub token_id: String,
    pub value: String,
    pub expires_at: String,
    /// Derived Gardian scopes (e.g. `["*"]` or `["workspace:provision"]`).
    pub scopes: Vec<String>,
}

pub async fn post_authorize(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    Json(req): Json<AuthorizeRequest>,
) -> Result<Json<AuthorizeResponse>, StatusCode> {
    let oidc = state.oidc.as_ref().ok_or(StatusCode::NOT_IMPLEMENTED)?;

    let identity = CallerIdentity::HumanOidc {
        token: req.id_token,
    };

    let audit = IssuanceAudit::new("oidc", connect.map(|ConnectInfo(a)| a));

    let result = match oidc.authenticate_detailed(&identity).await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!("OIDC authentication failed: {}", e);
            audit.denied(&state, IssuanceAudit::reason(&e)).await;
            return Err(StatusCode::UNAUTHORIZED);
        }
    };

    let token = result.token;

    // Single use (Gardian#29): the first exchange of a validated ID token wins; every later one
    // is a replay. Fail closed if the store cannot say.
    let retain_until = result.id_token_exp
        + chrono::Duration::seconds(gardian_core::auth::REPLAY_RETENTION_SKEW_SECONDS);
    match state
        .tokens
        .consume_id_token(&result.replay_key, retain_until)
        .await
    {
        Ok(true) => {}
        Ok(false) => {
            tracing::warn!("OIDC ID token replay rejected");
            audit.denied(&state, "replay").await;
            return Err(StatusCode::UNAUTHORIZED);
        }
        Err(e) => {
            tracing::error!("token store error (replay check): {}", e);
            audit.denied(&state, "store_error").await;
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
    }

    // Audit first (links the validated `sub` to `token_id`): no RootToken is stored or returned
    // without a record.
    audit.issued(&state, &token).await?;

    tracing::info!(
        token_id = %token.id.0,
        expires_at = %token.expires_at.to_rfc3339(),
        scopes = %token.scope,
        "issued RootToken via OIDC"
    );

    let scopes: Vec<String> = token
        .scope
        .split(',')
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect();

    if let Err(e) = state.tokens.put_root(&token).await {
        tracing::error!("token store error: {}", e);
        audit.store_failed(&state, &token).await;
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }

    Ok(Json(AuthorizeResponse {
        token_id: token.id.0.clone(),
        value: token.value.clone(),
        expires_at: token.expires_at.to_rfc3339(),
        scopes,
    }))
}

#[cfg(test)]
mod tests {

    use std::sync::Arc;

    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use gardian_core::audit::StdoutAuditWriter;
    use gardian_core::auth::{ApiKeyAuth, OidcAuth, OidcPolicy};
    use gardian_core::backend::EnvFileBackend;
    use gardian_core::chain::Gardian;
    use gardian_core::convention::CapabilityConvention;
    use tempfile::NamedTempFile;
    use tower::ServiceExt;

    use crate::auth_mw::RootAuth;
    use crate::routes::router;
    use crate::state::AppState;

    fn base_state(oidc: Option<Arc<OidcAuth>>) -> (AppState, NamedTempFile) {
        let env_file = NamedTempFile::new().unwrap();

        let auth = Arc::new(ApiKeyAuth::new(vec![]));
        let backend = Arc::new(EnvFileBackend::new(env_file.path().to_path_buf()));
        let convention = CapabilityConvention::from_yaml("capabilities: {}").unwrap();
        let gardian = Arc::new(Gardian::new_embedded(
            auth,
            backend,
            convention,
            "occitan".into(),
            3600,
            300,
        ));

        let state = AppState {
            gardian,
            audit: Arc::new(StdoutAuditWriter),
            tokens: Arc::new(gardian_core::token_store::MemoryTokenStore::new()),
            oidc,
        };
        (state, env_file)
    }

    async fn post_authorize(state: AppState, body: serde_json::Value) -> StatusCode {
        let request = Request::builder()
            .method("POST")
            .uri("/authorize")
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap();
        let auth = RootAuth::from_token(None);
        router(state, auth).oneshot(request).await.unwrap().status()
    }

    #[tokio::test]
    async fn authorize_without_oidc_configured_returns_501() {
        let (state, _env) = base_state(None);
        let status = post_authorize(state, serde_json::json!({ "id_token": "anything" })).await;
        assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
    }

    #[tokio::test]
    async fn authorize_with_malformed_jwt_returns_401() {
        // OidcAuth is wired up but the JWT is malformed → decode_header fails
        // before any JWKS fetch. This test validates the 401 path without
        // requiring a real Authentik instance.
        let policy = OidcPolicy::from_yaml(
            r#"
issuer: "https://auth.example.com/"
audience: "gardian"
jwks_ttl_seconds: 300
rules: []
"#,
        )
        .unwrap();
        let oidc = Arc::new(OidcAuth::new(policy, 3600));
        let (state, _env) = base_state(Some(oidc));

        let status =
            post_authorize(state, serde_json::json!({ "id_token": "not.a.valid.jwt" })).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
}
