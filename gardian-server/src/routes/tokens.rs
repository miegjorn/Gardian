use crate::state::AppState;
use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use gardian_core::audit::AdminAuditEntry;
use gardian_core::types::TokenId;
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
pub struct IssueTokenRequest {
    pub root_token: String,
    pub address: String,
}

#[derive(Serialize)]
pub struct AgentTokenResponse {
    pub token_id: String,
    pub value: String,
    pub expires_at: String,
}

pub async fn post_issue_token(
    State(state): State<AppState>,
    Json(req): Json<IssueTokenRequest>,
) -> Result<Json<AgentTokenResponse>, StatusCode> {
    let address = req.address.parse().map_err(|_| StatusCode::BAD_REQUEST)?;

    let root = state
        .tokens
        .get_root(&req.root_token)
        .await
        .map_err(|e| {
            tracing::error!("token store error: {}", e);
            StatusCode::SERVICE_UNAVAILABLE
        })?
        .ok_or(StatusCode::UNAUTHORIZED)?;

    let token = state
        .gardian
        .issue_agent_token(&root, &address)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    state
        .tokens
        .put_agent(&token, Some(&root.id))
        .await
        .map_err(|e| {
            tracing::error!("token store error: {}", e);
            StatusCode::SERVICE_UNAVAILABLE
        })?;

    Ok(Json(AgentTokenResponse {
        token_id: token.id.0,
        value: token.value,
        expires_at: token.expires_at.to_rfc3339(),
    }))
}

/// `DELETE /tokens/:id` — revoke a RootToken or AgentToken before its TTL.
///
/// Gated by the root bearer (`GARDIAN_ROOT_TOKEN`) in the router. Responds `204` when a token was
/// removed, `404` when the id is unknown / already revoked / already expired and purged, and
/// `503` if the store is unreachable (fail closed: the caller must retry, the token may still be
/// live). Every attempt is audited without token values.
pub async fn delete_revoke_token(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> StatusCode {
    let token_id = TokenId(id);
    let result = state.tokens.revoke(&token_id).await;
    let (status, outcome, kind) = match &result {
        Ok(Some(kind)) => (
            StatusCode::NO_CONTENT,
            "revoked",
            Some(format!("{:?}", kind).to_lowercase()),
        ),
        Ok(None) => (StatusCode::NOT_FOUND, "not_found", None),
        Err(e) => {
            tracing::error!("token revoke failed: {}", e);
            (StatusCode::SERVICE_UNAVAILABLE, "store_error", None)
        }
    };
    let entry = AdminAuditEntry {
        timestamp: chrono::Utc::now(),
        action: "token:revoke".into(),
        token_id,
        token_kind: kind,
        outcome: outcome.into(),
    };
    if let Err(e) = state.audit.write_admin(entry).await {
        tracing::warn!("audit write failed: {}", e);
    }
    status
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use chrono::{Duration, Utc};
    use gardian_core::audit::StdoutAuditWriter;
    use gardian_core::auth::ApiKeyAuth;
    use gardian_core::backend::EnvFileBackend;
    use gardian_core::chain::Gardian;
    use gardian_core::convention::CapabilityConvention;
    use gardian_core::token_store::{MemoryTokenStore, TokenStore};
    use gardian_core::types::{AgentToken, RootToken, TokenId};
    use tempfile::NamedTempFile;
    use tower::ServiceExt;

    use crate::auth_mw::RootAuth;
    use crate::routes::router;
    use crate::state::AppState;

    const ROOT: &str = "bearer-root";

    async fn state() -> (AppState, RootToken, AgentToken, NamedTempFile) {
        let env = NamedTempFile::new().unwrap();
        let gardian = Arc::new(Gardian::new_embedded(
            Arc::new(ApiKeyAuth::new(vec![])),
            Arc::new(EnvFileBackend::new(env.path().to_path_buf())),
            CapabilityConvention::from_yaml("capabilities: {}").unwrap(),
            "acme".into(),
            3600,
            300,
        ));
        let tokens = Arc::new(MemoryTokenStore::new());
        let root = RootToken {
            id: TokenId::new(),
            value: "root-val".into(),
            expires_at: Utc::now() + Duration::seconds(300),
            scope: "*".into(),
        };
        let agent = AgentToken {
            id: TokenId::new(),
            value: "agent-val".into(),
            address: "fondament/app-architect".parse().unwrap(),
            issued_at: Utc::now(),
            expires_at: Utc::now() + Duration::seconds(300),
        };
        tokens.put_root(&root).await.unwrap();
        tokens.put_agent(&agent, Some(&root.id)).await.unwrap();
        let state = AppState {
            gardian,
            audit: Arc::new(StdoutAuditWriter),
            tokens,
            oidc: None,
        };
        (state, root, agent, env)
    }

    fn delete(id: &str, bearer: Option<&str>) -> Request<Body> {
        let mut b = Request::builder()
            .method("DELETE")
            .uri(format!("/tokens/{id}"));
        if let Some(t) = bearer {
            b = b.header("authorization", format!("Bearer {t}"));
        }
        b.body(Body::empty()).unwrap()
    }

    fn resolve(token: &str) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri("/credentials/resolve")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({"agent_token": token, "capability": "x"}).to_string(),
            ))
            .unwrap()
    }

    #[tokio::test]
    async fn revoke_requires_root_bearer() {
        let (state, _r, agent, _e) = state().await;
        let app = router(state, RootAuth::from_token(Some(ROOT)));
        for bearer in [None, Some("wrong")] {
            let res = app
                .clone()
                .oneshot(delete(&agent.id.0, bearer))
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        }
        // unauthenticated attempts did not revoke anything
        let res = app.clone().oneshot(resolve(&agent.value)).await.unwrap();
        assert_ne!(res.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn revoked_agent_token_stops_resolving() {
        let (state, _r, agent, _e) = state().await;
        let app = router(state, RootAuth::from_token(Some(ROOT)));
        let res = app.clone().oneshot(resolve(&agent.value)).await.unwrap();
        assert_ne!(
            res.status(),
            StatusCode::UNAUTHORIZED,
            "valid before revoke"
        );

        let res = app
            .clone()
            .oneshot(delete(&agent.id.0, Some(ROOT)))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NO_CONTENT);

        let res = app.clone().oneshot(resolve(&agent.value)).await.unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        // idempotent: second revoke is 404, not an error
        let res = app.oneshot(delete(&agent.id.0, Some(ROOT))).await.unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn revoked_root_token_cannot_mint_agent_tokens() {
        let (state, root, _a, _e) = state().await;
        let app = router(state, RootAuth::from_token(Some(ROOT)));
        let issue = || {
            Request::builder()
                .method("POST")
                .uri("/tokens")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {ROOT}"))
                .body(Body::from(
                    serde_json::json!({"root_token": root.value, "address": "fondament/app-architect"})
                        .to_string(),
                ))
                .unwrap()
        };
        assert_eq!(
            app.clone().oneshot(issue()).await.unwrap().status(),
            StatusCode::OK
        );
        let res = app
            .clone()
            .oneshot(delete(&root.id.0, Some(ROOT)))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            app.oneshot(issue()).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
    }
}
