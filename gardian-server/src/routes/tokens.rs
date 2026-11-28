use crate::state::AppState;
use axum::{
    extract::{ConnectInfo, Path, State},
    http::StatusCode,
    Json,
};
use gardian_core::audit::AdminAuditEntry;
use gardian_core::token_store::RevokeOutcome;
use gardian_core::types::TokenId;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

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
        .map_err(|e| match e {
            gardian_core::error::GardianError::AuthFailed(_) => StatusCode::UNAUTHORIZED,
            e => {
                tracing::error!("token store error: {}", e);
                StatusCode::SERVICE_UNAVAILABLE
            }
        })?;

    Ok(Json(AgentTokenResponse {
        token_id: token.id.0,
        value: token.value,
        expires_at: token.expires_at.to_rfc3339(),
    }))
}

/// `DELETE /tokens/:id` — revoke a RootToken or AgentToken before its TTL.
///
/// Gated by the root bearer (`GARDIAN_ROOT_TOKEN`) in the router. `:id` must be a UUID (`400`
/// otherwise; nothing else ever reaches the store). Revoking a RootToken also revokes every
/// AgentToken it minted.
///
/// Responses: `204` revoked; `404` unknown id, or a stale index whose token was already gone;
/// `500` if the audit trail cannot be written (nothing is revoked); `503` if the store is
/// unreachable (fail closed: the token may still be live, retry).
///
/// Audit: an `attempt` entry is written *before* acting (no audit, no revocation), then a result
/// entry. Both carry a request id and the peer address; neither contains token values.
pub async fn delete_revoke_token(
    State(state): State<AppState>,
    connect: Option<ConnectInfo<SocketAddr>>,
    Path(id): Path<String>,
) -> StatusCode {
    if uuid::Uuid::parse_str(&id).is_err() {
        return StatusCode::BAD_REQUEST;
    }
    let token_id = TokenId(id);
    let request_id = uuid::Uuid::new_v4().to_string();
    let source_ip = connect.map(|ConnectInfo(a)| a.ip().to_string());
    let entry = |outcome: &str, kind: Option<String>, cascaded: Option<usize>| AdminAuditEntry {
        timestamp: chrono::Utc::now(),
        action: "token:revoke".into(),
        token_id: Some(token_id.clone()),
        token_kind: kind,
        outcome: outcome.into(),
        actor: "root-bearer".into(),
        request_id: request_id.clone(),
        source_ip: source_ip.clone(),
        cascaded,
        subject: None,
        scopes: None,
        expires_at: None,
        auth_method: None,
        reason: None,
    };

    if let Err(e) = state.audit.write_admin(entry("attempt", None, None)).await {
        tracing::error!("audit write failed; refusing to revoke: {}", e);
        return StatusCode::INTERNAL_SERVER_ERROR;
    }

    let (status, e) = match state.tokens.revoke(&token_id).await {
        Ok(RevokeOutcome::Revoked { kind, cascaded }) => (
            StatusCode::NO_CONTENT,
            entry(
                "revoked",
                Some(format!("{:?}", kind).to_lowercase()),
                Some(cascaded),
            ),
        ),
        Ok(RevokeOutcome::StaleIndex) => (StatusCode::NOT_FOUND, entry("stale_index", None, None)),
        Ok(RevokeOutcome::NotFound) => (StatusCode::NOT_FOUND, entry("not_found", None, None)),
        Err(err) => {
            tracing::error!("token revoke failed: {}", err);
            (
                StatusCode::SERVICE_UNAVAILABLE,
                entry("store_error", None, None),
            )
        }
    };
    // The revoke already happened; a failure here is loud but cannot be rolled back.
    if let Err(err) = state.audit.write_admin(e).await {
        tracing::error!("audit result write failed after revoke: {}", err);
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
            subject: None,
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

    #[tokio::test]
    async fn non_uuid_ids_are_rejected_with_400() {
        let (state, _r, _a, _e) = state().await;
        let app = router(state, RootAuth::from_token(Some(ROOT)));
        for bad in [
            "not-a-uuid",
            "..%2Fby-value",
            "a%2Fb",
            "x%3Fy%3D1",
            "x%23f",
            "%2E%2E",
        ] {
            let res = app.clone().oneshot(delete(bad, Some(ROOT))).await.unwrap();
            assert_eq!(res.status(), StatusCode::BAD_REQUEST, "{bad}");
        }
    }

    #[tokio::test]
    async fn revoking_root_cascades_to_agent_tokens() {
        let (state, root, agent, _e) = state().await;
        let app = router(state, RootAuth::from_token(Some(ROOT)));
        let res = app
            .clone()
            .oneshot(delete(&root.id.0, Some(ROOT)))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NO_CONTENT);
        let res = app.oneshot(resolve(&agent.value)).await.unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }

    /// Captures audit entries; optionally fails every write.
    struct CapturingAudit {
        entries: std::sync::Mutex<Vec<String>>,
        fail: bool,
    }

    #[async_trait::async_trait]
    impl gardian_core::audit::AuditWriter for CapturingAudit {
        async fn write(
            &self,
            _e: gardian_core::audit::AuditEntry,
        ) -> gardian_core::error::Result<()> {
            Ok(())
        }
        async fn write_admin(
            &self,
            e: gardian_core::audit::AdminAuditEntry,
        ) -> gardian_core::error::Result<()> {
            if self.fail {
                return Err(gardian_core::error::GardianError::Io("disk full".into()));
            }
            self.entries
                .lock()
                .unwrap()
                .push(serde_json::to_string(&e).unwrap());
            Ok(())
        }
    }

    #[tokio::test]
    async fn revoke_is_audited_before_and_after_without_token_values() {
        let (mut state, root, agent, _e) = state().await;
        let audit = Arc::new(CapturingAudit {
            entries: Default::default(),
            fail: false,
        });
        state.audit = audit.clone();
        let app = router(state, RootAuth::from_token(Some(ROOT)));
        let res = app.oneshot(delete(&agent.id.0, Some(ROOT))).await.unwrap();
        assert_eq!(res.status(), StatusCode::NO_CONTENT);
        let e = audit.entries.lock().unwrap().clone();
        assert_eq!(e.len(), 2);
        assert!(e[0].contains("\"outcome\":\"attempt\""));
        assert!(e[1].contains("\"outcome\":\"revoked\""));
        assert!(e[1].contains("\"actor\":\"root-bearer\""));
        let rid = |s: &str| {
            serde_json::from_str::<serde_json::Value>(s).unwrap()["request_id"].to_string()
        };
        assert_eq!(
            rid(&e[0]),
            rid(&e[1]),
            "attempt and result share a request id"
        );
        for line in &e {
            assert!(!line.contains(&agent.value) && !line.contains(&root.value));
        }
    }

    #[tokio::test]
    async fn if_audit_cannot_be_written_nothing_is_revoked() {
        let (mut state, _r, agent, _e) = state().await;
        state.audit = Arc::new(CapturingAudit {
            entries: Default::default(),
            fail: true,
        });
        let app = router(state, RootAuth::from_token(Some(ROOT)));
        let res = app
            .clone()
            .oneshot(delete(&agent.id.0, Some(ROOT)))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let res = app.oneshot(resolve(&agent.value)).await.unwrap();
        assert_ne!(
            res.status(),
            StatusCode::UNAUTHORIZED,
            "token must still be live"
        );
    }
}
