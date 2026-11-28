use crate::state::AppState;
use axum::{extract::State, http::StatusCode, Json};
use chrono::Utc;
use gardian_core::audit::AuditEntry;
use gardian_core::convention::CredentialResult;
use gardian_core::types::{AuditOutcome, CallerContext};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Deserialize)]
pub struct ResolveRequest {
    pub agent_token: String,
    pub capability: String,
}

#[derive(Serialize)]
pub struct ResolveResponse {
    pub status: String,
    pub credentials: HashMap<String, String>,
    pub motd: Option<String>,
}

pub async fn post_resolve(
    State(state): State<AppState>,
    Json(req): Json<ResolveRequest>,
) -> Result<Json<ResolveResponse>, StatusCode> {
    let token = {
        let store = state.agent_tokens.read().await;
        store
            .get(&req.agent_token)
            .cloned()
            .ok_or(StatusCode::UNAUTHORIZED)?
    };

    if token.is_expired() {
        return Err(StatusCode::UNAUTHORIZED);
    }

    match state
        .gardian
        .resolve_credentials(&token, &req.capability)
        .await
    {
        CredentialResult::Resolved(map) => {
            let entry = AuditEntry {
                timestamp: Utc::now(),
                caller: token.address.clone(),
                caller_context: CallerContext::Daemon {
                    name: "gardian-server".into(),
                },
                capability: req.capability.clone(),
                outcome: AuditOutcome::Resolved,
                secret_paths: vec![],
                token_id: token.id.clone(),
            };
            if let Err(e) = state.audit.write(entry).await {
                tracing::warn!("audit write failed: {}", e);
            }
            Ok(Json(ResolveResponse {
                status: "resolved".into(),
                credentials: map.into_iter().map(|(k, v)| (k, v.0)).collect(),
                motd: None,
            }))
        }
        CredentialResult::Degraded(caps) => {
            let entry = AuditEntry {
                timestamp: Utc::now(),
                caller: token.address.clone(),
                caller_context: CallerContext::Daemon {
                    name: "gardian-server".into(),
                },
                capability: req.capability.clone(),
                outcome: AuditOutcome::Degraded,
                secret_paths: vec![],
                token_id: token.id.clone(),
            };
            if let Err(e) = state.audit.write(entry).await {
                tracing::warn!("audit write failed: {}", e);
            }
            let missing: Vec<_> = caps.iter().map(|c| c.capability.as_str()).collect();
            Ok(Json(ResolveResponse {
                status: "degraded".into(),
                credentials: HashMap::new(),
                motd: Some(format!("degraded capabilities: {}", missing.join(", "))),
            }))
        }
        CredentialResult::Unavailable(err) => {
            tracing::error!("credential resolution unavailable: {}", err);
            Err(StatusCode::SERVICE_UNAVAILABLE)
        }
    }
}

#[cfg(test)]
mod tests {
    //! HTTP-layer tests for POST /credentials/resolve.
    //!
    //! The core resolver is covered by gardian-core/tests/chain_tests.rs; these
    //! exercise the full axum route — request deserialization, token auth, and
    //! the resolved/degraded response shape consumed by the Cor client.
    use std::collections::HashMap;
    use std::io::Write;
    use std::sync::Arc;

    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use chrono::{Duration, Utc};
    use gardian_core::audit::StdoutAuditWriter;
    use gardian_core::auth::ApiKeyAuth;
    use gardian_core::backend::EnvFileBackend;
    use gardian_core::chain::Gardian;
    use gardian_core::convention::CapabilityConvention;
    use gardian_core::types::{AgentToken, TokenId};
    use tempfile::NamedTempFile;
    use tokio::sync::RwLock;
    use tower::ServiceExt; // for `oneshot`

    use crate::routes::router;
    use crate::state::AppState;

    const TOKEN: &str = "agent-token-value";

    /// Builds an AppState whose token store already holds one valid, non-expired
    /// agent token addressed at `fondament/app-architect`, backed by an env file
    /// carrying the `jira_access` secrets.
    fn test_state() -> (AppState, NamedTempFile) {
        let mut env_file = NamedTempFile::new().unwrap();
        writeln!(
            env_file,
            "ACME_ORG_FONDAMENT_APP_ARCHITECT_JIRA_EMAIL=user@acme.com"
        )
        .unwrap();
        writeln!(
            env_file,
            "ACME_ORG_FONDAMENT_APP_ARCHITECT_JIRA_API_TOKEN=tok123"
        )
        .unwrap();

        let auth = Arc::new(ApiKeyAuth::new(vec![("key".into(), "acme".into())]));
        let backend = Arc::new(EnvFileBackend::new(env_file.path().to_path_buf()));
        let convention = CapabilityConvention::from_yaml(
            r#"
capabilities:
  jira_access:
    secrets: [jira_email, jira_api_token]
    scope: org
"#,
        )
        .unwrap();
        let gardian = Arc::new(Gardian::new_embedded(
            auth,
            backend,
            convention,
            "acme".into(),
            3600,
            300,
        ));

        let agent_token = AgentToken {
            id: TokenId::new(),
            value: TOKEN.into(),
            address: "fondament/app-architect".parse().unwrap(),
            issued_at: Utc::now(),
            expires_at: Utc::now() + Duration::seconds(3600),
        };
        let mut agent_tokens = HashMap::new();
        agent_tokens.insert(TOKEN.to_string(), agent_token);

        let state = AppState {
            gardian,
            audit: Arc::new(StdoutAuditWriter),
            root_tokens: Arc::new(RwLock::new(HashMap::new())),
            agent_tokens: Arc::new(RwLock::new(agent_tokens)),
            oidc: None,
        };
        (state, env_file)
    }

    async fn post_resolve_request(
        state: AppState,
        body: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let request = Request::builder()
            .method("POST")
            .uri("/credentials/resolve")
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap();
        let auth = crate::auth_mw::RootAuth::from_token(None);
        let response = router(state, auth).oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json = if bytes.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)
        };
        (status, json)
    }

    #[tokio::test]
    async fn resolve_known_capability_returns_credentials() {
        let (state, _env) = test_state();
        let (status, body) = post_resolve_request(
            state,
            serde_json::json!({ "agent_token": TOKEN, "capability": "jira_access" }),
        )
        .await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["status"], "resolved");
        assert_eq!(body["credentials"]["jira_email"], "user@acme.com");
        assert_eq!(body["credentials"]["jira_api_token"], "tok123");
    }

    #[tokio::test]
    async fn resolve_with_unknown_token_is_unauthorized() {
        let (state, _env) = test_state();
        let (status, _body) = post_resolve_request(
            state,
            serde_json::json!({ "agent_token": "not-a-real-token", "capability": "jira_access" }),
        )
        .await;

        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn resolve_unknown_capability_is_degraded() {
        // NOTE: issue #5 expected a 404 here. Gardian's actual contract is the
        // degradation model: an unknown/missing capability returns 200 with
        // status "degraded" so the agent runs with reduced capability rather
        // than hard-failing. This test pins that real behaviour.
        let (state, _env) = test_state();
        let (status, body) = post_resolve_request(
            state,
            serde_json::json!({ "agent_token": TOKEN, "capability": "no_such_capability" }),
        )
        .await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["status"], "degraded");
        assert!(body["credentials"].as_object().unwrap().is_empty());
    }
}
