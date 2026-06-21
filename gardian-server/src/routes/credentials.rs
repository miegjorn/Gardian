use axum::{extract::State, http::StatusCode, Json};
use gardian_core::convention::CredentialResult;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use crate::state::AppState;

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
        store.get(&req.agent_token).cloned().ok_or(StatusCode::UNAUTHORIZED)?
    };

    if token.is_expired() {
        return Err(StatusCode::UNAUTHORIZED);
    }

    match state.gardian.resolve_credentials(&token, &req.capability).await {
        CredentialResult::Resolved(map) => Ok(Json(ResolveResponse {
            status: "resolved".into(),
            credentials: map.into_iter().map(|(k, v)| (k, v.0)).collect(),
            motd: None,
        })),
        CredentialResult::Degraded(caps) => {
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
