use axum::{extract::State, http::StatusCode, Json};
use gardian_core::types::RootToken;
use serde::{Deserialize, Serialize};
use crate::state::AppState;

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
    let address = req.address.parse()
        .map_err(|_| StatusCode::BAD_REQUEST)?;

    // In production, validate root_token against issued tokens store
    let dummy_root = RootToken {
        id: gardian_core::types::TokenId::new(),
        value: req.root_token,
        expires_at: chrono::Utc::now() + chrono::Duration::hours(1),
        scope: "org".into(),
    };

    let token = state.gardian.issue_agent_token(&dummy_root, &address).await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    Ok(Json(AgentTokenResponse {
        token_id: token.id.0,
        value: token.value,
        expires_at: token.expires_at.to_rfc3339(),
    }))
}
