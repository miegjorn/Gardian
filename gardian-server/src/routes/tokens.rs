use crate::state::AppState;
use axum::{extract::State, http::StatusCode, Json};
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

    let root = {
        let store = state.root_tokens.read().await;
        store
            .get(&req.root_token)
            .cloned()
            .ok_or(StatusCode::UNAUTHORIZED)?
    };

    if root.expires_at < chrono::Utc::now() {
        return Err(StatusCode::UNAUTHORIZED);
    }

    let token = state
        .gardian
        .issue_agent_token(&root, &address)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    state
        .agent_tokens
        .write()
        .await
        .insert(token.value.clone(), token.clone());

    Ok(Json(AgentTokenResponse {
        token_id: token.id.0,
        value: token.value,
        expires_at: token.expires_at.to_rfc3339(),
    }))
}
