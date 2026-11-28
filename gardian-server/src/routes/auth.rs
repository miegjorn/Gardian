use crate::state::AppState;
use axum::{extract::State, http::StatusCode, Json};
use gardian_core::auth::CallerIdentity;
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
pub struct AuthRequest {
    pub api_key: Option<String>,
}

#[derive(Serialize)]
pub struct AuthResponse {
    pub token_id: String,
    pub value: String,
    pub expires_at: String,
}

pub async fn post_auth(
    State(state): State<AppState>,
    Json(req): Json<AuthRequest>,
) -> Result<Json<AuthResponse>, StatusCode> {
    let identity = req
        .api_key
        .map(CallerIdentity::ApiKey)
        .ok_or(StatusCode::BAD_REQUEST)?;

    let token = state
        .gardian
        .authenticate(identity)
        .await
        .map_err(|_| StatusCode::UNAUTHORIZED)?;

    state.tokens.put_root(&token).await.map_err(|e| {
        tracing::error!("token store error: {}", e);
        StatusCode::SERVICE_UNAVAILABLE
    })?;

    Ok(Json(AuthResponse {
        token_id: token.id.0.clone(),
        value: token.value.clone(),
        expires_at: token.expires_at.to_rfc3339(),
    }))
}
