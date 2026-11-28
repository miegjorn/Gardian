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
    connect: Option<ConnectInfo<SocketAddr>>,
    Json(req): Json<AuthRequest>,
) -> Result<Json<AuthResponse>, StatusCode> {
    let identity = req
        .api_key
        .map(CallerIdentity::ApiKey)
        .ok_or(StatusCode::BAD_REQUEST)?;

    let audit = IssuanceAudit::new("api_key", connect.map(|ConnectInfo(a)| a));

    let token = match state.gardian.authenticate(identity).await {
        Ok(t) => t,
        Err(e) => {
            audit.denied(&state, IssuanceAudit::reason(&e)).await;
            return Err(StatusCode::UNAUTHORIZED);
        }
    };

    // Audit first: no RootToken is stored or returned without a record.
    audit.issued(&state, &token).await?;

    if let Err(e) = state.tokens.put_root(&token).await {
        tracing::error!("token store error: {}", e);
        audit.store_failed(&state, &token).await;
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }

    Ok(Json(AuthResponse {
        token_id: token.id.0.clone(),
        value: token.value.clone(),
        expires_at: token.expires_at.to_rfc3339(),
    }))
}
