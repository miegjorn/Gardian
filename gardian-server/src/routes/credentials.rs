use axum::{extract::State, http::StatusCode, Json};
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
    pub status: String,                    // "resolved" | "degraded"
    pub credentials: HashMap<String, String>,
    pub motd: Option<String>,
}

pub async fn post_resolve(
    State(_state): State<AppState>,
    Json(_req): Json<ResolveRequest>,
) -> Result<Json<ResolveResponse>, StatusCode> {
    // In production, look up agent token from issued token store
    // For now validate by attempting resolution
    Err(StatusCode::NOT_IMPLEMENTED)
}
