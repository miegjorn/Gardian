pub mod auth;
pub mod credentials;
pub mod tokens;

use axum::{routing::{get, post}, Json, Router};
use serde_json::{json, Value};
use crate::state::AppState;

async fn get_health() -> Json<Value> {
    Json(json!({ "status": "ok" }))
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(get_health))
        .route("/auth", post(auth::post_auth))
        .route("/tokens", post(tokens::post_issue_token))
        .route("/credentials/resolve", post(credentials::post_resolve))
        .with_state(state)
}
