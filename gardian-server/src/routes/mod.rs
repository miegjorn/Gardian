pub mod auth;
pub mod authorize;
pub mod credentials;
pub mod root_audit;
pub mod tokens;

use crate::auth_mw::{require_root_token, RootAuth};
use crate::state::AppState;
use axum::{
    middleware::from_fn_with_state,
    routing::{delete, get, post},
    Json, Router,
};
use serde_json::{json, Value};

async fn get_health() -> Json<Value> {
    Json(json!({ "status": "ok" }))
}

pub fn router(state: AppState, root_auth: RootAuth) -> Router {
    let protected = Router::new()
        .route("/tokens", post(tokens::post_issue_token))
        .route("/tokens/:id", delete(tokens::delete_revoke_token))
        .route_layer(from_fn_with_state(root_auth, require_root_token));

    Router::new()
        .route("/health", get(get_health))
        .route("/auth", post(auth::post_auth))
        .route("/authorize", post(authorize::post_authorize))
        .route("/credentials/resolve", post(credentials::post_resolve))
        .merge(protected)
        .with_state(state)
}
