pub mod auth;
pub mod credentials;
pub mod tokens;

use axum::{routing::post, Router};
use crate::state::AppState;

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/auth", post(auth::post_auth))
        .route("/tokens", post(tokens::post_issue_token))
        .route("/credentials/resolve", post(credentials::post_resolve))
        .with_state(state)
}
