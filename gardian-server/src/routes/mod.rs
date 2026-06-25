pub mod auth;
pub mod credentials;
pub mod tokens;

use axum::{middleware::from_fn_with_state, routing::{get, post}, Router};
use crate::auth_mw::{require_root_token, RootAuth};
use crate::state::AppState;

async fn get_health() -> &'static str {
    "ok"
}

pub fn router(state: AppState, root_auth: RootAuth) -> Router {
    // `/tokens` mints agent tokens and must be gated behind the root credential.
    let protected = Router::new()
        .route("/tokens", post(tokens::post_issue_token))
        .route_layer(from_fn_with_state(root_auth, require_root_token));

    Router::new()
        .route("/health", get(get_health))
        .route("/auth", post(auth::post_auth))
        .route("/credentials/resolve", post(credentials::post_resolve))
        .merge(protected)
        .with_state(state)
}
