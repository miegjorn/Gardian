//! Root-token authentication middleware.
//!
//! Privileged endpoints (e.g. `/tokens`) must present the configured root
//! credential as an `Authorization: Bearer <token>` header. The presented
//! token is compared against `GARDIAN_ROOT_TOKEN` in constant time and the
//! request is rejected with `401 Unauthorized` on any mismatch — or when the
//! server has no root token configured at all (fail closed).

use std::sync::Arc;

use axum::{
    extract::{Request, State},
    http::{header::AUTHORIZATION, StatusCode},
    middleware::Next,
    response::Response,
};
use subtle::ConstantTimeEq;

/// The configured root credential, loaded once at startup.
///
/// `None` means `GARDIAN_ROOT_TOKEN` was not set: every request is rejected.
#[derive(Clone)]
pub struct RootAuth {
    expected: Option<Arc<str>>,
}

impl RootAuth {
    /// Read the root token from the `GARDIAN_ROOT_TOKEN` environment variable.
    pub fn from_env() -> Self {
        let expected = std::env::var("GARDIAN_ROOT_TOKEN")
            .ok()
            .filter(|v| !v.is_empty())
            .map(Arc::from);
        if expected.is_none() {
            tracing::warn!(
                "GARDIAN_ROOT_TOKEN is not set; root-gated endpoints will reject all requests"
            );
        }
        Self { expected }
    }

    /// Construct directly from a known token (used in tests).
    #[cfg(test)]
    pub fn from_token(token: Option<&str>) -> Self {
        Self { expected: token.map(Arc::from) }
    }
}

/// Constant-time, fail-closed comparison of a presented bearer token against
/// the configured root token.
///
/// Returns `true` only when a root token is configured *and* the presented
/// token matches it. A missing configuration or a missing/empty header yields
/// `false`.
pub fn verify_root_token(expected: Option<&str>, provided: Option<&str>) -> bool {
    match (expected, provided) {
        // Fail closed: no configured token, or no presented token.
        (None, _) | (_, None) => false,
        // `ConstantTimeEq` for byte slices short-circuits on length mismatch
        // (which only leaks length, not content) and is otherwise constant
        // time, so a matching-length wrong guess cannot be timed out.
        (Some(expected), Some(provided)) => {
            expected.as_bytes().ct_eq(provided.as_bytes()).into()
        }
    }
}

/// Extract the bearer token from an `Authorization` header, if present.
fn bearer_token(request: &Request) -> Option<&str> {
    request
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
}

/// Axum middleware gating a route behind the configured root token.
pub async fn require_root_token(
    State(auth): State<RootAuth>,
    request: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    let provided = bearer_token(&request);
    if verify_root_token(auth.expected.as_deref(), provided) {
        Ok(next.run(request).await)
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, http::Request, routing::post, Router};
    use tower::ServiceExt; // for `oneshot`

    const ROOT: &str = "s3cr3t-root-token";

    fn app(auth: RootAuth) -> Router {
        Router::new()
            .route("/tokens", post(|| async { StatusCode::OK }))
            .route_layer(axum::middleware::from_fn_with_state(
                auth,
                require_root_token,
            ))
    }

    async fn status_for(auth: RootAuth, bearer: Option<&str>) -> StatusCode {
        let mut builder = Request::builder().method("POST").uri("/tokens");
        if let Some(b) = bearer {
            builder = builder.header(AUTHORIZATION, format!("Bearer {b}"));
        }
        let req = builder.body(Body::empty()).unwrap();
        app(auth).oneshot(req).await.unwrap().status()
    }

    #[tokio::test]
    async fn correct_token_is_authorized() {
        let status = status_for(RootAuth::from_token(Some(ROOT)), Some(ROOT)).await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn wrong_token_is_rejected() {
        let status = status_for(RootAuth::from_token(Some(ROOT)), Some("wrong-token")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn missing_header_is_rejected() {
        let status = status_for(RootAuth::from_token(Some(ROOT)), None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn unconfigured_root_token_fails_closed() {
        // No GARDIAN_ROOT_TOKEN configured: even a plausible token is rejected.
        let status = status_for(RootAuth::from_token(None), Some(ROOT)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn verify_is_constant_time_correct() {
        assert!(verify_root_token(Some(ROOT), Some(ROOT)));
        assert!(!verify_root_token(Some(ROOT), Some("nope")));
        assert!(!verify_root_token(Some(ROOT), None));
        assert!(!verify_root_token(None, Some(ROOT)));
        assert!(!verify_root_token(None, None));
    }
}
