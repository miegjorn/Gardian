//! Audit of RootToken issuance (`POST /auth`, `POST /authorize`), Gardian#28.
//!
//! One `AdminAuditEntry` per request, linking the validated subject to the issued `token_id`.
//! For an issuance the entry is written **before** the token is stored or returned: if the audit
//! trail cannot be written the token is discarded and the request fails (`500`), so no RootToken
//! exists without a record. Denials are recorded too, with the peer address and a coarse reason
//! but never claims from an unvalidated token, and never any token value.

use std::net::SocketAddr;

use axum::http::StatusCode;
use chrono::Utc;
use gardian_core::audit::AdminAuditEntry;
use gardian_core::types::RootToken;

use crate::state::AppState;

pub struct Request {
    pub id: String,
    pub source_ip: Option<String>,
    pub method: &'static str,
}

impl Request {
    pub fn new(method: &'static str, peer: Option<SocketAddr>) -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            source_ip: peer.map(|a| a.ip().to_string()),
            method,
        }
    }

    fn base(&self, action: &str, outcome: &str) -> AdminAuditEntry {
        AdminAuditEntry {
            timestamp: Utc::now(),
            action: action.into(),
            token_id: None,
            token_kind: None,
            outcome: outcome.into(),
            // Issuance endpoints are unauthenticated at the HTTP layer; the credential presented
            // (API key / OIDC token) is what is being verified.
            actor: "unauthenticated".into(),
            request_id: self.id.clone(),
            source_ip: self.source_ip.clone(),
            cascaded: None,
            subject: None,
            scopes: None,
            expires_at: None,
            auth_method: Some(self.method.into()),
            reason: None,
        }
    }

    /// Record an issuance. `Err(500)` if the audit write fails: the caller must then drop the token.
    pub async fn issued(&self, state: &AppState, token: &RootToken) -> Result<(), StatusCode> {
        let mut e = self.base("root:issue", "issued");
        e.token_id = Some(token.id.clone());
        e.token_kind = Some("root".into());
        e.subject = token.subject.clone();
        e.scopes = Some(token.scope.clone());
        e.expires_at = Some(token.expires_at.to_rfc3339());
        state.audit.write_admin(e).await.map_err(|err| {
            tracing::error!("audit write failed; refusing to issue RootToken: {}", err);
            StatusCode::INTERNAL_SERVER_ERROR
        })
    }

    /// Follow-up when the token store failed after `issued` was recorded: the token was never
    /// stored or returned. Best effort.
    pub async fn store_failed(&self, state: &AppState, token: &RootToken) {
        let mut e = self.base("root:issue", "store_error");
        e.token_id = Some(token.id.clone());
        e.token_kind = Some("root".into());
        if let Err(err) = state.audit.write_admin(e).await {
            tracing::error!("audit write failed for store_error: {}", err);
        }
    }

    /// Coarse, non-leaking reason for a failed authentication.
    pub fn reason(err: &gardian_core::error::GardianError) -> &'static str {
        match err {
            gardian_core::error::GardianError::BackendUnavailable(_) => "idp_unavailable",
            gardian_core::error::GardianError::Rejected(r) if r == "too-short-lived" => {
                "too-short-lived"
            }
            gardian_core::error::GardianError::Rejected(r) if r == "replay" => "replay",
            _ => "invalid_credentials",
        }
    }

    /// Record a denied attempt. Best effort: the request is already being rejected.
    pub async fn denied(&self, state: &AppState, reason: &str) {
        let mut e = self.base("root:issue", "denied");
        e.reason = Some(reason.to_string());
        if let Err(err) = state.audit.write_admin(e).await {
            tracing::error!("audit write failed for denied issuance: {}", err);
        }
    }
}
