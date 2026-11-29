//! Mint short-lived GitHub App installation tokens (Gardian#39).
//!
//! Flow: sign an RS256 JWT with the App private key (`iss` = App ID, valid ~9 minutes), then
//! `POST {api}/app/installations/{id}/access_tokens` with the repositories and permissions the
//! token is limited to. GitHub installation tokens always last one hour; the lifetime cannot be
//! shortened, and Gardian does not cache them (each resolve mints a new one).
//!
//! Safety properties:
//! - Every error carries a **static** reason. A response body, a token, a key or an upstream
//!   error string is never placed in an error, a log line or a degraded reason.
//! - The response is checked against the request: a token whose permissions or repositories
//!   exceed what was asked for is refused (defence in depth against a misconfigured App).
//! - Inputs that end up in the URL or body are validated, and redirects are not followed.

use std::collections::BTreeMap;
use std::time::Duration as StdDuration;

use chrono::{DateTime, Duration, Utc};
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use serde::{Deserialize, Serialize};

pub const DEFAULT_API_BASE: &str = "https://api.github.com";

/// What the caller wants minted.
pub struct MintRequest<'a> {
    pub app_id: &'a str,
    pub installation_id: &'a str,
    pub private_key_pem: &'a str,
    pub repositories: &'a [String],
    pub permissions: &'a BTreeMap<String, String>,
}

/// A minted installation token. `Debug` redacts the token.
pub struct InstallationToken {
    pub token: String,
    pub expires_at: DateTime<Utc>,
}

impl std::fmt::Debug for InstallationToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InstallationToken")
            .field("token", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Why minting failed. The reason is always a static string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MintError {
    /// GitHub unreachable, timed out, rate limited or returned 5xx. Retry later (HTTP 503).
    Unreachable(&'static str),
    /// Gardian-side or App-side misconfiguration: bad key or ids, 401/403/404, malformed answer
    /// (HTTP 503; an operator must fix it).
    Misconfigured(&'static str),
    /// GitHub refused this specific request (HTTP 422): repository not in the installation, or a
    /// permission the App does not hold. Reported to the caller as a degraded capability.
    Rejected(&'static str),
}

impl MintError {
    pub fn reason(&self) -> &'static str {
        match self {
            MintError::Unreachable(r) | MintError::Misconfigured(r) | MintError::Rejected(r) => r,
        }
    }
}

#[derive(Serialize)]
struct AppClaims<'a> {
    iat: i64,
    exp: i64,
    iss: &'a str,
}

#[derive(Deserialize)]
struct TokenResponse {
    token: String,
    expires_at: String,
    #[serde(default)]
    permissions: BTreeMap<String, String>,
    #[serde(default)]
    repository_selection: Option<String>,
    #[serde(default)]
    repositories: Option<Vec<RepoRef>>,
}

#[derive(Deserialize)]
struct RepoRef {
    name: String,
}

#[derive(Clone)]
pub struct GithubAppMinter {
    client: reqwest::Client,
    api_base: String,
}

impl Default for GithubAppMinter {
    fn default() -> Self {
        Self::new(DEFAULT_API_BASE)
    }
}

fn rank(level: &str) -> u8 {
    match level {
        "read" => 1,
        "write" => 2,
        "admin" => 3,
        _ => u8::MAX,
    }
}

fn plain_id(s: &str, digits_only: bool) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars().all(|c| {
            if digits_only {
                c.is_ascii_digit()
            } else {
                c.is_ascii_alphanumeric()
            }
        })
}

impl GithubAppMinter {
    pub fn new(api_base: &str) -> Self {
        let client = reqwest::Client::builder()
            .timeout(StdDuration::from_secs(10))
            .connect_timeout(StdDuration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent("gardian")
            .build()
            .expect("static reqwest client config is valid");
        Self {
            client,
            api_base: api_base.trim_end_matches('/').to_string(),
        }
    }

    pub async fn mint(&self, req: &MintRequest<'_>) -> Result<InstallationToken, MintError> {
        if !plain_id(req.installation_id, true) {
            return Err(MintError::Misconfigured("invalid installation id"));
        }
        if !plain_id(req.app_id, false) {
            return Err(MintError::Misconfigured("invalid app id"));
        }

        let now = Utc::now();
        let claims = AppClaims {
            iat: (now - Duration::seconds(60)).timestamp(),
            exp: (now + Duration::seconds(540)).timestamp(),
            iss: req.app_id,
        };
        let key = EncodingKey::from_rsa_pem(req.private_key_pem.as_bytes())
            .map_err(|_| MintError::Misconfigured("invalid app private key"))?;
        let jwt = encode(&Header::new(Algorithm::RS256), &claims, &key)
            .map_err(|_| MintError::Misconfigured("could not sign app jwt"))?;

        let body = serde_json::json!({
            "repositories": req.repositories,
            "permissions": req.permissions,
        });
        let resp = self
            .client
            .post(format!(
                "{}/app/installations/{}/access_tokens",
                self.api_base, req.installation_id
            ))
            .bearer_auth(jwt)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .json(&body)
            .send()
            .await
            .map_err(|e| {
                tracing::warn!(
                    timeout = e.is_timeout(),
                    connect = e.is_connect(),
                    "github app mint: request failed"
                );
                MintError::Unreachable("github unreachable")
            })?;

        let status = resp.status().as_u16();
        match status {
            201 => {}
            422 => {
                return Err(MintError::Rejected(
                    "repository not in the app installation or permission not granted (HTTP 422)",
                ))
            }
            429 => return Err(MintError::Unreachable("github rate limited (HTTP 429)")),
            500..=599 => return Err(MintError::Unreachable("github server error")),
            401 | 403 => {
                return Err(MintError::Misconfigured(
                    "github refused the app credentials",
                ))
            }
            404 => return Err(MintError::Misconfigured("github installation not found")),
            _ => return Err(MintError::Misconfigured("unexpected github response")),
        }

        let parsed: TokenResponse = resp
            .json()
            .await
            .map_err(|_| MintError::Misconfigured("malformed github response"))?;
        if parsed.token.is_empty() {
            return Err(MintError::Misconfigured("malformed github response"));
        }
        let expires_at = DateTime::parse_from_rfc3339(&parsed.expires_at)
            .map_err(|_| MintError::Misconfigured("malformed github response"))?
            .with_timezone(&Utc);

        // The token must not be broader than requested. GitHub always adds `metadata: read`.
        for (name, level) in &parsed.permissions {
            let allowed = match req.permissions.get(name) {
                Some(asked) => rank(level) <= rank(asked),
                None => name == "metadata" && level == "read",
            };
            if !allowed {
                return Err(MintError::Misconfigured(
                    "github token broader than requested",
                ));
            }
        }
        if let Some(sel) = &parsed.repository_selection {
            if sel != "selected" {
                return Err(MintError::Misconfigured(
                    "github token broader than requested",
                ));
            }
        }
        if let Some(repos) = &parsed.repositories {
            let asked: Vec<String> = req.repositories.iter().map(|r| r.to_lowercase()).collect();
            if repos.is_empty() || !repos.iter().all(|r| asked.contains(&r.name.to_lowercase())) {
                return Err(MintError::Misconfigured(
                    "github token broader than requested",
                ));
            }
        }

        Ok(InstallationToken {
            token: parsed.token,
            expires_at,
        })
    }
}
