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

/// Largest GitHub response body accepted (a real answer is well under 4 KiB).
const MAX_RESPONSE_BYTES: usize = 64 * 1024;

/// Validate a configured GitHub API base URL (`GARDIAN_GITHUB_API_URL`). The JWT signed with the
/// App key is sent there, so it must be https (plain http only to loopback, and only when the
/// test flag is set), carry no credentials, query or fragment. Returns the normalised base.
pub fn validate_api_base(base: &str, allow_loopback_http: bool) -> Result<String, &'static str> {
    if base.trim().is_empty() {
        return Err("empty GitHub API URL");
    }
    let url = reqwest::Url::parse(base).map_err(|_| "invalid GitHub API URL")?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err("GitHub API URL must not contain credentials");
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err("GitHub API URL must not contain a query or fragment");
    }
    let host = url.host_str().ok_or("GitHub API URL has no host")?;
    match url.scheme() {
        "https" => {}
        "http" => {
            let loopback = matches!(host, "127.0.0.1" | "localhost" | "[::1]" | "::1");
            if !(allow_loopback_http && loopback) {
                return Err("GitHub API URL must be https");
            }
        }
        _ => return Err("GitHub API URL must be https"),
    }
    Ok(url.as_str().trim_end_matches('/').to_string())
}

/// The host of an API base, for logging (never the full URL). Handles IPv6 literals.
pub fn api_base_host(base: &str) -> Option<String> {
    reqwest::Url::parse(base)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
}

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
        Self::build(DEFAULT_API_BASE)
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
    /// A minter for a configured API base. The base is validated here (https only; plain http to
    /// loopback only when `allow_loopback_http` is set, which tests do), so the rule cannot be
    /// bypassed by building a minter from code.
    pub fn try_new(api_base: &str, allow_loopback_http: bool) -> Result<Self, &'static str> {
        let base = validate_api_base(api_base, allow_loopback_http)?;
        Ok(Self::build(&base))
    }

    fn build(api_base: &str) -> Self {
        let client = reqwest::Client::builder()
            .timeout(StdDuration::from_secs(10))
            .connect_timeout(StdDuration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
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
        if !plain_id(req.app_id, true) {
            return Err(MintError::Misconfigured("invalid app id"));
        }

        let now = Utc::now();
        let claims = AppClaims {
            iat: (now - Duration::seconds(60)).timestamp(),
            exp: (now + Duration::seconds(540)).timestamp(),
            iss: req.app_id,
        };
        // Normalise CRLF line endings (a key pasted from Windows tooling).
        let pem = req.private_key_pem.replace("\r\n", "\n");
        let key = EncodingKey::from_rsa_pem(pem.as_bytes())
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

        // Bounded read: a hostile or broken endpoint cannot make us buffer an unbounded body.
        let mut resp = resp;
        let mut buf: Vec<u8> = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|_| MintError::Unreachable("github unreachable"))?
        {
            if buf.len() + chunk.len() > MAX_RESPONSE_BYTES {
                return Err(MintError::Misconfigured("github response too large"));
            }
            buf.extend_from_slice(&chunk);
        }
        let parsed: TokenResponse = serde_json::from_slice(&buf)
            .map_err(|_| MintError::Misconfigured("malformed github response"))?;
        if parsed.token.is_empty() {
            return Err(MintError::Misconfigured("malformed github response"));
        }
        let expires_at = DateTime::parse_from_rfc3339(&parsed.expires_at)
            .map_err(|_| MintError::Misconfigured("malformed github response"))?
            .with_timezone(&Utc);

        // The token must not be broader than requested. A missing field is as bad as a wrong
        // one: `permissions`, `repository_selection` and `repositories` must all be present.
        if parsed.permissions.is_empty() {
            return Err(MintError::Misconfigured("malformed github response"));
        }
        // GitHub always adds `metadata: read`.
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
        if parsed.repository_selection.as_deref() != Some("selected") {
            return Err(MintError::Misconfigured(
                "github token broader than requested",
            ));
        }
        let Some(repos) = parsed.repositories.as_ref() else {
            return Err(MintError::Misconfigured(
                "github token broader than requested",
            ));
        };
        let asked: Vec<String> = req.repositories.iter().map(|r| r.to_lowercase()).collect();
        if repos.is_empty() || !repos.iter().all(|r| asked.contains(&r.name.to_lowercase())) {
            return Err(MintError::Misconfigured(
                "github token broader than requested",
            ));
        }

        Ok(InstallationToken {
            token: parsed.token,
            expires_at,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_base_must_be_https_without_credentials_query_or_fragment() {
        assert_eq!(
            validate_api_base("https://api.github.com", false).unwrap(),
            "https://api.github.com"
        );
        assert_eq!(
            validate_api_base("https://ghe.example.com/api/v3/", false).unwrap(),
            "https://ghe.example.com/api/v3"
        );
        for bad in [
            "",
            "   ",
            "api.github.com",
            "http://api.github.com",
            "ftp://api.github.com",
            "https://user:pw@api.github.com",
            "https://user@api.github.com",
            "https://api.github.com?x=1",
            "https://api.github.com#frag",
            "http://127.0.0.1:9999", // loopback http needs the explicit flag
            "file:///etc/passwd",
        ] {
            assert!(validate_api_base(bad, false).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn loopback_http_only_with_the_explicit_flag() {
        assert!(validate_api_base("http://127.0.0.1:9999", true).is_ok());
        assert!(validate_api_base("http://localhost:9999", true).is_ok());
        // the flag does not open plain http to anything else
        assert!(validate_api_base("http://api.github.com", true).is_err());
        assert!(validate_api_base("http://10.0.0.5", true).is_err());
    }

    #[test]
    fn the_https_rule_cannot_be_bypassed_by_building_a_minter_from_code() {
        assert!(GithubAppMinter::try_new("https://api.github.com", false).is_ok());
        assert!(GithubAppMinter::try_new("http://api.github.com", false).is_err());
        assert!(GithubAppMinter::try_new("http://api.github.com", true).is_err());
        assert!(GithubAppMinter::try_new("http://127.0.0.1:9", false).is_err());
        assert!(GithubAppMinter::try_new("http://127.0.0.1:9", true).is_ok());
        assert!(GithubAppMinter::try_new("https://u:p@x.example", true).is_err());
    }

    #[test]
    fn api_base_host_handles_ipv6_and_never_returns_the_full_url() {
        assert_eq!(
            api_base_host("https://ghe.example.com:8443/api/v3").as_deref(),
            Some("ghe.example.com")
        );
        assert_eq!(api_base_host("http://[::1]:8080").as_deref(), Some("[::1]"));
        assert_eq!(api_base_host("not a url"), None);
    }

    #[test]
    fn scheme_case_trailing_dots_and_ipv6_are_handled_strictly() {
        // an upper-case scheme is still http: refused without the flag
        assert!(validate_api_base("HTTP://127.0.0.1:9", false).is_err());
        assert!(validate_api_base("HTTP://127.0.0.1:9", true).is_ok());
        // "localhost." (trailing dot) is not accepted as loopback, flag or not
        assert!(validate_api_base("http://localhost.:80", true).is_err());
        assert!(validate_api_base("http://localhost.", false).is_err());
        // IPv6 loopback only with the flag
        assert!(validate_api_base("http://[::1]:8080", false).is_err());
        assert!(validate_api_base("http://[::1]:8080", true).is_ok());
        // https is fine in any case and without the flag
        assert!(validate_api_base("HTTPS://API.GITHUB.COM", false).is_ok());
    }

    #[test]
    fn installation_token_debug_is_redacted() {
        let t = InstallationToken {
            token: "ghs_secret".into(),
            expires_at: Utc::now(),
        };
        assert!(!format!("{t:?}").contains("ghs_secret"));
    }
}
