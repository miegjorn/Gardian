//! OIDC identity authentication backend — validates Authentik-issued ID tokens.
//!
//! ## Security invariants
//!
//! - **Algorithm pinned to RS256.** `alg:none` and symmetric algorithms are
//!   rejected at the library level via `Validation::new(Algorithm::RS256)` and
//!   additionally at the header-decode stage before any JWKS fetch occurs.
//! - **JWKS fetched from a server-configured URL only.** The issuer URL is
//!   never caller-supplied; it comes from `oidc-policy.yaml` loaded at startup.
//! - **Fail closed.** If the JWKS endpoint is unreachable and the cache is
//!   empty (cold start / cache expired), authentication fails rather than
//!   succeeding on a stale or absent key set.
//! - **Groups claim matched by exact equality.** `"occitan-admins-external"`
//!   does NOT match the `"occitan-admins"` rule.
//! - **RootToken TTL = min(oidc_exp, server_max_ttl).** The OIDC token's
//!   expiry is honoured; the RootToken cannot outlive the OIDC session.
//! - **Only RSA keys with `use: sig` (or unset) accepted from JWKS.** EC and
//!   symmetric keys are rejected to prevent algorithm confusion attacks.
//!
//! ## Residual risks (documented)
//!
//! - **No token introspection / backchannel logout.** A revoked Authentik
//!   session still produces a valid RootToken until its TTL expires. Mitigated
//!   by short TTL (typically ≤1h, bounded by OIDC `exp`).
//! - **JWKS rotation window.** A key revoked in Authentik remains trusted for
//!   up to `jwks_ttl_seconds`. Default 300s is the accepted tradeoff.
//! - **Scope wildcard `*` unenforced at agent-token issuance.** This is
//!   Gardian#11 G-1, tracked as a follow-up. Admin scope currently maps to the
//!   literal string "*" on the RootToken.

use std::collections::HashSet;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use jsonwebtoken::jwk::{AlgorithmParameters, JwkSet, PublicKeyUse};
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use reqwest::Client;
use serde::Deserialize;
use tokio::sync::RwLock;
use tracing::{info, warn};

use crate::auth::{make_root_token_with_expiry, AuthBackend, CallerIdentity};
use crate::error::{GardianError, Result};
use crate::types::RootToken;

// ── Policy ──────────────────────────────────────────────────────────────────

/// A single claim → scope mapping rule.
#[derive(Debug, Clone, Deserialize)]
pub struct OidcPolicyRule {
    #[serde(rename = "match")]
    pub claim_match: ClaimMatch,
    pub grant: Vec<String>,
}

/// The claim selector within a rule.
#[derive(Debug, Clone, Deserialize)]
pub struct ClaimMatch {
    /// Claim type: `"sub"` or `"groups"`.
    pub claim: String,
    /// Value to match exactly (case-sensitive, no substring/wildcard).
    pub value: String,
}

/// Deserialized from `conventions/oidc-policy.yaml`.
#[derive(Debug, Clone, Deserialize)]
pub struct OidcPolicy {
    /// Authentik OIDC provider base URL. Matched against the `iss` JWT claim.
    pub issuer: String,
    /// OAuth2 application audience. Matched against the `aud` JWT claim.
    pub audience: String,
    /// JWKS cache TTL in seconds.
    pub jwks_ttl_seconds: i64,
    /// Ordered claim → scope rules (all matching rules applied, additive).
    pub rules: Vec<OidcPolicyRule>,
    /// Reject ID tokens with fewer than this many seconds left before `exp` (Gardian#29).
    /// Default 30. A near-expiry token would otherwise yield a uselessly short RootToken.
    #[serde(default = "default_min_remaining_seconds")]
    pub min_remaining_seconds: i64,
}

fn default_min_remaining_seconds() -> i64 {
    30
}

impl OidcPolicy {
    pub fn from_yaml(yaml: &str) -> Result<Self> {
        serde_yaml::from_str(yaml)
            .map_err(|e| GardianError::Config(format!("oidc-policy parse error: {}", e)))
    }

    pub fn from_file(path: &std::path::Path) -> Result<Self> {
        let content = std::fs::read_to_string(path)?;
        Self::from_yaml(&content)
    }
}

// ── Internal claims ──────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct OidcClaims {
    sub: String,
    iss: String,
    exp: i64,
    /// Unique token id, when the IdP provides one. Used for single-use enforcement.
    #[serde(default)]
    jti: Option<String>,
    #[serde(default)]
    groups: Vec<String>,
}

/// Outcome of a validated OIDC authentication, with what the caller needs to enforce single use.
#[derive(Debug, Clone)]
pub struct OidcAuthResult {
    pub token: RootToken,
    /// Stable, non-reversible key for this ID token: `sha256(iss|jti)` when a `jti` is present,
    /// otherwise `sha256` of the raw JWT. Never the token itself.
    pub replay_key: String,
    /// The ID token's own `exp`. Entries must be retained at least until `exp + leeway`.
    pub id_token_exp: DateTime<Utc>,
}

/// `jsonwebtoken` accepts tokens up to this many seconds past `exp` (its default leeway of 60 s).
/// Single-use records are retained for `exp + this` so a purged record can never be replayed
/// inside the leeway window.
pub const REPLAY_RETENTION_SKEW_SECONDS: i64 = 120;

fn sha256_hex(s: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(s.as_bytes())
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect()
}

// ── JWKS cache ───────────────────────────────────────────────────────────────

struct JwksCache {
    jwks: Option<JwkSet>,
    fetched_at: Option<DateTime<Utc>>,
    ttl_seconds: i64,
}

impl JwksCache {
    fn new(ttl_seconds: i64) -> Self {
        Self {
            jwks: None,
            fetched_at: None,
            ttl_seconds,
        }
    }

    fn is_fresh(&self) -> bool {
        match self.fetched_at {
            None => false,
            Some(t) => Utc::now() - t < Duration::seconds(self.ttl_seconds),
        }
    }
}

// ── OidcAuth ─────────────────────────────────────────────────────────────────

/// OIDC authentication backend. Validates Authentik ID tokens and derives
/// scoped RootTokens using the configured policy.
pub struct OidcAuth {
    policy: OidcPolicy,
    jwks_url: String,
    max_ttl_seconds: i64,
    http: Client,
    cache: Arc<RwLock<JwksCache>>,
}

impl OidcAuth {
    /// Construct from a loaded policy. `max_ttl_seconds` caps the issued
    /// RootToken lifetime regardless of the OIDC `exp` claim.
    pub fn new(policy: OidcPolicy, max_ttl_seconds: i64) -> Self {
        let jwks_url = format!(
            "{}/.well-known/jwks.json",
            policy.issuer.trim_end_matches('/')
        );
        let ttl = policy.jwks_ttl_seconds;
        Self {
            policy,
            jwks_url,
            max_ttl_seconds,
            http: Client::builder()
                .timeout(std::time::Duration::from_secs(10))
                .connect_timeout(std::time::Duration::from_secs(5))
                .build()
                .expect("static reqwest client config is valid"),
            cache: Arc::new(RwLock::new(JwksCache::new(ttl))),
        }
    }

    /// Fetch or return cached JWKS.
    ///
    /// Fail-closed: returns `BackendUnavailable` when the endpoint is
    /// unreachable and the cache is empty or stale.
    async fn jwks(&self) -> Result<JwkSet> {
        // Fast path: cached and fresh.
        {
            let cache = self.cache.read().await;
            if cache.is_fresh() {
                if let Some(ref jwks) = cache.jwks {
                    return Ok(jwks.clone());
                }
            }
        }

        // Slow path: fetch from Authentik.
        let resp = self.http.get(&self.jwks_url).send().await.map_err(|e| {
            warn!(url = %self.jwks_url, error = %e, "JWKS fetch failed");
            GardianError::BackendUnavailable(format!("JWKS fetch failed: {}", e))
        })?;

        let jwks: JwkSet = resp.json().await.map_err(|e| {
            warn!(url = %self.jwks_url, error = %e, "JWKS response parse failed");
            GardianError::BackendUnavailable(format!("JWKS parse failed: {}", e))
        })?;

        let mut cache = self.cache.write().await;
        cache.jwks = Some(jwks.clone());
        cache.fetched_at = Some(Utc::now());
        Ok(jwks)
    }

    /// Derive Gardian scopes from OIDC claims using the configured policy.
    ///
    /// Groups are matched by **exact equality** — `"occitan-admins-external"`
    /// does NOT match the `"occitan-admins"` rule.
    fn derive_scopes(&self, claims: &OidcClaims) -> Vec<String> {
        let mut scopes: HashSet<String> = HashSet::new();
        for rule in &self.policy.rules {
            let matched = match rule.claim_match.claim.as_str() {
                "sub" => claims.sub == rule.claim_match.value,
                "groups" => claims.groups.iter().any(|g| g == &rule.claim_match.value),
                other => {
                    warn!(
                        claim = other,
                        "unknown claim type in oidc-policy — rule skipped"
                    );
                    false
                }
            };
            if matched {
                for scope in &rule.grant {
                    scopes.insert(scope.clone());
                }
            }
        }
        scopes.into_iter().collect()
    }

    /// Select an RSA signature key from the JWKS by `kid`.
    ///
    /// Rejects:
    /// - Missing `kid` in JWKS (key not found)
    /// - Non-RSA key types (EC, OctetKeyPair, OctetSequence) — algorithm
    ///   confusion guard
    /// - Keys with `use: enc` — encryption keys must not verify signatures
    fn select_key<'a>(&self, jwks: &'a JwkSet, kid: &str) -> Result<&'a jsonwebtoken::jwk::Jwk> {
        let jwk = jwks.find(kid).ok_or_else(|| {
            GardianError::AuthFailed(format!("no JWKS key found for kid '{}'", kid))
        })?;

        // Enforce RSA key type — reject EC and symmetric keys.
        match &jwk.algorithm {
            AlgorithmParameters::RSA(_) => {}
            _ => {
                return Err(GardianError::AuthFailed(format!(
                    "JWKS key '{}' is not RSA; RS256 required",
                    kid
                )));
            }
        }

        // Enforce signature use. Absent `use` is permissive (all uses) — accepted.
        let use_ok = jwk
            .common
            .public_key_use
            .as_ref()
            .map(|u| *u == PublicKeyUse::Signature)
            .unwrap_or(true);
        if !use_ok {
            return Err(GardianError::AuthFailed(format!(
                "JWKS key '{}' has use != sig; rejected",
                kid
            )));
        }

        Ok(jwk)
    }
}

impl OidcAuth {
    /// Validate an ID token and issue a RootToken, returning the single-use key alongside it.
    ///
    /// This performs the minimum-remaining-lifetime check but **not** replay tracking (that
    /// needs the token store): callers that must enforce single use (`POST /authorize`) call
    /// `TokenStore::consume_id_token(result.replay_key, ...)` before honouring the result.
    pub async fn authenticate_detailed(&self, identity: &CallerIdentity) -> Result<OidcAuthResult> {
        let raw_jwt = match identity {
            CallerIdentity::HumanOidc { token } => token,
            _ => {
                return Err(GardianError::AuthFailed(
                    "OidcAuth requires HumanOidc identity".into(),
                ))
            }
        };

        // 1. Decode header without signature verification to extract alg + kid.
        //    This is the first rejection point for alg:none — we check alg
        //    before touching the JWKS at all.
        let header = decode_header(raw_jwt)
            .map_err(|e| GardianError::AuthFailed(format!("JWT header decode failed: {}", e)))?;

        if header.alg != Algorithm::RS256 {
            return Err(GardianError::AuthFailed(format!(
                "JWT algorithm {:?} rejected; only RS256 is accepted",
                header.alg
            )));
        }

        let kid = header.kid.ok_or_else(|| {
            GardianError::AuthFailed(
                "JWT header missing 'kid'; Authentik tokens must include kid".into(),
            )
        })?;

        // 2. Fetch JWKS (fail-closed on network error with empty/stale cache).
        let jwks = self.jwks().await?;

        // 3. Select the signing key — enforce RSA + sig use.
        let jwk = self.select_key(&jwks, &kid)?;
        let decoding_key = DecodingKey::from_jwk(jwk).map_err(|e| {
            GardianError::AuthFailed(format!("JWKS key construction failed: {}", e))
        })?;

        // 4. Validate signature, issuer, audience, and expiry.
        //    `Validation::new(RS256)` pins the algorithm at the library level —
        //    a second defense against alg confusion beyond our header check.
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_audience(&[self.policy.audience.as_str()]);
        validation.set_issuer(&[self.policy.issuer.as_str()]);
        // exp validation is enabled by default in jsonwebtoken.

        let token_data = decode::<OidcClaims>(raw_jwt, &decoding_key, &validation)
            .map_err(|e| GardianError::AuthFailed(format!("JWT validation failed: {}", e)))?;

        let claims = token_data.claims;

        // 4b. Minimum remaining lifetime (Gardian#29).
        let remaining = claims.exp - Utc::now().timestamp();
        if remaining < self.policy.min_remaining_seconds {
            warn!(sub = %claims.sub, remaining, "OIDC token rejected: too short-lived");
            return Err(GardianError::Rejected("too-short-lived".into()));
        }

        // 5. Map claims → Gardian scopes.
        let scopes = self.derive_scopes(&claims);
        let scope_str = if scopes.is_empty() {
            warn!(
                sub = %claims.sub,
                iss = %claims.iss,
                "OIDC token authenticated but no policy rules matched — empty scope"
            );
            String::new()
        } else {
            scopes.join(",")
        };

        // 6. Issue RootToken with TTL = min(oidc_exp, server_max_ttl).
        //    This ensures the RootToken cannot outlive the OIDC session.
        let oidc_exp = DateTime::from_timestamp(claims.exp, 0)
            .ok_or_else(|| GardianError::AuthFailed("invalid exp claim in JWT".into()))?;
        let server_max = Utc::now() + Duration::seconds(self.max_ttl_seconds);
        let expires_at = oidc_exp.min(server_max);

        info!(
            sub = %claims.sub,
            iss = %claims.iss,
            scopes = %scope_str,
            expires_at = %expires_at.to_rfc3339(),
            "OIDC authentication succeeded"
        );

        let mut token = make_root_token_with_expiry(&scope_str, expires_at);
        token.subject = Some(claims.sub.clone());
        let replay_key = match &claims.jti {
            Some(jti) if !jti.is_empty() => sha256_hex(&format!("jti|{}|{}", claims.iss, jti)),
            _ => sha256_hex(&format!("jwt|{}", raw_jwt)),
        };
        Ok(OidcAuthResult {
            token,
            replay_key,
            id_token_exp: oidc_exp,
        })
    }
}

#[async_trait]
impl AuthBackend for OidcAuth {
    async fn authenticate(&self, identity: &CallerIdentity) -> Result<RootToken> {
        Ok(self.authenticate_detailed(identity).await?.token)
    }

    async fn refresh(&self, _root_token: &RootToken) -> Result<RootToken> {
        // OIDC sessions require re-authentication via Authentik.
        // There is no server-side refresh path without the original ID token.
        Err(GardianError::AuthFailed(
            "OIDC RootTokens cannot be refreshed server-side; re-authenticate via POST /authorize"
                .into(),
        ))
    }
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn test_policy() -> OidcPolicy {
        OidcPolicy {
            issuer: "https://authentik.example.com/application/o/gardian/".into(),
            audience: "gardian".into(),
            jwks_ttl_seconds: 300,
            min_remaining_seconds: 30,
            rules: vec![
                OidcPolicyRule {
                    claim_match: ClaimMatch {
                        claim: "groups".into(),
                        value: "occitan-admins".into(),
                    },
                    grant: vec!["*".into()],
                },
                OidcPolicyRule {
                    claim_match: ClaimMatch {
                        claim: "groups".into(),
                        value: "occitan-operators".into(),
                    },
                    grant: vec!["workspace:provision".into(), "audit:read".into()],
                },
                OidcPolicyRule {
                    claim_match: ClaimMatch {
                        claim: "sub".into(),
                        value: "pierre-luc-subject-id".into(),
                    },
                    grant: vec!["*".into()],
                },
            ],
        }
    }

    fn test_claims(sub: &str, groups: Vec<&str>) -> OidcClaims {
        OidcClaims {
            sub: sub.into(),
            iss: "https://authentik.example.com/application/o/gardian/".into(),
            exp: i64::MAX,
            jti: None,
            groups: groups.into_iter().map(String::from).collect(),
        }
    }

    fn make_auth() -> OidcAuth {
        OidcAuth::new(test_policy(), 3600)
    }

    // ── derive_scopes ────────────────────────────────────────────────────────

    #[test]
    fn admin_group_grants_wildcard_scope() {
        let auth = make_auth();
        let claims = test_claims("user1", vec!["occitan-admins"]);
        let scopes = auth.derive_scopes(&claims);
        assert!(
            scopes.contains(&"*".to_string()),
            "admin group must grant '*'"
        );
    }

    #[test]
    fn operator_group_grants_limited_scopes() {
        let auth = make_auth();
        let claims = test_claims("user2", vec!["occitan-operators"]);
        let scopes = auth.derive_scopes(&claims);
        assert!(scopes.contains(&"workspace:provision".to_string()));
        assert!(scopes.contains(&"audit:read".to_string()));
        assert!(
            !scopes.contains(&"*".to_string()),
            "operator must not get wildcard"
        );
    }

    #[test]
    fn substring_does_not_match_groups_rule() {
        // "occitan-admins-external" must NOT match the "occitan-admins" rule.
        let auth = make_auth();
        let claims = test_claims("attacker", vec!["occitan-admins-external"]);
        let scopes = auth.derive_scopes(&claims);
        assert!(
            scopes.is_empty(),
            "substring 'occitan-admins-external' must not match 'occitan-admins'"
        );
    }

    #[test]
    fn sub_claim_grants_wildcard_for_matching_subject() {
        let auth = make_auth();
        let claims = test_claims("pierre-luc-subject-id", vec![]);
        let scopes = auth.derive_scopes(&claims);
        assert!(scopes.contains(&"*".to_string()));
    }

    #[test]
    fn multi_group_membership_accumulates_scopes() {
        let auth = make_auth();
        // User is both admin and operator → gets all scopes
        let claims = test_claims("user3", vec!["occitan-admins", "occitan-operators"]);
        let scopes = auth.derive_scopes(&claims);
        assert!(scopes.contains(&"*".to_string()));
        assert!(scopes.contains(&"workspace:provision".to_string()));
    }

    #[test]
    fn no_matching_rules_yields_empty_scopes() {
        let auth = make_auth();
        let claims = test_claims("unknown-user", vec!["some-other-group"]);
        let scopes = auth.derive_scopes(&claims);
        assert!(scopes.is_empty(), "unrecognised group must yield no scopes");
    }

    // ── OidcPolicy parsing ───────────────────────────────────────────────────

    #[test]
    fn policy_parses_from_yaml() {
        let yaml = r#"
issuer: "https://auth.example.com/"
audience: "myapp"
jwks_ttl_seconds: 600
rules:
  - match:
      claim: groups
      value: admins
    grant:
      - "*"
"#;
        let policy = OidcPolicy::from_yaml(yaml).unwrap();
        assert_eq!(policy.issuer, "https://auth.example.com/");
        assert_eq!(policy.audience, "myapp");
        assert_eq!(policy.jwks_ttl_seconds, 600);
        assert_eq!(policy.rules.len(), 1);
        assert_eq!(policy.rules[0].claim_match.claim, "groups");
        assert_eq!(policy.rules[0].grant, vec!["*"]);
    }

    #[test]
    fn policy_rejects_invalid_yaml() {
        let result = OidcPolicy::from_yaml("not: valid: yaml: :::");
        assert!(result.is_err());
    }

    // ── jwks_cache ───────────────────────────────────────────────────────────

    #[test]
    fn fresh_cache_with_no_data_is_not_fresh() {
        let cache = JwksCache::new(300);
        assert!(
            !cache.is_fresh(),
            "empty cache must not be considered fresh"
        );
    }
}
