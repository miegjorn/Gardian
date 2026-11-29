//! `kind: github_app_token`: just-in-time GitHub App installation tokens (Gardian#39), tested
//! against a mock GitHub (local axum) with a throwaway RSA key. Uses the shipped
//! conventions/capabilities.yaml so the real `farga_docs_pr` definition and policy are exercised.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use chrono::{Duration, Utc};
use gardian_core::audit::{AuditEntry, AuditWriter};
use gardian_core::auth::ApiKeyAuth;
use gardian_core::backend::SecretBackend;
use gardian_core::chain::Gardian;
use gardian_core::convention::CapabilityConvention;
use gardian_core::error::{GardianError, Result};
use gardian_core::token_store::{MemoryTokenStore, TokenStore};
use gardian_core::types::{AgentToken, SecretPath, SecretValue, TokenId};
use gardian_server::{auth_mw::RootAuth, routes, state::AppState};
use http_body_util::BodyExt;
use tower::ServiceExt;

const TOKEN_VALUE: &str = "ghs_mocktoken_0123456789";
const BODY_MARKER: &str = "SECRETBODY-must-never-be-echoed";

// ── mock GitHub ──────────────────────────────────────────────────────────────────────────────

#[derive(Clone, Copy, PartialEq)]
#[repr(u8)]
enum Mode {
    Ok,
    Unprocessable,
    Unauthorized,
    NotFound,
    ServerError,
    BroaderPermissions,
    AllRepositories,
    Forbidden,
    TooManyRequests,
    Redirect,
    ExtraRepository,
    MetadataWrite,
    MissingSelection,
    MissingRepositories,
    EmptyPermissions,
    Oversized,
}

#[derive(Default, Clone)]
struct Captured {
    installation_id: String,
    headers: HashMap<String, String>,
    body: serde_json::Value,
}

struct Mock {
    hits: AtomicUsize,
    redirected_hits: AtomicUsize,
    mode: Mutex<Option<Mode>>,
    last: Mutex<Option<Captured>>,
}

async fn access_tokens(
    State(m): State<Arc<Mock>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> Response {
    m.hits.fetch_add(1, Ordering::SeqCst);
    let hdrs = headers
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string()))
        .collect();
    *m.last.lock().unwrap() = Some(Captured {
        installation_id: id,
        headers: hdrs,
        body,
    });
    let mode = m.mode.lock().unwrap().unwrap_or(Mode::Ok);
    let expires = (Utc::now() + Duration::hours(1)).to_rfc3339();
    let ok = |perms: serde_json::Value, selection: &str| {
        (
            StatusCode::CREATED,
            Json(serde_json::json!({
                "token": TOKEN_VALUE,
                "expires_at": expires,
                "permissions": perms,
                "repository_selection": selection,
                "repositories": [{"name": "Farga"}],
            })),
        )
            .into_response()
    };
    match mode {
        Mode::Ok => ok(
            serde_json::json!({"contents":"write","pull_requests":"write","metadata":"read"}),
            "selected",
        ),
        Mode::BroaderPermissions => ok(
            serde_json::json!({"contents":"write","pull_requests":"write","administration":"write"}),
            "selected",
        ),
        Mode::AllRepositories => ok(
            serde_json::json!({"contents":"write","pull_requests":"write"}),
            "all",
        ),
        Mode::ExtraRepository => (
            StatusCode::CREATED,
            Json(serde_json::json!({
                "token": TOKEN_VALUE, "expires_at": expires,
                "permissions": {"contents":"write","pull_requests":"write"},
                "repository_selection": "selected",
                "repositories": [{"name": "Farga"}, {"name": "Other"}],
            })),
        )
            .into_response(),
        Mode::MetadataWrite => ok(
            serde_json::json!({"contents":"write","pull_requests":"write","metadata":"write"}),
            "selected",
        ),
        Mode::MissingSelection => (
            StatusCode::CREATED,
            Json(serde_json::json!({
                "token": TOKEN_VALUE, "expires_at": expires,
                "permissions": {"contents":"write","pull_requests":"write"},
                "repositories": [{"name": "Farga"}],
            })),
        )
            .into_response(),
        Mode::MissingRepositories => (
            StatusCode::CREATED,
            Json(serde_json::json!({
                "token": TOKEN_VALUE, "expires_at": expires,
                "permissions": {"contents":"write","pull_requests":"write"},
                "repository_selection": "selected",
            })),
        )
            .into_response(),
        Mode::EmptyPermissions => ok(serde_json::json!({}), "selected"),
        Mode::Oversized => (
            StatusCode::CREATED,
            format!("{{\"token\":\"{}\"}}", "x".repeat(200 * 1024)),
        )
            .into_response(),
        Mode::Forbidden => (StatusCode::FORBIDDEN, BODY_MARKER).into_response(),
        Mode::TooManyRequests => (StatusCode::TOO_MANY_REQUESTS, BODY_MARKER).into_response(),
        Mode::Redirect => (
            StatusCode::TEMPORARY_REDIRECT,
            [("location", "/redirected")],
            BODY_MARKER,
        )
            .into_response(),
        Mode::Unprocessable => (StatusCode::UNPROCESSABLE_ENTITY, BODY_MARKER).into_response(),
        Mode::Unauthorized => (StatusCode::UNAUTHORIZED, BODY_MARKER).into_response(),
        Mode::NotFound => (StatusCode::NOT_FOUND, BODY_MARKER).into_response(),
        Mode::ServerError => (StatusCode::INTERNAL_SERVER_ERROR, BODY_MARKER).into_response(),
    }
}

async fn redirected(State(m): State<Arc<Mock>>) -> Response {
    m.redirected_hits.fetch_add(1, Ordering::SeqCst);
    (StatusCode::CREATED, "followed the redirect").into_response()
}

async fn start_mock(mode: Mode) -> (String, Arc<Mock>) {
    let mock = Arc::new(Mock {
        hits: AtomicUsize::new(0),
        redirected_hits: AtomicUsize::new(0),
        mode: Mutex::new(Some(mode)),
        last: Mutex::new(None),
    });
    let app = Router::new()
        .route("/app/installations/:id/access_tokens", post(access_tokens))
        .route("/redirected", post(redirected).get(redirected))
        .with_state(mock.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (base, mock)
}

// ── fixtures ─────────────────────────────────────────────────────────────────────────────────

fn openssl(args: &[&str], stdin: Option<&[u8]>) -> Option<Vec<u8>> {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let mut c = Command::new("openssl")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    if let Some(i) = stdin {
        c.stdin.take()?.write_all(i).ok()?;
    }
    let o = c.wait_with_output().ok()?;
    o.status.success().then_some(o.stdout)
}

/// Counting in-memory secret backend.
struct Secrets {
    map: HashMap<String, String>,
    reads: Arc<AtomicUsize>,
}

#[async_trait]
impl SecretBackend for Secrets {
    async fn get(&self, path: &SecretPath) -> Result<SecretValue> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.map
            .get(&path.0)
            .map(|v| SecretValue(v.clone()))
            .ok_or_else(|| GardianError::SecretNotFound(path.0.clone()))
    }
    async fn list(&self, _prefix: &str) -> Result<Vec<SecretPath>> {
        Ok(vec![])
    }
}

#[derive(Default)]
struct Capture(Mutex<Vec<AuditEntry>>);

#[async_trait]
impl AuditWriter for Capture {
    async fn write(&self, e: AuditEntry) -> Result<()> {
        self.0.lock().unwrap().push(e);
        Ok(())
    }
}

/// Succeeds for the `Attempt` entry and fails for every other entry (the result).
#[derive(Default)]
struct FailAfterAttempt(Mutex<Vec<AuditEntry>>);

#[async_trait]
impl AuditWriter for FailAfterAttempt {
    async fn write(&self, e: AuditEntry) -> Result<()> {
        if matches!(e.outcome, gardian_core::types::AuditOutcome::Attempt) {
            self.0.lock().unwrap().push(e);
            Ok(())
        } else {
            Err(GardianError::Io("disk full".into()))
        }
    }
}

/// An audit writer that always fails.
struct FailingAudit;

#[async_trait]
impl AuditWriter for FailingAudit {
    async fn write(&self, _e: AuditEntry) -> Result<()> {
        Err(GardianError::Io("disk full".into()))
    }
}

struct Env {
    state: AppState,
    reads: Arc<AtomicUsize>,
    audit: Arc<Capture>,
    pem: String,
}

const OPTIMIZER: &str = "optimizer-tok";
const OTHER: &str = "other-tok";
const WRITER: &str = "writer-tok";

async fn setup(api_base: &str, include_key: bool) -> Option<Env> {
    let pem = String::from_utf8(openssl(&["genrsa", "2048"], None).or_else(|| {
        // A green run must never mean "zero assertions": CI must have openssl.
        assert!(std::env::var("CI").is_err(), "openssl is required in CI");
        eprintln!("skipped: openssl not available");
        None
    })?)
    .unwrap();
    let reads = Arc::new(AtomicUsize::new(0));
    let mut map = HashMap::from([
        (
            "occitan/farga-github-app-id".to_string(),
            "12345".to_string(),
        ),
        (
            "occitan/farga-github-app-installation-id".to_string(),
            "777".to_string(),
        ),
        // a static capability for the "existing behaviour unchanged" test
        (
            "occitan/org/other/thing/github_token".to_string(),
            "static-gh-token".to_string(),
        ),
    ]);
    if include_key {
        map.insert(
            "occitan/farga-github-app-private-key".to_string(),
            pem.clone(),
        );
    }
    let convention = CapabilityConvention::from_file(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../conventions/capabilities.yaml"),
    )
    .unwrap();
    let gardian = Gardian::new_embedded(
        Arc::new(ApiKeyAuth::new(vec![])),
        Arc::new(Secrets {
            map,
            reads: reads.clone(),
        }),
        convention,
        "occitan".into(),
        3600,
        300,
    )
    .try_with_github_api_base(api_base, true)
    .unwrap();

    let tokens = Arc::new(MemoryTokenStore::new());
    for (value, address) in [
        (OPTIMIZER, "occitan/farga-optimizer"),
        (OTHER, "other/thing"),
        (WRITER, "occitan/farga-writer"),
        ("case-tok", "Occitan/Farga-Optimizer"),
        ("facet-tok", "occitan/farga-optimizer/x"),
        ("suffix-tok", "occitan/farga-optimizerx"),
        ("stance-tok", "occitan/farga-optimizer+breaker"),
    ] {
        tokens
            .put_agent(
                &AgentToken {
                    id: TokenId::new(),
                    value: value.into(),
                    address: address.parse().unwrap(),
                    issued_at: Utc::now(),
                    expires_at: Utc::now() + Duration::seconds(600),
                },
                None,
            )
            .await
            .unwrap();
    }
    let audit = Arc::new(Capture::default());
    let state = AppState {
        gardian: Arc::new(gardian),
        audit: audit.clone(),
        tokens,
        oidc: None,
    };
    Some(Env {
        state,
        reads,
        audit,
        pem,
    })
}

async fn resolve(env: &Env, agent_token: &str, cap: &str) -> (StatusCode, serde_json::Value) {
    let req = axum::http::Request::builder()
        .method("POST")
        .uri("/credentials/resolve")
        .header("content-type", "application/json")
        .body(axum::body::Body::from(
            serde_json::json!({"agent_token": agent_token, "capability": cap}).to_string(),
        ))
        .unwrap();
    let res = routes::router(env.state.clone(), RootAuth::from_env())
        .oneshot(req)
        .await
        .unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or_default())
}

// ── tests ────────────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn mints_a_narrow_token_and_returns_the_agreed_shape() {
    let (base, mock) = start_mock(Mode::Ok).await;
    let Some(env) = setup(&base, true).await else {
        return;
    };
    let t0 = Utc::now().timestamp();
    let (st, body) = resolve(&env, OPTIMIZER, "farga_docs_pr").await;
    let t1 = Utc::now().timestamp();

    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "resolved");
    assert_eq!(body["credentials"]["github_token"], TOKEN_VALUE);
    assert_eq!(
        body["credentials"].as_object().unwrap().len(),
        1,
        "only github_token"
    );
    let exp = chrono::DateTime::parse_from_rfc3339(body["expires_at"].as_str().unwrap()).unwrap();
    assert!(exp > Utc::now(), "expires_at must be in the future");

    // what Gardian actually sent to GitHub
    assert_eq!(mock.hits.load(Ordering::SeqCst), 1);
    let c = mock.last.lock().unwrap().clone().unwrap();
    assert_eq!(c.installation_id, "777");
    assert_eq!(
        c.body,
        serde_json::json!({
            "repositories": ["Farga"],
            "permissions": {"contents": "write", "pull_requests": "write"}
        }),
        "the token must be narrowed to Farga and the two permissions"
    );
    assert_eq!(c.headers["accept"], "application/vnd.github+json");
    assert_eq!(c.headers["x-github-api-version"], "2022-11-28");
    assert!(c.headers["user-agent"].contains("gardian"));

    // the JWT is RS256, signed with the App key, iss = App ID, short-lived
    let jwt = c.headers["authorization"]
        .strip_prefix("Bearer ")
        .expect("bearer")
        .to_string();
    let public = openssl(&["rsa", "-pubout"], Some(env.pem.as_bytes())).unwrap();
    let mut v = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::RS256);
    v.validate_aud = false;
    v.set_required_spec_claims(&["exp", "iss"]);
    let data = jsonwebtoken::decode::<serde_json::Value>(
        &jwt,
        &jsonwebtoken::DecodingKey::from_rsa_pem(&public).unwrap(),
        &v,
    )
    .expect("JWT must verify with the App public key");
    assert_eq!(data.claims["iss"], "12345");
    let (iat, exp) = (
        data.claims["iat"].as_i64().unwrap(),
        data.claims["exp"].as_i64().unwrap(),
    );
    assert_eq!(
        exp - iat,
        600,
        "JWT must be valid for exactly 10 min counting the 60 s backdate"
    );
    assert!(
        iat >= t0 - 60 - 1 && iat <= t1 - 60 + 1,
        "iat must be now - 60 s (clock-skew allowance), got {iat} vs {t0}..{t1}"
    );
    assert!(
        exp > Utc::now().timestamp(),
        "the JWT must not already be expired"
    );
}

#[tokio::test]
async fn audit_records_app_repo_and_permissions_but_never_the_token_or_key() {
    let (base, _mock) = start_mock(Mode::Ok).await;
    let Some(env) = setup(&base, true).await else {
        return;
    };
    resolve(&env, OPTIMIZER, "farga_docs_pr").await;

    let all = env.audit.0.lock().unwrap().clone();
    // an attempt is written BEFORE GitHub is contacted, then the result
    assert_eq!(all.len(), 2);
    assert!(
        matches!(all[0].outcome, gardian_core::types::AuditOutcome::Attempt),
        "{:?}",
        all[0].outcome
    );
    assert!(
        all[0].minted.is_none(),
        "an attempt carries no mint details"
    );
    assert!(
        matches!(all[1].outcome, gardian_core::types::AuditOutcome::Resolved),
        "{:?}",
        all[1].outcome
    );
    let entries = [all[1].clone()];
    let m = entries[0].minted.as_ref().expect("mint must be audited");
    assert_eq!(m.provider, "github_app");
    assert_eq!(m.app_id, "12345");
    assert_eq!(m.installation_id, "777");
    assert_eq!(m.repositories, vec!["Farga".to_string()]);
    assert_eq!(m.permissions["contents"], "write");
    assert_eq!(m.permissions["pull_requests"], "write");
    assert_eq!(entries[0].capability, "farga_docs_pr");
    let line = serde_json::to_string(&entries[0]).unwrap();
    assert!(!line.contains(TOKEN_VALUE), "token in audit");
    assert!(
        !line.contains("PRIVATE KEY") && !line.contains(env.pem.lines().nth(1).unwrap()),
        "key in audit"
    );
    assert_eq!(
        entries[0].secret_paths,
        vec![
            "occitan/farga-github-app-id".to_string(),
            "occitan/farga-github-app-installation-id".to_string(),
            "occitan/farga-github-app-private-key".to_string(),
        ],
        "the shared paths read must be audited"
    );
}

#[tokio::test]
async fn an_identity_without_the_policy_is_refused_before_any_secret_or_github_access() {
    let (base, mock) = start_mock(Mode::Ok).await;
    let Some(env) = setup(&base, true).await else {
        return;
    };

    for who in [OTHER, WRITER] {
        // OTHER: no policy at all. WRITER: has a policy, but not for this capability.
        let (st, body) = resolve(&env, who, "farga_docs_pr").await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body["status"], "degraded", "{who}");
        assert!(body["credentials"].as_object().unwrap().is_empty());
        assert!(
            body["motd"].as_str().unwrap().contains("scope exceeded"),
            "{body}"
        );
        assert!(body.get("expires_at").is_none());
    }
    assert_eq!(
        mock.hits.load(Ordering::SeqCst),
        0,
        "GitHub must not be contacted"
    );
    assert_eq!(
        env.reads.load(Ordering::SeqCst),
        0,
        "no secret may be read for a refused identity"
    );
}

#[tokio::test]
async fn the_optimizer_cannot_resolve_anything_else() {
    let (base, mock) = start_mock(Mode::Ok).await;
    let Some(env) = setup(&base, true).await else {
        return;
    };
    for cap in ["github_access", "jira_access", "farga_write"] {
        let (_, body) = resolve(&env, OPTIMIZER, cap).await;
        assert_eq!(body["status"], "degraded", "{cap}");
        assert!(
            body["motd"].as_str().unwrap().contains("scope exceeded"),
            "{cap}: {body}"
        );
    }
    assert_eq!(mock.hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn existing_static_capabilities_are_unchanged_over_http() {
    let (base, _mock) = start_mock(Mode::Ok).await;
    let Some(env) = setup(&base, true).await else {
        return;
    };
    let (st, body) = resolve(&env, OTHER, "github_access").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["status"], "resolved");
    assert_eq!(body["credentials"]["github_token"], "static-gh-token");
    assert!(
        body.get("expires_at").is_none(),
        "static capabilities carry no expires_at"
    );
}

#[tokio::test]
async fn github_422_is_degraded_with_a_clear_static_reason_and_no_body_echo() {
    let (base, _mock) = start_mock(Mode::Unprocessable).await;
    let Some(env) = setup(&base, true).await else {
        return;
    };
    let (st, body) = resolve(&env, OPTIMIZER, "farga_docs_pr").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["status"], "degraded");
    let motd = body["motd"].as_str().unwrap();
    assert!(motd.contains("upstream rejected"), "{motd}");
    assert!(motd.contains("HTTP 422"), "{motd}");
    assert!(
        !body.to_string().contains(BODY_MARKER),
        "response body of GitHub was echoed"
    );
    assert!(!body.to_string().contains(TOKEN_VALUE));
}

#[tokio::test]
async fn github_failures_fail_closed_with_503_and_leak_nothing() {
    for mode in [
        Mode::Unauthorized,
        Mode::NotFound,
        Mode::ServerError,
        Mode::BroaderPermissions,
        Mode::AllRepositories,
    ] {
        let (base, _mock) = start_mock(mode).await;
        let Some(env) = setup(&base, true).await else {
            return;
        };
        let (st, body) = resolve(&env, OPTIMIZER, "farga_docs_pr").await;
        assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
        assert!(!body.to_string().contains(BODY_MARKER) && !body.to_string().contains(TOKEN_VALUE));
        // nothing was minted, so nothing is audited as minted
        assert!(env
            .audit
            .0
            .lock()
            .unwrap()
            .iter()
            .all(|e| e.minted.is_none()));
    }
}

#[tokio::test]
async fn unreachable_github_is_503() {
    // nothing listens on port 1
    let Some(env) = setup("http://127.0.0.1:1", true).await else {
        return;
    };
    let (st, _) = resolve(&env, OPTIMIZER, "farga_docs_pr").await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn a_missing_app_secret_is_a_degraded_secret_not_found_and_github_is_not_called() {
    let (base, mock) = start_mock(Mode::Ok).await;
    let Some(env) = setup(&base, false).await else {
        return;
    };
    let (st, body) = resolve(&env, OPTIMIZER, "farga_docs_pr").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["status"], "degraded");
    assert!(body["motd"].as_str().unwrap().contains("secret not found"));
    assert_eq!(mock.hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn an_invalid_private_key_is_503_without_calling_github() {
    let (base, mock) = start_mock(Mode::Ok).await;
    let Some(mut env) = setup(&base, true).await else {
        return;
    };
    // swap in a backend whose key is garbage
    let convention = CapabilityConvention::from_file(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../conventions/capabilities.yaml"),
    )
    .unwrap();
    let map = HashMap::from([
        (
            "occitan/farga-github-app-id".to_string(),
            "12345".to_string(),
        ),
        (
            "occitan/farga-github-app-installation-id".to_string(),
            "777".to_string(),
        ),
        (
            "occitan/farga-github-app-private-key".to_string(),
            "not a pem".to_string(),
        ),
    ]);
    env.state.gardian = Arc::new(
        Gardian::new_embedded(
            Arc::new(ApiKeyAuth::new(vec![])),
            Arc::new(Secrets {
                map,
                reads: env.reads.clone(),
            }),
            convention,
            "occitan".into(),
            3600,
            300,
        )
        .try_with_github_api_base(&base, true)
        .unwrap(),
    );
    let (st, body) = resolve(&env, OPTIMIZER, "farga_docs_pr").await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
    assert!(!body.to_string().contains("not a pem"));
    assert_eq!(mock.hits.load(Ordering::SeqCst), 0);
}

/// Reusing the existing `guilhem-bot` App is a YAML-only change (the three secret names), no code.
#[tokio::test]
async fn reusing_guilhem_bot_credentials_is_a_yaml_only_change() {
    let (base, mock) = start_mock(Mode::Ok).await;
    let Some(mut env) = setup(&base, true).await else {
        return;
    };
    let shipped = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../conventions/capabilities.yaml"),
    )
    .unwrap();
    let edited = shipped
        .replace(
            "app_id_secret: farga-github-app-id",
            "app_id_secret: github-app-id",
        )
        .replace(
            "installation_id_secret: farga-github-app-installation-id",
            "installation_id_secret: github-app-installation-id",
        )
        .replace(
            "private_key_secret: farga-github-app-private-key",
            "private_key_secret: github-app-private-key",
        );
    assert_ne!(shipped, edited);
    let map = HashMap::from([
        ("occitan/github-app-id".to_string(), "999".to_string()),
        (
            "occitan/github-app-installation-id".to_string(),
            "888".to_string(),
        ),
        (
            "occitan/github-app-private-key".to_string(),
            env.pem.clone(),
        ),
    ]);
    env.state.gardian = Arc::new(
        Gardian::new_embedded(
            Arc::new(ApiKeyAuth::new(vec![])),
            Arc::new(Secrets {
                map,
                reads: env.reads.clone(),
            }),
            CapabilityConvention::from_yaml(&edited).unwrap(),
            "occitan".into(),
            3600,
            300,
        )
        .try_with_github_api_base(&base, true)
        .unwrap(),
    );
    let (st, body) = resolve(&env, OPTIMIZER, "farga_docs_pr").await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "resolved");
    let c = mock.last.lock().unwrap().clone().unwrap();
    assert_eq!(
        c.installation_id, "888",
        "uses the guilhem-bot installation id"
    );
}

// ── mutation-resistance: each of these would pass if the corresponding check were removed ────

#[tokio::test]
async fn redirects_are_not_followed() {
    let (base, mock) = start_mock(Mode::Redirect).await;
    let Some(env) = setup(&base, true).await else {
        return;
    };
    let (st, _) = resolve(&env, OPTIMIZER, "farga_docs_pr").await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        mock.redirected_hits.load(Ordering::SeqCst),
        0,
        "a redirect must not be followed"
    );
}

#[tokio::test]
async fn every_over_broad_or_incomplete_answer_is_refused() {
    for mode in [
        Mode::ExtraRepository,
        Mode::MetadataWrite,
        Mode::MissingSelection,
        Mode::MissingRepositories,
        Mode::EmptyPermissions,
        Mode::Oversized,
        Mode::Forbidden,
        Mode::TooManyRequests,
    ] {
        let (base, _mock) = start_mock(mode).await;
        let Some(env) = setup(&base, true).await else {
            return;
        };
        let (st, body) = resolve(&env, OPTIMIZER, "farga_docs_pr").await;
        assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "mode {}", mode as u8);
        assert!(
            !body.to_string().contains(TOKEN_VALUE),
            "the token must never be returned"
        );
    }
}

#[tokio::test]
async fn padded_ids_and_crlf_keys_still_mint() {
    let (base, mock) = start_mock(Mode::Ok).await;
    let Some(mut env) = setup(&base, true).await else {
        return;
    };
    let convention = CapabilityConvention::from_file(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../conventions/capabilities.yaml"),
    )
    .unwrap();
    let map = HashMap::from([
        (
            "occitan/farga-github-app-id".to_string(),
            " 12345\n".to_string(),
        ),
        (
            "occitan/farga-github-app-installation-id".to_string(),
            "777\r\n".to_string(),
        ),
        (
            "occitan/farga-github-app-private-key".to_string(),
            env.pem.replace('\n', "\r\n"),
        ),
    ]);
    env.state.gardian = Arc::new(
        Gardian::new_embedded(
            Arc::new(ApiKeyAuth::new(vec![])),
            Arc::new(Secrets {
                map,
                reads: env.reads.clone(),
            }),
            convention,
            "occitan".into(),
            3600,
            300,
        )
        .try_with_github_api_base(&base, true)
        .unwrap(),
    );
    let (st, body) = resolve(&env, OPTIMIZER, "farga_docs_pr").await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(
        mock.last.lock().unwrap().clone().unwrap().installation_id,
        "777"
    );
}

#[tokio::test]
async fn identity_variants_are_not_the_listed_identity() {
    let (base, mock) = start_mock(Mode::Ok).await;
    let Some(env) = setup(&base, true).await else {
        return;
    };
    // case, facet and suffix variants are different identities and are refused
    for who in ["case-tok", "facet-tok", "suffix-tok"] {
        let (_, body) = resolve(&env, who, "farga_docs_pr").await;
        assert_eq!(body["status"], "degraded", "{who}");
        assert!(
            body["motd"].as_str().unwrap().contains("scope exceeded"),
            "{who}"
        );
    }
    assert_eq!(mock.hits.load(Ordering::SeqCst), 0);
    // refused variants leave only a `Denied` entry: they never reach the attempt step
    {
        let entries = env.audit.0.lock().unwrap();
        assert_eq!(entries.len(), 3);
        assert!(entries
            .iter()
            .all(|e| matches!(e.outcome, gardian_core::types::AuditOutcome::Denied)));
    }
    // a stance on the listed identity is the same identity
    let (_, body) = resolve(&env, "stance-tok", "farga_docs_pr").await;
    assert_eq!(body["status"], "resolved");
    // addresses with spaces or traversal cannot even be constructed
    for bad in [" occitan/farga-optimizer", "occitan/../farga-optimizer"] {
        assert!(
            bad.parse::<gardian_core::address::CompositionAddress>()
                .is_err(),
            "{bad:?}"
        );
    }
}

#[tokio::test]
async fn refusals_and_failures_are_audited_with_the_right_outcome() {
    let (base, _mock) = start_mock(Mode::ServerError).await;
    let Some(env) = setup(&base, true).await else {
        return;
    };
    resolve(&env, OTHER, "farga_docs_pr").await; // refused by policy
    resolve(&env, OPTIMIZER, "farga_docs_pr").await; // GitHub 5xx -> 503
    let entries = env.audit.0.lock().unwrap().clone();
    // refused identity: only Denied (no attempt, it never reaches a mint);
    // permitted identity: Attempt, then Unavailable when GitHub fails
    assert_eq!(entries.len(), 3);
    assert!(
        matches!(
            entries[0].outcome,
            gardian_core::types::AuditOutcome::Denied
        ),
        "{:?}",
        entries[0].outcome
    );
    assert!(
        matches!(
            entries[1].outcome,
            gardian_core::types::AuditOutcome::Attempt
        ),
        "{:?}",
        entries[1].outcome
    );
    assert!(
        matches!(
            entries[2].outcome,
            gardian_core::types::AuditOutcome::Unavailable
        ),
        "{:?}",
        entries[2].outcome
    );
    assert!(entries.iter().all(|e| e.minted.is_none()));
    let all = serde_json::to_string(&entries).unwrap();
    assert!(!all.contains(BODY_MARKER) && !all.contains(TOKEN_VALUE));
}

#[tokio::test]
async fn if_the_audit_cannot_be_written_github_is_not_even_contacted() {
    let (base, mock) = start_mock(Mode::Ok).await;
    let Some(mut env) = setup(&base, true).await else {
        return;
    };
    env.state.audit = Arc::new(FailingAudit);
    let (st, body) = resolve(&env, OPTIMIZER, "farga_docs_pr").await;
    assert_eq!(st, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(
        !body.to_string().contains(TOKEN_VALUE),
        "no token may be returned"
    );
    assert_eq!(
        mock.hits.load(Ordering::SeqCst),
        0,
        "the attempt is audited first: with a dead audit sink nothing is minted at all"
    );
}

#[tokio::test]
async fn if_the_result_audit_fails_after_the_attempt_no_token_is_returned() {
    let (base, mock) = start_mock(Mode::Ok).await;
    let Some(mut env) = setup(&base, true).await else {
        return;
    };
    let audit = Arc::new(FailAfterAttempt::default());
    env.state.audit = audit.clone();
    let (st, body) = resolve(&env, OPTIMIZER, "farga_docs_pr").await;
    assert_eq!(st, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(
        !body.to_string().contains(TOKEN_VALUE),
        "a minted token must not be returned when its result cannot be audited"
    );
    assert_eq!(
        mock.hits.load(Ordering::SeqCst),
        1,
        "the attempt was recorded, so GitHub was called and the token discarded"
    );
    assert_eq!(
        audit.0.lock().unwrap().len(),
        1,
        "only the attempt was recorded"
    );
}

/// Static capabilities are untouched by the new audit behaviour: exactly one entry, and a dead
/// audit sink still does not stop them (deliberate non-change).
#[tokio::test]
async fn static_capabilities_leave_exactly_one_entry_and_survive_a_dead_sink() {
    let (base, mock) = start_mock(Mode::Ok).await;
    let Some(mut env) = setup(&base, true).await else {
        return;
    };
    let (st, body) = resolve(&env, OTHER, "github_access").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["status"], "resolved");
    {
        let entries = env.audit.0.lock().unwrap();
        assert_eq!(entries.len(), 1, "no Attempt entry for a static capability");
        assert!(matches!(
            entries[0].outcome,
            gardian_core::types::AuditOutcome::Resolved
        ));
        assert!(entries[0].minted.is_none());
    }
    env.state.audit = Arc::new(FailingAudit);
    let (st, body) = resolve(&env, OTHER, "github_access").await;
    assert_eq!(
        st,
        StatusCode::OK,
        "a dead audit sink must not break static capabilities"
    );
    assert_eq!(body["status"], "resolved");
    assert_eq!(
        mock.hits.load(Ordering::SeqCst),
        0,
        "GitHub is never involved"
    );
}
