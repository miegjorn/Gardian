//! RootToken issuance is audited with the subject linked to the token id (Gardian#28).

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::{routing::get, Json, Router};
use base64::Engine;
use gardian_core::audit::{AdminAuditEntry, AuditEntry, AuditWriter};
use gardian_core::auth::{ApiKeyAuth, OidcAuth, OidcPolicy};
use gardian_core::backend::EnvFileBackend;
use gardian_core::chain::Gardian;
use gardian_core::convention::CapabilityConvention;
use gardian_core::error::{GardianError, Result};
use gardian_core::token_store::MemoryTokenStore;
use gardian_server::{auth_mw::RootAuth, routes, state::AppState};
use http_body_util::BodyExt;
use tower::ServiceExt;

#[derive(Default)]
struct Capture {
    entries: Mutex<Vec<AdminAuditEntry>>,
    fail: bool,
}

#[async_trait]
impl AuditWriter for Capture {
    async fn write(&self, _e: AuditEntry) -> Result<()> {
        Ok(())
    }
    async fn write_admin(&self, e: AdminAuditEntry) -> Result<()> {
        if self.fail {
            return Err(GardianError::Io("disk full".into()));
        }
        self.entries.lock().unwrap().push(e);
        Ok(())
    }
}

fn state(oidc: Option<Arc<OidcAuth>>, audit: Arc<Capture>) -> (AppState, tempfile::NamedTempFile) {
    let f = tempfile::NamedTempFile::new().unwrap();
    let s = AppState {
        gardian: Arc::new(Gardian::new_embedded(
            Arc::new(ApiKeyAuth::new(vec![("good-key".into(), "occitan".into())])),
            Arc::new(EnvFileBackend::new(f.path().to_path_buf())),
            CapabilityConvention::from_yaml("capabilities: {}").unwrap(),
            "occitan".into(),
            3600,
            300,
        )),
        audit,
        tokens: Arc::new(MemoryTokenStore::new()),
        oidc,
    };
    (s, f)
}

async fn post(
    state: AppState,
    uri: &str,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let req = Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let res = routes::router(state, RootAuth::from_env())
        .oneshot(req)
        .await
        .unwrap();
    let st = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (st, serde_json::from_slice(&bytes).unwrap_or_default())
}

#[tokio::test]
async fn api_key_issuance_is_audited_without_the_key_or_token_value() {
    let audit = Arc::new(Capture::default());
    let (s, _f) = state(None, audit.clone());
    let (st, body) = post(s, "/auth", serde_json::json!({"api_key": "good-key"})).await;
    assert_eq!(st, StatusCode::OK);
    let e = audit.entries.lock().unwrap().clone();
    assert_eq!(e.len(), 1);
    assert_eq!(e[0].outcome, "issued");
    assert_eq!(e[0].auth_method.as_deref(), Some("api_key"));
    assert_eq!(e[0].token_id.as_ref().unwrap().0, body["token_id"]);
    assert_eq!(e[0].scopes.as_deref(), Some("occitan"));
    let line = serde_json::to_string(&e[0]).unwrap();
    assert!(!line.contains("good-key") && !line.contains(body["value"].as_str().unwrap()));
}

#[tokio::test]
async fn failed_api_key_is_audited_as_denied_without_the_presented_key() {
    let audit = Arc::new(Capture::default());
    let (s, _f) = state(None, audit.clone());
    let (st, _) = post(s, "/auth", serde_json::json!({"api_key": "wrong-key-123"})).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let e = audit.entries.lock().unwrap().clone();
    assert_eq!(e.len(), 1);
    assert_eq!(e[0].outcome, "denied");
    assert!(e[0].token_id.is_none());
    assert!(!serde_json::to_string(&e[0])
        .unwrap()
        .contains("wrong-key-123"));
}

#[tokio::test]
async fn no_audit_no_root_token() {
    let audit = Arc::new(Capture {
        fail: true,
        ..Default::default()
    });
    let (s, _f) = state(None, audit);
    let (st, body) = post(s, "/auth", serde_json::json!({"api_key": "good-key"})).await;
    assert_eq!(st, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(body.get("value").is_none(), "no token may be returned");
}

#[tokio::test]
async fn malformed_oidc_token_is_denied_and_audited_without_echoing_it() {
    let policy = OidcPolicy::from_yaml(
        "issuer: \"https://auth.example.com/\"\naudience: gardian\njwks_ttl_seconds: 300\nrules: []\n",
    )
    .unwrap();
    let audit = Arc::new(Capture::default());
    let (s, _f) = state(Some(Arc::new(OidcAuth::new(policy, 3600))), audit.clone());
    let (st, _) = post(
        s,
        "/authorize",
        serde_json::json!({"id_token": "bad.jwt.value"}),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let e = audit.entries.lock().unwrap().clone();
    assert_eq!(e.len(), 1);
    assert_eq!(e[0].outcome, "denied");
    assert_eq!(e[0].auth_method.as_deref(), Some("oidc"));
    assert!(
        e[0].subject.is_none(),
        "claims of an unvalidated token are never recorded"
    );
    assert!(!serde_json::to_string(&e[0])
        .unwrap()
        .contains("bad.jwt.value"));
}

// ── real OIDC success path: throwaway RSA key + local JWKS ────────────────────────────────────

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

#[tokio::test]
async fn oidc_issuance_links_validated_subject_to_token_id() {
    let Some(pem) = openssl(&["genrsa", "2048"], None) else {
        eprintln!("skipped: openssl not available");
        return;
    };
    // modulus (hex) -> base64url; exponent is 65537 (AQAB)
    let modulus =
        String::from_utf8(openssl(&["rsa", "-noout", "-modulus"], Some(&pem)).unwrap()).unwrap();
    let hex = modulus.trim().trim_start_matches("Modulus=");
    let n_bytes: Vec<u8> = (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let jwks = serde_json::json!({"keys": [{
        "kty": "RSA", "use": "sig", "alg": "RS256", "kid": "k1",
        "n": b64.encode(n_bytes), "e": "AQAB"
    }]});

    let app = Router::new().route(
        "/application/o/gardian/.well-known/jwks.json",
        get(move || {
            let j = jwks.clone();
            async move { Json(j) }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!(
        "http://{}/application/o/gardian/",
        listener.local_addr().unwrap()
    );
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
    header.kid = Some("k1".into());
    let exp = chrono::Utc::now().timestamp() + 1800;
    let jwt = jsonwebtoken::encode(
        &header,
        &serde_json::json!({"sub": "subject-42", "iss": issuer, "aud": "gardian",
                            "exp": exp, "groups": ["occitan-admins"]}),
        &jsonwebtoken::EncodingKey::from_rsa_pem(&pem).unwrap(),
    )
    .unwrap();

    let policy = OidcPolicy::from_yaml(&format!(
        "issuer: \"{issuer}\"\naudience: gardian\njwks_ttl_seconds: 300\nrules:\n  - match: {{claim: groups, value: occitan-admins}}\n    grant: [\"*\"]\n"
    ))
    .unwrap();
    let audit = Arc::new(Capture::default());
    let (s, _f) = state(Some(Arc::new(OidcAuth::new(policy, 3600))), audit.clone());
    let (st, body) = post(s, "/authorize", serde_json::json!({"id_token": jwt})).await;
    assert_eq!(st, StatusCode::OK, "{body}");

    let e = audit.entries.lock().unwrap().clone();
    assert_eq!(e.len(), 1, "exactly one record per issuance");
    assert_eq!(e[0].outcome, "issued");
    assert_eq!(e[0].subject.as_deref(), Some("subject-42"), "validated sub");
    assert_eq!(
        e[0].token_id.as_ref().unwrap().0,
        body["token_id"],
        "linked to token_id"
    );
    assert_eq!(e[0].scopes.as_deref(), Some("*"));
    assert!(e[0].expires_at.is_some());
    assert!(!e[0].request_id.is_empty());
    let line = serde_json::to_string(&e[0]).unwrap();
    assert!(
        !line.contains(body["value"].as_str().unwrap()),
        "token value in audit"
    );
    assert!(!line.contains(&jwt), "id token in audit");
}
