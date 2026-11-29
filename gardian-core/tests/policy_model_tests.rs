//! Policy model: shared-path / restricted capabilities are default-deny (Gardian#39).

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use gardian_core::auth::{ApiKeyAuth, CallerIdentity};
use gardian_core::backend::SecretBackend;
use gardian_core::chain::Gardian;
use gardian_core::convention::{CapabilityConvention, CredentialResult, DegradationReason};
use gardian_core::error::{GardianError, Result};
use gardian_core::types::{SecretPath, SecretValue};

/// In-memory backend keyed by the exact secret path.
struct MapBackend(HashMap<String, String>);

#[async_trait]
impl SecretBackend for MapBackend {
    async fn get(&self, path: &SecretPath) -> Result<SecretValue> {
        self.0
            .get(&path.0)
            .map(|v| SecretValue(v.clone()))
            .ok_or_else(|| GardianError::SecretNotFound(path.0.clone()))
    }
    async fn list(&self, _prefix: &str) -> Result<Vec<SecretPath>> {
        Ok(vec![])
    }
}

const CONVENTION: &str = r#"
capabilities:
  shared_cap:
    secrets: [tok]
    scope: org
    secrets_path: "{org}/shared"
  gated_cap:
    secrets: [k]
    scope: org
    restricted: true
  plain:
    secrets: [k]
    scope: org
policies:
  - address: occitan/consumer
    allow: [shared_cap, gated_cap]
  - address: occitan/limited
    allow: [plain]
  - address: occitan/nothing
    allow: []
"#;

fn gardian() -> Gardian {
    let secrets = HashMap::from([
        (
            "occitan/shared/tok".to_string(),
            "shared-secret".to_string(),
        ),
        (
            "occitan/org/occitan/consumer/k".to_string(),
            "consumer-k".to_string(),
        ),
        (
            "occitan/org/other/thing/k".to_string(),
            "other-k".to_string(),
        ),
        (
            "occitan/org/occitan/limited/k".to_string(),
            "limited-k".to_string(),
        ),
    ]);
    Gardian::new_embedded(
        Arc::new(ApiKeyAuth::new(vec![("key".into(), "occitan".into())])),
        Arc::new(MapBackend(secrets)),
        CapabilityConvention::from_yaml(CONVENTION).unwrap(),
        "occitan".into(),
        3600,
        300,
    )
}

async fn resolve(g: &Gardian, address: &str, cap: &str) -> CredentialResult {
    let root = g
        .authenticate(CallerIdentity::ApiKey("key".into()))
        .await
        .unwrap();
    let tok = g
        .issue_agent_token(&root, &address.parse().unwrap())
        .await
        .unwrap();
    g.resolve_credentials(&tok, cap).await
}

fn assert_refused(r: CredentialResult) {
    match r {
        CredentialResult::Degraded(d) => {
            assert!(
                matches!(d[0].reason, DegradationReason::ScopeExceeded),
                "{:?}",
                d[0].reason
            )
        }
        other => panic!("expected ScopeExceeded, got {other:?}"),
    }
}

#[tokio::test]
async fn listed_identity_resolves_a_shared_path_capability() {
    let g = gardian();
    match resolve(&g, "occitan/consumer", "shared_cap").await {
        CredentialResult::Resolved(m) => assert_eq!(m["tok"].0, "shared-secret"),
        other => panic!("expected Resolved, got {other:?}"),
    }
}

#[tokio::test]
async fn identity_without_a_policy_is_refused_even_though_the_shared_secret_exists() {
    let g = gardian();
    assert_refused(resolve(&g, "other/thing", "shared_cap").await);
}

#[tokio::test]
async fn identity_whose_policy_omits_the_capability_is_refused() {
    let g = gardian();
    assert_refused(resolve(&g, "occitan/limited", "shared_cap").await);
}

#[tokio::test]
async fn restricted_flag_gives_default_deny_without_a_shared_path() {
    let g = gardian();
    // `other/thing` has the secret under its own path but no policy listing the capability
    assert_refused(resolve(&g, "other/thing", "gated_cap").await);
    assert!(matches!(
        resolve(&g, "occitan/consumer", "gated_cap").await,
        CredentialResult::Resolved(_)
    ));
}

#[tokio::test]
async fn stance_suffix_neither_bypasses_nor_breaks_the_policy() {
    let g = gardian();
    assert!(matches!(
        resolve(&g, "occitan/consumer+breaker", "shared_cap").await,
        CredentialResult::Resolved(_)
    ));
    assert_refused(resolve(&g, "occitan/consumerx", "shared_cap").await);
}

#[tokio::test]
async fn an_empty_allow_list_refuses_everything_even_unrestricted_capabilities() {
    let g = gardian();
    for cap in ["plain", "shared_cap", "gated_cap"] {
        assert_refused(resolve(&g, "occitan/nothing", cap).await);
    }
}

#[tokio::test]
async fn case_and_facet_variants_of_a_listed_identity_are_not_the_listed_identity() {
    let g = gardian();
    for variant in [
        "Occitan/Consumer",
        "occitan/Consumer",
        "occitan/consumer/x",
        "occitan/consumer-x",
    ] {
        assert_refused(resolve(&g, variant, "shared_cap").await);
    }
}

#[tokio::test]
async fn existing_unrestricted_capabilities_are_unchanged() {
    let g = gardian();
    // no policy, not restricted: resolved from the caller's own path as before
    match resolve(&g, "other/thing", "plain").await {
        CredentialResult::Resolved(m) => assert_eq!(m["k"].0, "other-k"),
        other => panic!("expected Resolved, got {other:?}"),
    }
    // a policy still only narrows
    assert_refused(resolve(&g, "occitan/limited", "gated_cap").await);
    assert!(matches!(
        resolve(&g, "occitan/limited", "plain").await,
        CredentialResult::Resolved(_)
    ));
}

#[test]
fn the_shipped_capabilities_keep_their_semantics() {
    let c = CapabilityConvention::from_file(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../conventions/capabilities.yaml"),
    )
    .unwrap();
    for cap in [
        "jira_access",
        "gitlab_access",
        "github_access",
        "mysql_read",
        "slack_webhook",
    ] {
        assert!(
            !c.get(cap).unwrap().is_restricted(),
            "{cap} must stay unrestricted"
        );
        assert!(c.is_permitted("some/unlisted/identity", cap), "{cap}");
    }
    assert!(c.is_permitted("occitan/farga-writer", "farga_write"));
    assert!(!c.is_permitted("occitan/farga-writer", "jira_access"));
}

#[test]
fn invalid_shared_paths_are_rejected_at_load() {
    for bad in ["../x", "/abs", "a//b", "a/./b", "", "a/b c", "a/..", "x\\y"] {
        let yaml = format!(
            "capabilities:\n  c:\n    secrets: [k]\n    scope: org\n    secrets_path: \"{bad}\"\n"
        );
        assert!(
            CapabilityConvention::from_yaml(&yaml).is_err(),
            "{bad:?} must be rejected"
        );
    }
    assert!(CapabilityConvention::from_yaml(
        "capabilities:\n  c:\n    secrets: [k]\n    scope: org\n    secrets_path: \"{org}/shared-1\"\n"
    )
    .is_ok());
}
