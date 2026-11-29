//! `farga_write` capability + per-address policy (Gardian#30).

use gardian_core::auth::{ApiKeyAuth, CallerIdentity};
use gardian_core::backend::EnvFileBackend;
use gardian_core::chain::Gardian;
use gardian_core::convention::{CapabilityConvention, CredentialResult, DegradationReason};
use std::io::Write;
use std::sync::Arc;
use tempfile::NamedTempFile;

const WRITER: &str = "occitan/farga-writer";
const WRITER_ENV: &str = "OCCITAN_ORG_OCCITAN_FARGA_WRITER";

fn shipped_convention() -> CapabilityConvention {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../conventions/capabilities.yaml");
    CapabilityConvention::from_file(&path).expect("shipped capabilities.yaml must load")
}

/// Env file seeded with the Farga write secret AND jira secrets under the writer's path, so a
/// denial can only come from the policy (not from missing secrets).
fn gardian_with(extra: &str) -> (Gardian, NamedTempFile) {
    let mut f = NamedTempFile::new().unwrap();
    writeln!(f, "{WRITER_ENV}_FARGA_API_TOKEN=farga-secret-xyz").unwrap();
    writeln!(f, "{WRITER_ENV}_JIRA_EMAIL=a@b.c").unwrap();
    writeln!(f, "{WRITER_ENV}_JIRA_API_TOKEN=jira-tok").unwrap();
    writeln!(f, "{WRITER_ENV}_GITHUB_TOKEN=gh-tok").unwrap();
    // an unrelated agent with its own jira secrets
    writeln!(f, "OCCITAN_ORG_FONDAMENT_APP_ARCHITECT_JIRA_EMAIL=x@y.z").unwrap();
    writeln!(f, "OCCITAN_ORG_FONDAMENT_APP_ARCHITECT_JIRA_API_TOKEN=t").unwrap();
    if !extra.is_empty() {
        writeln!(f, "{extra}").unwrap();
    }
    let g = Gardian::new_embedded(
        Arc::new(ApiKeyAuth::new(vec![("key".into(), "occitan".into())])),
        Arc::new(EnvFileBackend::new(f.path().to_path_buf())),
        shipped_convention(),
        "occitan".into(),
        3600,
        300,
    );
    (g, f)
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

fn assert_degraded(r: CredentialResult, cap: &str, scope_exceeded: bool) {
    match r {
        CredentialResult::Degraded(d) => {
            assert_eq!(d[0].capability, cap);
            assert_eq!(
                matches!(d[0].reason, DegradationReason::ScopeExceeded),
                scope_exceeded,
                "reason was {:?}",
                d[0].reason
            );
        }
        other => panic!("expected Degraded, got {other:?}"),
    }
}

#[tokio::test]
async fn shipped_convention_defines_farga_write_and_policy() {
    let c = shipped_convention();
    let def = c.get("farga_write").expect("farga_write defined");
    assert_eq!(def.secrets, vec!["farga_api_token".to_string()]);
    assert_eq!(def.scope, "org");
    assert!(c.is_allowed(WRITER, "farga_write"));
    assert!(!c.is_allowed(WRITER, "jira_access"));
    assert!(
        c.is_allowed("fondament/app-architect", "jira_access"),
        "unlisted addresses unchanged"
    );
}

#[tokio::test]
async fn farga_writer_resolves_farga_write() {
    let (g, _f) = gardian_with("");
    match resolve(&g, WRITER, "farga_write").await {
        CredentialResult::Resolved(m) => {
            assert_eq!(m.len(), 1);
            assert_eq!(m["farga_api_token"].0, "farga-secret-xyz");
        }
        other => panic!("expected Resolved, got {other:?}"),
    }
}

#[tokio::test]
async fn farga_writer_is_denied_every_other_capability() {
    let (g, _f) = gardian_with("");
    // secrets for these exist under the writer's own path: only the policy can deny them
    for cap in [
        "jira_access",
        "github_access",
        "gitlab_access",
        "mysql_read",
        "does_not_exist",
    ] {
        assert_degraded(resolve(&g, WRITER, cap).await, cap, true);
    }
}

#[tokio::test]
async fn stance_suffix_cannot_escape_the_policy() {
    let (g, _f) = gardian_with("");
    assert_degraded(
        resolve(&g, "occitan/farga-writer+breaker", "jira_access").await,
        "jira_access",
        true,
    );
}

#[tokio::test]
async fn other_identities_cannot_resolve_farga_write() {
    let (g, _f) = gardian_with("");
    // no secret under their path
    assert_degraded(
        resolve(&g, "fondament/app-architect", "farga_write").await,
        "farga_write",
        false,
    );
    // and they keep their normal capabilities
    assert!(matches!(
        resolve(&g, "fondament/app-architect", "jira_access").await,
        CredentialResult::Resolved(_)
    ));
}

#[test]
fn policy_referencing_undefined_capability_is_rejected() {
    let err = CapabilityConvention::from_yaml(
        "capabilities:\n  a:\n    secrets: [s]\n    scope: org\npolicies:\n  - address: x/y\n    allow: [b]\n",
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("undefined capability 'b'"),
        "{err}"
    );
}

#[test]
fn duplicate_policies_for_one_address_are_rejected() {
    let r = CapabilityConvention::from_yaml(
        "capabilities:\n  a:\n    secrets: [s]\n    scope: org\n  b:\n    secrets: [t]\n    scope: org\npolicies:\n  - address: x/y\n    allow: [a]\n  - address: x/y\n    allow: [b]\n",
    );
    // two entries for one address used to be unioned, silently widening access
    assert!(r.is_err());
}
