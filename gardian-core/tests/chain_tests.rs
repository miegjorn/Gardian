use gardian_core::auth::{ApiKeyAuth, CallerIdentity};
use gardian_core::backend::EnvFileBackend;
use gardian_core::chain::Gardian;
use gardian_core::convention::CapabilityConvention;
use std::io::Write;
use std::sync::Arc;
use tempfile::NamedTempFile;

fn test_convention() -> CapabilityConvention {
    CapabilityConvention::from_yaml(
        r#"
capabilities:
  jira_access:
    secrets: [jira_email, jira_api_token]
    scope: org
"#,
    )
    .unwrap()
}

#[tokio::test]
async fn full_two_hop_chain_resolves_credentials() {
    let mut env_file = NamedTempFile::new().unwrap();
    writeln!(
        env_file,
        "ACME_ORG_FONDAMENT_APP_ARCHITECT_JIRA_EMAIL=user@acme.com"
    )
    .unwrap();
    writeln!(
        env_file,
        "ACME_ORG_FONDAMENT_APP_ARCHITECT_JIRA_API_TOKEN=tok123"
    )
    .unwrap();

    let auth = Arc::new(ApiKeyAuth::new(vec![("key".into(), "acme".into())]));
    let backend = Arc::new(EnvFileBackend::new(env_file.path().to_path_buf()));
    let convention = test_convention();
    let gardian = Gardian::new_embedded(auth, backend, convention, "acme".into(), 3600, 300);

    let root = gardian
        .authenticate(CallerIdentity::ApiKey("key".into()))
        .await
        .unwrap();
    let address = "fondament/app-architect".parse().unwrap();
    let agent_token = gardian.issue_agent_token(&root, &address).await.unwrap();
    let result = gardian
        .resolve_credentials(&agent_token, "jira_access")
        .await;

    match result {
        gardian_core::convention::CredentialResult::Resolved(map) => {
            assert!(map.contains_key("jira_email"));
            assert!(map.contains_key("jira_api_token"));
        }
        other => panic!("expected Resolved, got {:?}", other),
    }
}

#[tokio::test]
async fn scope_exceeded_returns_degraded() {
    let env_file = NamedTempFile::new().unwrap();
    let auth = Arc::new(ApiKeyAuth::new(vec![("key".into(), "acme".into())]));
    let backend = Arc::new(EnvFileBackend::new(env_file.path().to_path_buf()));
    let yaml = r#"
capabilities:
  mysql_read:
    secrets: [db_password]
    scope: project
"#;
    let convention = CapabilityConvention::from_yaml(yaml).unwrap();
    let gardian = Gardian::new_embedded(auth, backend, convention, "acme".into(), 3600, 300);

    let root = gardian
        .authenticate(CallerIdentity::ApiKey("key".into()))
        .await
        .unwrap();
    // Role address with org scope cannot access project-scoped mysql_read without project
    let address = "fondament/app-architect".parse().unwrap();
    let agent_token = gardian.issue_agent_token(&root, &address).await.unwrap();
    let result = gardian
        .resolve_credentials(&agent_token, "mysql_read")
        .await;

    match result {
        gardian_core::convention::CredentialResult::Degraded(caps) => {
            assert_eq!(caps[0].capability, "mysql_read");
        }
        other => panic!("expected Degraded, got {:?}", other),
    }
}
