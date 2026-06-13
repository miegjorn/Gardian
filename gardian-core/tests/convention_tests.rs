use gardian_core::convention::CapabilityConvention;

#[test]
fn loads_jira_access_capability() {
    let yaml = r#"
capabilities:
  jira_access:
    secrets: [jira_email, jira_api_token]
    scope: org
"#;
    let conv = CapabilityConvention::from_yaml(yaml).unwrap();
    let cap = conv.get("jira_access").unwrap();
    assert_eq!(cap.secrets, vec!["jira_email", "jira_api_token"]);
    assert_eq!(cap.scope, "org");
    assert!(!cap.requires_approval);
}

#[test]
fn mysql_write_requires_approval() {
    let yaml = r#"
capabilities:
  mysql_write:
    secrets: [db_host, db_port, db_user, db_password]
    scope: project
    requires_approval: true
"#;
    let conv = CapabilityConvention::from_yaml(yaml).unwrap();
    assert!(conv.get("mysql_write").unwrap().requires_approval);
}

#[test]
fn unknown_capability_returns_none() {
    let conv = CapabilityConvention::from_yaml("capabilities: {}").unwrap();
    assert!(conv.get("unknown").is_none());
}
