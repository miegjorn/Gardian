//! Validation of `kind: github_app_token` configuration (Gardian#39).

use gardian_core::convention::{CapabilityConvention, CapabilityKind};

fn yaml(extra: &str) -> String {
    format!(
        "capabilities:\n  c:\n    scope: org\n    kind: github_app_token\n    secrets_path: \"{{org}}\"\n{extra}"
    )
}

const GOOD: &str = "    github:\n      app_id_secret: a\n      installation_id_secret: i\n      private_key_secret: k\n      repositories: [Farga]\n      permissions: {contents: write}\n";

#[test]
fn a_complete_github_capability_loads_and_is_restricted() {
    let c = CapabilityConvention::from_yaml(&yaml(GOOD)).unwrap();
    let def = c.get("c").unwrap();
    assert_eq!(def.kind, CapabilityKind::GithubAppToken);
    assert!(def.is_restricted());
    assert!(
        !c.is_permitted("any/identity", "c"),
        "default-deny without a policy"
    );
}

#[test]
fn incomplete_or_dangerous_github_config_is_rejected() {
    // no github section
    assert!(CapabilityConvention::from_yaml(&yaml("")).is_err());
    // no secrets_path
    assert!(CapabilityConvention::from_yaml(&format!(
        "capabilities:\n  c:\n    scope: org\n    kind: github_app_token\n{GOOD}"
    ))
    .is_err());
    // empty repositories / permissions, bad names, bad levels
    for bad in [
        GOOD.replace("[Farga]", "[]"),
        GOOD.replace("[Farga]", "[\"../x\"]"),
        GOOD.replace("{contents: write}", "{}"),
        GOOD.replace("contents: write", "contents: superuser"),
        GOOD.replace("contents: write", "\"Contents\": write"),
        GOOD.replace("app_id_secret: a", "app_id_secret: \"../a\""),
    ] {
        assert!(
            CapabilityConvention::from_yaml(&yaml(&bad)).is_err(),
            "{bad}"
        );
    }
    // `github` on a static capability
    assert!(CapabilityConvention::from_yaml(&format!(
        "capabilities:\n  c:\n    scope: org\n    secrets: [k]\n{GOOD}"
    ))
    .is_err());
}

#[test]
fn the_shipped_farga_docs_pr_is_narrow_and_only_the_optimizer_may_use_it() {
    let c = CapabilityConvention::from_file(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../conventions/capabilities.yaml"),
    )
    .unwrap();
    let spec = c.get("farga_docs_pr").unwrap().github.as_ref().unwrap();
    assert_eq!(spec.repositories, vec!["Farga".to_string()]);
    assert_eq!(spec.permissions.len(), 2);
    assert_eq!(spec.permissions["contents"], "write");
    assert_eq!(spec.permissions["pull_requests"], "write");
    assert!(c.is_permitted("occitan/farga-optimizer", "farga_docs_pr"));
    assert!(!c.is_permitted("occitan/farga-writer", "farga_docs_pr"));
    assert!(!c.is_permitted("some/other", "farga_docs_pr"));
    assert!(!c.is_permitted("occitan/farga-optimizer", "farga_write"));
}

#[test]
fn a_minting_capability_must_be_org_scoped() {
    let ok = yaml(GOOD);
    assert!(CapabilityConvention::from_yaml(&ok).is_ok());
    let project = ok.replace("scope: org", "scope: project");
    assert_ne!(ok, project);
    assert!(CapabilityConvention::from_yaml(&project).is_err());
}
