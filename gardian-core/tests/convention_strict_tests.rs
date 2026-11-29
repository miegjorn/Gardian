//! The capabilities file must fail closed: typos and duplicate or merged keys are errors, never
//! silently ignored (a ignored `restricted`/`policies` would turn a restriction off).

use gardian_core::convention::CapabilityConvention;
use gardian_core::types::SecretValue;

const BASE: &str = "capabilities:\n  c:\n    secrets: [k]\n    scope: org\n";

fn load(y: &str) -> Result<CapabilityConvention, gardian_core::error::GardianError> {
    CapabilityConvention::from_yaml(y)
}

#[test]
fn a_valid_file_still_loads() {
    assert!(load(BASE).is_ok());
}

#[test]
fn typos_in_field_names_are_errors() {
    // `restriced` would silently leave the capability unrestricted
    assert!(
        load("capabilities:\n  c:\n    secrets: [k]\n    scope: org\n    restriced: true\n")
            .is_err()
    );
    // top-level `policy:` instead of `policies:` would silently drop every allow-list
    assert!(load(&format!(
        "{BASE}policy:\n  - address: a/b\n    allow: [c]\n"
    ))
    .is_err());
    // unknown field inside a policy and inside the github section
    assert!(load(&format!(
        "{BASE}policies:\n  - address: a/b\n    allow: [c]\n    alow: [c]\n"
    ))
    .is_err());
    assert!(load(
        "capabilities:\n  c:\n    scope: org\n    kind: github_app_token\n    secrets_path: x\n    github:\n      app_id_secret: a\n      installation_id_secret: i\n      private_key_secret: k\n      repositories: [R]\n      permissions: {contents: write}\n      extra: 1\n"
    )
    .is_err());
}

#[test]
fn yaml_merge_keys_are_rejected() {
    // `<<` inside a capability
    assert!(
        load("capabilities:\n  base: &b {secrets: [k], scope: org}\n  c:\n    <<: *b\n").is_err()
    );
    // `<<` as a capability name
    assert!(load("capabilities:\n  base: &b {secrets: [k], scope: org}\n  <<: *b\n").is_err());
}

#[test]
fn duplicate_keys_are_errors() {
    // two `capabilities:` blocks: the later would silently replace the earlier
    assert!(load(&format!(
        "{BASE}capabilities:\n  d:\n    secrets: [k]\n    scope: org\n"
    ))
    .is_err());
    // the same capability defined twice
    assert!(load(
        "capabilities:\n  c:\n    secrets: [k]\n    scope: org\n  c:\n    secrets: [x]\n    scope: org\n"
    )
    .is_err());
    // the same field twice
    assert!(
        load("capabilities:\n  c:\n    secrets: [k]\n    scope: org\n    scope: project\n")
            .is_err()
    );
}

#[test]
fn invalid_capability_names_are_rejected() {
    for bad in ["a b", "a/b", "..", "a.b", "<<"] {
        let y = format!("capabilities:\n  \"{bad}\":\n    secrets: [k]\n    scope: org\n");
        assert!(load(&y).is_err(), "{bad:?}");
    }
}

#[test]
fn is_allowed_fails_closed_for_restricted_capabilities() {
    let c = load("capabilities:\n  r:\n    secrets: [k]\n    scope: org\n    restricted: true\n  p:\n    secrets: [k]\n    scope: org\n").unwrap();
    // the old public name must not be a way around default-deny
    assert!(!c.is_allowed("any/identity", "r"));
    assert!(c.is_allowed("any/identity", "p"));
}

#[test]
fn an_empty_allow_list_denies_everything() {
    let c = load(&format!(
        "{BASE}policies:\n  - address: a/b\n    allow: []\n"
    ))
    .unwrap();
    assert!(!c.is_permitted("a/b", "c"));
    assert!(c.is_permitted("other/id", "c"));
}

#[test]
fn secret_values_are_never_printed_by_debug() {
    let v = SecretValue("super-secret-value".into());
    assert!(!format!("{v:?}").contains("super-secret-value"));
    assert!(!format!("{:?}", vec![v]).contains("super-secret-value"));
}

// ── policy addresses, duplicates and scope (Gardian#44) ──────────────────────────────────────

fn with_policy(address: &str) -> String {
    format!("{BASE}policies:\n  - address: \"{address}\"\n    allow: [c]\n")
}

#[test]
fn malformed_policy_addresses_are_rejected_at_load() {
    // each of these could never match a real agent address, silently leaving it on default-allow
    for bad in [
        "occitan/farga-writer+breaker", // a stance suffix is not part of the policy key
        "occitan/farga-writer ",        // trailing space
        " occitan/farga-writer",
        "occitan//farga-writer",
        "occitan/../farga-writer",
        "/occitan/farga-writer",
        "occitan/farga-writer/",
        "",
        "occitan/farga writer",
        "occitan/farga-writer?",
    ] {
        assert!(load(&with_policy(bad)).is_err(), "{bad:?} must be rejected");
    }
    let long = "a".repeat(129);
    assert!(load(&with_policy(&long)).is_err(), "over-long segment");
    // well-formed addresses (including mixed case, which is a different identity) still load
    for ok in [
        "occitan/farga-writer",
        "Occitan/Farga-Writer",
        "a.b/c_d-e",
        "x",
    ] {
        assert!(load(&with_policy(ok)).is_ok(), "{ok:?}");
    }
}

#[test]
fn a_duplicate_policy_for_one_address_is_rejected() {
    let y = format!(
        "{BASE}policies:\n  - address: a/b\n    allow: [c]\n  - address: a/b\n    allow: [c]\n"
    );
    assert!(
        load(&y).is_err(),
        "unioning duplicates would silently widen access"
    );
}

#[test]
fn scope_must_be_org_or_project() {
    for bad in ["projet", "Org", "", "project ", "global"] {
        let y = format!("capabilities:\n  c:\n    secrets: [k]\n    scope: \"{bad}\"\n");
        assert!(load(&y).is_err(), "scope {bad:?}");
    }
    for ok in ["org", "project"] {
        let y = format!("capabilities:\n  c:\n    secrets: [k]\n    scope: {ok}\n");
        assert!(load(&y).is_ok(), "scope {ok:?}");
    }
}
