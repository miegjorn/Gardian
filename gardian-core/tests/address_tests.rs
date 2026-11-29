use gardian_core::address::CompositionAddress;

#[test]
fn parses_role_address() {
    let addr: CompositionAddress = "fondament/app-architect".parse().unwrap();
    match addr {
        CompositionAddress::Role {
            role,
            stance_override,
        } => {
            assert_eq!(role, "fondament/app-architect");
            assert!(stance_override.is_none());
        }
        _ => panic!("expected Role variant"),
    }
}

#[test]
fn parses_composed_address() {
    let addr: CompositionAddress = "acme-auth/auth+adversarial".parse().unwrap();
    match addr {
        CompositionAddress::Composed {
            project,
            facet,
            stance,
        } => {
            assert_eq!(project, "acme-auth");
            assert_eq!(facet, Some("auth".to_string()));
            assert_eq!(stance, "adversarial");
        }
        _ => panic!("expected Composed variant"),
    }
}

#[test]
fn roundtrips_to_string() {
    let s = "fondament/app-architect";
    let addr: CompositionAddress = s.parse().unwrap();
    assert_eq!(addr.to_string(), s);
}

#[test]
fn invalid_address_returns_error() {
    let result: Result<CompositionAddress, _> = "".parse();
    assert!(result.is_err());
}

// ── hostile addresses (they become secret paths and URL segments) ────────────────────────────

#[test]
fn hostile_addresses_are_rejected() {
    for bad in [
        "..",
        ".",
        "../x",
        "x/..",
        "x/../y",
        "a/./b",
        "a//b",
        "/a",
        "a/",
        "a?b",
        "a#b",
        "a%2fb",
        "%2e%2e",
        "a/%2e%2e/b",
        "a\0b",
        "a b",
        " a",
        "a\n",
        "\u{ff41}/b", // fullwidth 'a'
        "\u{0430}/b", // cyrillic 'a'
        "a\\b",
        "a:b",
        "a+b+c",
        "a+",
        "+x",
        "a/b+",
        "a/b+..",
        "x/../farga-github-app-private-key?",
        "occitan/../../etc/passwd",
    ] {
        let r: Result<CompositionAddress, _> = bad.parse();
        assert!(r.is_err(), "{bad:?} must be rejected");
    }
}

#[test]
fn legitimate_addresses_still_parse() {
    for ok in [
        "fondament/app-architect",
        "fondament/app-architect+breaker",
        "acme-auth/auth+adversarial",
        "occitan/farga-writer",
        "occitan/farga-optimizer",
        "project+stance",
        "a.b/c_d-e",
        "x",
    ] {
        let r: Result<CompositionAddress, _> = ok.parse();
        assert!(r.is_ok(), "{ok:?} must parse");
    }
}
