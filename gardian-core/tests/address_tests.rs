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
