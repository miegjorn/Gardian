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

// ── length caps and validated deserialization (Gardian#44) ───────────────────────────────────

#[test]
fn segment_and_total_length_are_capped() {
    let seg = |n: usize| "a".repeat(n);
    assert!(format!("x/{}", seg(128))
        .parse::<CompositionAddress>()
        .is_ok());
    assert!(format!("x/{}", seg(129))
        .parse::<CompositionAddress>()
        .is_err());
    assert!(
        format!("x+{}", seg(129))
            .parse::<CompositionAddress>()
            .is_err(),
        "stance is capped too"
    );
    // 5 segments of 128 + 4 slashes = 644 > 512 even though each segment is fine
    let long = (0..5).map(|_| seg(128)).collect::<Vec<_>>().join("/");
    assert!(long.len() > 512);
    assert!(long.parse::<CompositionAddress>().is_err());
}

#[test]
fn deserialization_revalidates_the_address() {
    // a legitimate record round-trips
    let a: CompositionAddress = "fondament/app-architect+breaker".parse().unwrap();
    let json = serde_json::to_string(&a).unwrap();
    assert_eq!(
        serde_json::from_str::<CompositionAddress>(&json).unwrap(),
        a
    );
    let c: CompositionAddress = "acme-auth/auth+adversarial".parse().unwrap();
    let json = serde_json::to_string(&c).unwrap();
    assert_eq!(
        serde_json::from_str::<CompositionAddress>(&json).unwrap(),
        c
    );

    // a tampered record cannot smuggle a traversal or a hostile segment
    for bad in [
        r#"{"Role":{"role":"../farga-github-app-private-key?","stance_override":null}}"#,
        r#"{"Role":{"role":"a//b","stance_override":null}}"#,
        r#"{"Role":{"role":"a/b","stance_override":"x/y"}}"#,
        r#"{"Composed":{"project":"..","facet":null,"stance":"s"}}"#,
        r#"{"Composed":{"project":"p","facet":"f/..","stance":"s"}}"#,
        r#"{"Composed":{"project":"p","facet":null,"stance":"s s"}}"#,
        r#"{"Composed":{"project":"p","facet":null,"stance":""}}"#,
    ] {
        assert!(
            serde_json::from_str::<CompositionAddress>(bad).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn length_caps_also_apply_through_deserialization() {
    let ok = "a".repeat(128);
    let long = "a".repeat(129);
    let role = |r: &str| format!(r#"{{"Role":{{"role":"{r}","stance_override":null}}}}"#);
    assert!(serde_json::from_str::<CompositionAddress>(&role(&format!("x/{ok}"))).is_ok());
    assert!(serde_json::from_str::<CompositionAddress>(&role(&format!("x/{long}"))).is_err());
    let stance =
        |st: &str| format!(r#"{{"Composed":{{"project":"p","facet":null,"stance":"{st}"}}}}"#);
    assert!(serde_json::from_str::<CompositionAddress>(&stance(&ok)).is_ok());
    assert!(serde_json::from_str::<CompositionAddress>(&stance(&long)).is_err());
    // the whole address is capped too (5 segments of 128 > 512)
    let whole = (0..5).map(|_| ok.clone()).collect::<Vec<_>>().join("/");
    assert!(serde_json::from_str::<CompositionAddress>(&role(&whole)).is_err());
}
