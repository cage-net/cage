use super::{parse_singbox_rules, parse_srs_rules};
#[test]
fn official_compiler_fixtures_versions_one_through_five() {
    for version in 1..=5 {
        let prefix = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(format!("tests/fixtures/srs/v{}", version.min(2)));
        let mut binary = std::fs::read(prefix.with_extension("srs")).unwrap();
        let source = std::fs::read(prefix.with_extension("json")).unwrap();
        // The CLI generates the minimum version for these conditions; existing fields in v3–5 use the same encoding.
        binary[3] = version;
        let mut actual = parse_srs_rules(&binary).unwrap();
        actual.sort();
        let mut expected = parse_singbox_rules(&source).unwrap();
        expected.sort();
        assert_eq!(actual, expected);
        for length in 0..binary.len() {
            assert!(
                parse_srs_rules(&binary[..length]).is_err(),
                "v{version} length {length}"
            );
        }
    }
}
#[test]
fn destination_fields_are_or_and_other_fields_are_and() {
    let rules = parse_singbox_rules(br#"{"version":5,"rules":[{"domain":"exact.example","domain_suffix":"suffix.example","domain_keyword":"keyword","ip_cidr":"192.0.2.0/24","network":"tcp"}]}"#).unwrap();
    assert_eq!(
        rules,
        [
            "AND,((OR,((DOMAIN,exact.example),(DOMAIN-SUFFIX,suffix.example),(DOMAIN-KEYWORD,keyword),(IP-CIDR,192.0.2.0/24))),(NETWORK,tcp))"
        ]
    );
    assert_eq!(
        parse_singbox_rules(br#"{"version":1,"rules":[{"domain":["a.example","b.example"]}]}"#)
            .unwrap(),
        ["DOMAIN,a.example", "DOMAIN,b.example"]
    );
}
#[test]
fn logical_invert_and_suffix_only_preserve_semantics() {
    assert_eq!(parse_singbox_rules(br#"{"version":2,"rules":[{"type":"logical","mode":"or","invert":true,"rules":[{"domain_suffix":".example.com"},{"ip_cidr":"2001:db8::/32"}]}]}"#).unwrap(), ["NOT,((OR,((AND,((DOMAIN-SUFFIX,example.com),(NOT,((DOMAIN,example.com))))),(IP-CIDR,2001:db8::/32))))"]);
}
#[test]
fn rejects_unknown_fields_empty_conditions_and_invalid_versions() {
    for value in [
        serde_json::json!({"version":6,"rules":[{"domain":"a"}]}),
        serde_json::json!({"version":0,"rules":[{"domain":"a"}]}),
        serde_json::json!({"version":1,"rules":[]}),
        serde_json::json!({"version":1,"rules":[{}]}),
        serde_json::json!({"version":1,"rules":[{"domain":"a","domain_regex":[".*"]}]}),
        serde_json::json!({"version":1,"rules":[{"domain":"a","outbound":"direct"}]}),
        serde_json::json!({"version":1,"rules":[{"type":"logical","mode":"or","rules":[]}]}),
        serde_json::json!({"version":1,"rules":[{"network":["tcp","invalid"]}]}),
    ] {
        assert!(
            parse_singbox_rules(&serde_json::to_vec(&value).unwrap()).is_err(),
            "{value}"
        );
    }
    let mut rule = serde_json::json!({"domain":"a"});
    for _ in 0..40 {
        rule = serde_json::json!({"type":"logical","mode":"and","rules":[rule]});
    }
    assert!(
        parse_singbox_rules(
            &serde_json::to_vec(&serde_json::json!({"version":5,"rules":[rule]})).unwrap()
        )
        .is_err()
    );
}
