use super::*;
#[test]
fn validates_trojan_credentials_tls_and_roundtrip() {
    let node = serde_json::json!({"name":"t","type":"trojan","server":"localhost","port":443,"password":" secret "});
    let parsed: ProxyConfig =
        crate::fixtures::parse(serde_json::json!({"proxies":[node.clone()]})).unwrap();
    parsed.validate().unwrap();
    let serialized = serde_json::to_value(&parsed).unwrap();
    assert_eq!(serialized["proxies"][0]["password"], " secret ");
    assert_eq!(
        serialized["proxies"][0]["tls"]["skipCertVerify"]
            .as_bool()
            .unwrap_or(false),
        false
    );
    parsed.outbounds().unwrap();
    for extra in [
        serde_json::json!({"password":""}),
        serde_json::json!({"port":0}),
        serde_json::json!({"sni":"bad host"}),
        serde_json::json!({"network":"ws","wsPath":"invalid"}),
    ] {
        let mut invalid = node.clone();
        invalid
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        assert!(
            !crate::fixtures::parse(serde_json::json!({"proxies":[invalid]}))
                .is_ok_and(|c| c.validate().is_ok())
        );
    }
    let inbound = serde_json::json!({"name":"t","type":"trojan","listen":"127.0.0.1:443","users":[{"password":"p"}],"tls":{"cert":{"type":"file","certificate":"cert.pem","privateKey":"key.pem"}}});
    let parsed: ProxyConfig =
        crate::fixtures::parse(serde_json::json!({"inbounds":[inbound.clone()]})).unwrap();
    parsed.validate().unwrap();
    for extra in [
        serde_json::json!({"tls":null}),
        serde_json::json!({"users":[{"password":""}]}),
        serde_json::json!({"users":[{"password":"p"},{"password":"p"}]}),
        serde_json::json!({"users":[{"uuid":"unexpected","password":"p"}]}),
    ] {
        let mut invalid = inbound.clone();
        invalid
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        assert!(
            !serde_json::from_value::<ProxyConfig>(serde_json::json!({"inbounds":[invalid]}))
                .is_ok_and(|c| c.validate().is_ok())
        );
    }
}
