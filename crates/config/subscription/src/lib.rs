mod clash_rules;
pub mod app_link;
pub mod scan_link;
pub mod common;
pub use clash_rules::{ClashRuleBehavior, parse_clash_rules};
mod singbox_rules;
pub use singbox_rules::{parse_singbox_rules, parse_srs_rules};
pub mod cage;
pub mod discovery;
pub mod headers;
pub mod mihomo;
pub mod model;
pub mod singbox;
pub mod uri;

use std::fmt;

pub use cage::Cage;
pub use discovery::{
    AuthCapability, DiscoveryCapabilities, DiscoveryDocument, NodesCapability, ProviderApiError,
    RuleSetCatalog, RuleSetCatalogEntry, RuleSetsCapability, WorkspaceCapability, is_same_origin,
    is_valid_sha256, parse_discovery, parse_discovery_for_origin, parse_provider_error,
    parse_rule_set_catalog,
};
pub use headers::{Headers, parse_headers, parse_userinfo};
pub use mihomo::Mihomo;
pub use model::*;
pub use singbox::SingBox;
pub use uri::UriList;

/// Raw subscription payload paired with optional HTTP response metadata.
#[derive(Debug, Clone, Default)]
pub struct Input<'a> {
    pub body: &'a [u8],
    pub content_type: Option<&'a str>,
    pub headers: Headers,
}

impl<'a> Input<'a> {
    pub fn new(body: &'a [u8]) -> Self {
        Self {
            body,
            content_type: None,
            headers: Headers::default(),
        }
    }

    pub fn with_headers(mut self, headers: Headers) -> Self {
        self.headers = headers;
        self
    }

    pub fn with_content_type(mut self, content_type: &'a str) -> Self {
        self.content_type = Some(content_type);
        self
    }
}

/// Error returned when subscription detection, validation, or parsing fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError(pub String);

impl ParseError {
    pub fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ParseError {}

impl From<String> for ParseError {
    fn from(value: String) -> Self {
        Self(value)
    }
}

/// Format parser plugin contract implemented by every supported subscription format.
pub trait Format: Send + Sync {
    fn kind(&self) -> FormatKind;
    fn name(&self) -> &'static str;
    fn matches(&self, input: &Input<'_>) -> bool;
    fn parse(&self, input: &Input<'_>, options: &ParseOptions) -> Result<ParsedBundle, ParseError>;
}

const FORMATS: [&'static dyn Format; 4] = [&Cage, &SingBox, &Mihomo, &UriList];

/// Return all registered subscription format parsers in auto-detection priority order.
pub fn formats() -> [&'static dyn Format; 4] {
    FORMATS
}

/// Look up the parser implementation for an explicit format kind.
pub fn format_by_kind(kind: FormatKind) -> &'static dyn Format {
    match kind {
        FormatKind::Cage => &Cage,
        FormatKind::SingBox => &SingBox,
        FormatKind::Mihomo => &Mihomo,
        FormatKind::UriList => &UriList,
    }
}

/// Detect the most suitable parser for the given input payload.
pub fn detect_format(input: &Input<'_>) -> Option<&'static dyn Format> {
    FORMATS.into_iter().find(|format| format.matches(input))
}

/// Auto-detect the subscription format and parse it with namespace isolation.
pub fn parse(input: &Input<'_>, options: &ParseOptions) -> Result<ParsedBundle, ParseError> {
    common::validate_namespace(&options.namespace).map_err(ParseError::new)?;
    let format = detect_format(input)
        .ok_or_else(|| ParseError::new("unsupported or unrecognized subscription format"))?;
    format.parse(input, options)
}

/// Parse the subscription using an explicitly specified format kind.
pub fn parse_with(
    kind: FormatKind,
    input: &Input<'_>,
    options: &ParseOptions,
) -> Result<ParsedBundle, ParseError> {
    common::validate_namespace(&options.namespace).map_err(ParseError::new)?;
    format_by_kind(kind).parse(input, options)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    fn opts(namespace: &str) -> ParseOptions {
        ParseOptions::profile(namespace)
    }

    #[test]
    fn rejects_invalid_and_reserved_namespaces() {
        let input = Input::new(br#"{"proxies":[]}"#);
        for bad in ["cage", "Bad_NS", "-leading", "a:b", "sub with space"] {
            let err = parse(&input, &opts(bad)).unwrap_err();
            assert!(!err.0.is_empty(), "expected error for namespace {bad:?}");
        }
        // Empty namespace is allowed as the root namespace
        assert!(parse(&input, &opts("")).is_ok());
    }

    #[test]
    fn parses_http_headers_and_directives() {
        let raw_headers = Headers::from_pairs([
            (
                "Subscription-Userinfo",
                "upload=1073741824; download=2147483648; total=10737418240; expire=1893456000",
            ),
            ("Profile-Update-Interval", "12"),
            ("Profile-Title", "base64:5Lit5paH6K6i6ZiF"),
            (
                "Content-Disposition",
                "attachment; filename=\"fallback.yaml\"",
            ),
            ("Support-Url", "https://example.com/support"),
            ("Profile-Web-Page-Url", "https://example.com/portal"),
        ]);
        let meta = parse_headers(&raw_headers);

        assert_eq!(meta.title.as_deref(), Some("中文订阅"));
        assert_eq!(meta.update_interval_hours, Some(12));
        assert_eq!(
            meta.support_url.as_deref(),
            Some("https://example.com/support")
        );
        assert_eq!(
            meta.web_page_url.as_deref(),
            Some("https://example.com/portal")
        );
        let ui = meta.userinfo.expect("userinfo parsed");
        assert_eq!(ui.upload, Some(1073741824));
        assert_eq!(ui.download, Some(2147483648));
        assert_eq!(ui.total, Some(10737418240));
        assert_eq!(ui.expire, Some(1893456000));
    }

    #[test]
    fn parses_cage_json_with_namespace_and_scoped_tag_rules() {
        let payload = br#"{"ruleSets":[{"name":"LocalList","rules":["DOMAIN-SUFFIX,example.com"]}],"rules":["TAG,vip,Auto","RULE-SET,LocalList,Auto","MATCH,DIRECT"],"proxies":[{"name":"Alpha","type":"vless","server":"alpha.example.com","port":443,"uuid":"11111111-1111-1111-1111-111111111111","flow":"xtls-rprx-vision","tls":{}},{"name":"BadVision","type":"vless","server":"bad.example.com","port":443,"uuid":"11111111-1111-1111-1111-111111111111","flow":"xtls-rprx-vision","tls":false}],"inbounds":{"tun":{"enabled":true}},"groups":[{"name":"Auto","type":"latency","source":{"type":"manual","members":["Alpha","MissingNode"]}}]}"#;

        let input = Input::new(payload).with_content_type("application/json");
        assert_eq!(detect_format(&input).unwrap().kind(), FormatKind::Cage);

        let bundle_a = parse(&input, &opts("sub-a")).unwrap();
        let bundle_b = parse(&input, &opts("sub-b")).unwrap();
        let nodes_only = parse(&input, &ParseOptions::new("sub-a")).unwrap();

        assert_eq!(bundle_a.format, FormatKind::Cage);
        assert_eq!(bundle_a.namespace, "sub-a");
        assert_eq!(bundle_a.proxies.len(), 1);
        assert_eq!(bundle_a.proxies[0].name, "Alpha");
        assert_ne!(bundle_a.proxies[0].id, bundle_b.proxies[0].id);
        assert!(
            bundle_a
                .skipped
                .iter()
                .any(|s| s.section == SectionKind::Proxy && s.name.as_deref() == Some("BadVision"))
        );
        assert!(
            bundle_a
                .skipped
                .iter()
                .any(|s| s.section == SectionKind::Config && s.name.as_deref() == Some("inbounds"))
        );
        assert!(
            bundle_a
                .skipped
                .iter()
                .any(|s| s.section == SectionKind::Group && s.name.as_deref() == Some("Auto"))
        );
        assert_eq!(bundle_a.groups.len(), 1);
        assert_eq!(bundle_a.rule_sets.len(), 1);
        assert!(bundle_a.rules.iter().any(|r| r == "TAG,sub-a:vip,Auto"));
        assert!(bundle_b.rules.iter().any(|r| r == "TAG,sub-b:vip,Auto"));

        // NodesOnly keeps proxies while ignoring groups, ruleSets, and rules
        assert_eq!(nodes_only.proxies.len(), 1);
        assert!(nodes_only.groups.is_empty());
        assert!(nodes_only.rule_sets.is_empty());
        assert!(nodes_only.rules.is_empty());
    }

    #[test]
    fn parses_anytls_nodes_from_all_subscription_formats() {
        let inputs = [
            "anytls://p%40ss%3Aword@proxy.example?insecure=1&sni=tls.example&alpn=h2#AnyTLS",
            r#"
proxies:
  - name: AnyTLS
    type: anytls
    server: proxy.example
    port: 443
    password: p@ss:word
    sni: tls.example
    alpn: [h2]
    skip-cert-verify: true
"#,
            r#"{"outbounds":[{"tag":"AnyTLS","type":"anytls","server":"proxy.example","server_port":443,
                 "password":"p@ss:word","tls":{"enabled":true,"server_name":"tls.example","alpn":["h2"],"insecure":true}}]}"#,
        ];
        for input in inputs {
            let bundle = parse(&Input::new(input.as_bytes()), &opts("anytls")).unwrap();
            assert_eq!(bundle.proxies.len(), 1, "{:?}", bundle.skipped);
            assert_eq!(bundle.proxies[0].name, "AnyTLS");
            assert_eq!(
                bundle.proxies[0].kind,
                ProxyKind::AnyTls {
                    multiplex: None,
                    server: "proxy.example".into(),
                    port: 443,
                    password: "p@ss:word".into(),
                    sni: Some("tls.example".into()),
                    alpn: vec!["h2".into()],
                    skip_cert_verify: true,
                },
            );
        }
    }

    #[test]
    fn imports_https_proxy_credentials_and_tls_from_supported_formats() {
        let inputs = [
            "https://user:p%40ss@proxy.example:443?sni=tls.example#HTTPS",
            r#"
proxies:
  - name: HTTPS
    type: http
    server: proxy.example
    port: 443
    tls: true
    sni: tls.example
    username: user
    password: p@ss
"#,
            r#"{"outbounds":[{"tag":"HTTPS","type":"http","server":"proxy.example",
                 "server_port":443,"username":"user","password":"p@ss",
                 "tls":{"enabled":true,"server_name":"tls.example"}}]}"#,
        ];
        let expected = ProxyKind::Http(config_model::HttpProxy {
            server: "proxy.example".into(),
            port: 443,
            tls: Some(true),
            sni: Some("tls.example".into()),
            username: Some("user".into()),
            password: Some("p@ss".into()),
            ..Default::default()
        });
        for input in inputs {
            let bundle = parse(&Input::new(input.as_bytes()), &opts("https")).unwrap();
            assert_eq!(bundle.proxies.len(), 1, "{:?}", bundle.skipped);
            assert_eq!(bundle.proxies[0].kind, expected);
        }
    }

    #[test]
    fn retired_cage_protocols_are_skipped_in_subscriptions() {
        let mut nodes = vec![serde_json::json!({
            "name": "active", "type": "socks5", "server": "example.com", "port": 1080
        })];
        let mut uris = vec!["socks5://example.com:1080#active".to_string()];
        for kind in ["cage", "cage-duo", "cage-quic"] {
            nodes.push(serde_json::json!({
                "name": kind, "type": kind, "server":"example.com", "port":443,
                "uuid":"11111111-1111-1111-1111-111111111111","password":"secret"
            }));
            uris.push(format!(
                "{kind}://11111111-1111-1111-1111-111111111111:secret@example.com:443#{kind}"
            ));
        }
        let json = serde_json::to_vec(&serde_json::json!({"proxies":nodes})).unwrap();
        let links = uris.join("\n");
        for payload in [json.as_slice(), links.as_bytes()] {
            let bundle = parse(&Input::new(payload), &opts("")).unwrap();
            assert_eq!(bundle.proxies.len(), 1);
            assert_eq!(bundle.proxies[0].name, "active");
            assert_eq!(bundle.skipped.len(), 3);
        }
    }

    #[test]
    fn parses_uri_list_base64_and_directives() {
        let raw = "\
#profile-title: HK Nodes
#profile-update-interval: 6
#subscription-userinfo: upload=100; download=200; total=1000; expire=1900000000
vless://11111111-1111-1111-1111-111111111111@hk1.example.com:443?type=ws&path=%2Fws&security=tls&sni=hk1.example.com&fp=chrome#HK%2001
trojan://secret@hk2.example.com:443?sni=hk2.example.com#HK%2002
hysteria2://pass@hk3.example.com:443?mport=20000-20010&upmbps=20&downmbps=100&fp=chrome&quic_version=v2#HK%2003
vmess://eyJhZGQiOiIxLjEuMS4xIn0=
";
        let encoded = STANDARD.encode(raw);
        let input = Input::new(encoded.as_bytes());
        assert_eq!(detect_format(&input).unwrap().kind(), FormatKind::UriList);

        let bundle = parse(&input, &opts("uri-1")).unwrap();
        assert_eq!(bundle.meta.title.as_deref(), Some("HK Nodes"));
        assert_eq!(bundle.meta.update_interval_hours, Some(6));
        assert_eq!(bundle.meta.userinfo.as_ref().unwrap().total, Some(1000));
        assert_eq!(bundle.proxies.len(), 3);
        assert_eq!(bundle.proxies[0].name, "HK 01");
        assert_eq!(
            bundle.proxies[0].client_fingerprint.as_deref(),
            Some("chrome")
        );
        assert_eq!(bundle.proxies[1].name, "HK 02");
        assert_eq!(bundle.proxies[2].name, "HK 03");
        assert_eq!(
            bundle.proxies[2].client_fingerprint.as_deref(),
            Some("chrome")
        );
        assert_eq!(
            bundle.proxies[2].quic_version,
            Some(config_model::QuicVersion::V2)
        );
        assert_eq!(bundle.skipped.len(), 1);
        assert!(bundle.skipped[0].reason.contains("vmess"));
    }

    #[test]
    fn imports_socks5_credentials_tls_and_udp_policy() {
        let mihomo = Input::new(
            br#"
proxies:
  - name: tls-socks
    type: socks5
    server: proxy.example.com
    port: 443
    username: alice
    password: secret
    tls: true
    udp: true
    name-cert-verify: cert.example.com
"#,
        );
        let bundle = parse_with(FormatKind::Mihomo, &mihomo, &opts("socks-mihomo")).unwrap();
        let node = &bundle.proxies[0];
        let config_model::ProxyKind::Socks5(socks) = &node.kind else {
            panic!("expected SOCKS5")
        };
        assert!(socks.tls);
        assert_eq!(socks.username.as_deref(), Some("alice"));
        assert_eq!(socks.password.as_deref(), Some("secret"));
        assert_eq!(socks.udp, Some(true));
        assert_eq!(node.tls_verify_name.as_deref(), Some("cert.example.com"));

        let singbox = Input::new(
            br#"{"outbounds":[{
            "tag":"tcp-socks","type":"socks","server":"proxy.example.com","server_port":1080,
            "version":"5","username":"alice","password":"secret","network":"tcp"
        }]}"#,
        );
        let bundle = parse_with(FormatKind::SingBox, &singbox, &opts("socks-sing-box")).unwrap();
        let config_model::ProxyKind::Socks5(socks) = &bundle.proxies[0].kind else {
            panic!("expected SOCKS5")
        };
        assert_eq!(socks.username.as_deref(), Some("alice"));
        assert_eq!(socks.password.as_deref(), Some("secret"));
        assert_eq!(socks.udp, Some(false));
    }

    #[test]
    fn parses_mihomo_yaml_nodes_wireguard_groups_providers_and_rules() {
        let yaml = r#"
proxies:
  - name: JP-VLESS
    type: vless
    server: jp.example.com
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    tls: true
    servername: jp.example.com
    network: grpc
    grpc-opts:
      grpc-service-name: gun
    client-fingerprint: chrome
  - name: JP-VLESS
    type: vless
    server: jp2.example.com
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    tls: true
    flow: xtls-rprx-vision
  - name: US-HY2
    type: hysteria2
    server: us.example.com
    port: 443
    ports: 30000-30100,30200
    password: hy2-password
    up: "50 Mbps"
    down: "200 Mbps"
    alpn:
      - h3
  - name: WG-Home
    type: wireguard
    server: wg.example.com
    port: 51820
    ip: 10.0.0.2/32
    ipv6: fd00::2/128
    private-key: privkey
    public-key: pubkey
    mtu: 1380
    reserved: [1, 2, 3]
  - name: Legacy-SS
    type: ss
    server: ss.example.com
    port: 8388
    cipher: aes-128-gcm
    password: pw

proxy-providers:
  Airport-Extra:
    type: http
    url: https://example.com/extra.yaml
    interval: 3600

rule-providers:
  custom-domains:
    type: http
    behavior: domain
    format: text
    url: https://example.com/domains.txt
    interval: 86400
  inline-cidr:
    type: inline
    behavior: ipcidr
    payload:
      - 1.1.1.0/24

proxy-groups:
  - name: Proxy
    type: select
    proxies:
      - JP-VLESS
      - US-HY2
      - DIRECT
    use:
      - Airport-Extra
  - name: Auto
    type: url-test
    url: https://www.gstatic.com/generate_204
    interval: 120
    tolerance: 50
    proxies:
      - JP-VLESS
      - US-HY2

rules:
  - DOMAIN-SUFFIX,google.com,Proxy
  - RULE-SET,custom-domains,Proxy
  - RULE-SET,inline-cidr,DIRECT,no-resolve
  - PROCESS-NAME,curl,DIRECT
  - GEOSITE,cn,DIRECT
  - DST-PORT,443,Proxy
  - MATCH,Proxy
"#;

        let input = Input::new(yaml.as_bytes());
        assert_eq!(detect_format(&input).unwrap().kind(), FormatKind::Mihomo);

        let bundle = parse(&input, &opts("mihomo-test")).unwrap();
        assert_eq!(bundle.format, FormatKind::Mihomo);
        assert_eq!(bundle.proxies.len(), 3);
        assert_eq!(
            bundle.proxies[0].client_fingerprint.as_deref(),
            Some("chrome")
        );
        assert_eq!(bundle.proxies[1].name, "JP-VLESS #2");
        assert_eq!(bundle.endpoints.len(), 1);
        assert_eq!(bundle.endpoints[0].name, "WG-Home");
        assert_eq!(bundle.external_providers.len(), 2);
        assert!(
            bundle
                .external_providers
                .iter()
                .any(|p| { p.name == "Airport-Extra" && p.kind == ProviderKind::Proxy })
        );
        assert!(
            bundle
                .external_providers
                .iter()
                .any(|p| { p.name == "custom-domains" && p.kind == ProviderKind::Rule })
        );
        assert_eq!(bundle.rule_sets.len(), 1);
        assert_eq!(bundle.rule_sets[0].name, "inline-cidr");
        assert_eq!(bundle.groups.len(), 2);
        assert!(
            bundle
                .skipped
                .iter()
                .any(|s| s.section == SectionKind::Proxy && s.name.as_deref() == Some("Legacy-SS"))
        );
        assert!(
            bundle
                .skipped
                .iter()
                .any(|s| s.section == SectionKind::Group && s.name.as_deref() == Some("Proxy"))
        );
        assert!(bundle.skipped.iter().any(|s| s.section == SectionKind::Rule
            && s.name.as_deref() == Some("RULE-SET,custom-domains,Proxy")));
        assert!(
            bundle
                .rules
                .iter()
                .any(|r| r == "DOMAIN-SUFFIX,google.com,Proxy")
        );
        assert!(
            bundle
                .rules
                .iter()
                .any(|r| r == "RULE-SET,inline-cidr,DIRECT")
        );
        assert!(bundle.rules.iter().any(|r| r == "MATCH,Proxy"));
    }

    #[test]
    fn blocks_yaml_anchor_bomb_with_saphyr_budget() {
        let mut bomb =
            String::from("a: &a [\"x\", \"x\", \"x\", \"x\", \"x\", \"x\", \"x\", \"x\"]\n");
        let mut prev = "a";
        for i in 0..10 {
            let next = Box::leak(format!("b{i}").into_boxed_str());
            bomb.push_str(&format!(
                "{next}: &{next} [*{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}]\n"
            ));
            prev = next;
        }
        let input = Input::new(bomb.as_bytes());
        let err = parse_with(FormatKind::Mihomo, &input, &opts("bomb-check")).unwrap_err();
        assert!(!err.0.is_empty());
    }

    #[test]
    fn parses_singbox_modern_endpoints_and_route_rules() {
        let json = br#"{
          "endpoints": [
            {
              "type": "wireguard",
              "tag": "wg-exit",
              "address": ["10.10.0.2/32", "fd00:10::2/128"],
              "private_key": "priv",
              "peers": [
                {
                  "address": "wg.example.com",
                  "port": 51820,
                  "public_key": "pub",
                  "allowed_ips": ["0.0.0.0/0", "::/0"],
                  "reserved": [4, 5, 6]
                }
              ],
              "mtu": 1400
            }
          ],
          "outbounds": [
            { "type": "selector", "tag": "Select", "outbounds": ["Auto", "SG-VLESS", "direct"] },
            { "type": "urltest", "tag": "Auto", "outbounds": ["SG-VLESS"], "interval": "3m", "tolerance": 80 },
            {
              "type": "vless",
              "tag": "SG-VLESS",
              "server": "sg.example.com",
              "server_port": 443,
              "uuid": "11111111-1111-1111-1111-111111111111",
              "tls": { "enabled": true, "server_name": "sg.example.com", "alpn": ["h2"], "utls": { "enabled": true, "fingerprint": "chrome" } },
              "transport": { "type": "ws", "path": "/ws" }
            },
            { "type": "direct", "tag": "direct" },
            { "type": "block", "tag": "block" }
          ],
          "route": {
            "rule_set": [
              {
                "type": "inline",
                "tag": "corp-domains",
                "rules": [
                  { "domain_suffix": ["corp.example.com"] }
                ]
              }
            ],
            "rules": [
              { "domain": ["exact.example.com"], "outbound": "Select" },
              { "rule_set": ["corp-domains"], "outbound": "direct" },
              { "port": [443, 8443], "outbound": "Select" }
            ],
            "final": "Select"
          }
        }"#;

        let input = Input::new(json);
        assert_eq!(detect_format(&input).unwrap().kind(), FormatKind::SingBox);

        let bundle = parse(&input, &opts("sb-main")).unwrap();
        assert_eq!(bundle.format, FormatKind::SingBox);
        assert_eq!(bundle.proxies.len(), 1);
        assert_eq!(bundle.proxies[0].name, "SG-VLESS");
        assert_eq!(
            bundle.proxies[0].client_fingerprint.as_deref(),
            Some("chrome")
        );
        assert_eq!(bundle.endpoints.len(), 1);
        assert_eq!(bundle.endpoints[0].name, "wg-exit");
        assert_eq!(bundle.groups.len(), 2);
        assert_eq!(bundle.rule_sets.len(), 1);
        assert!(
            bundle
                .rules
                .iter()
                .any(|r| r == "DOMAIN,exact.example.com,Select")
        );
        assert!(
            bundle
                .rules
                .iter()
                .any(|r| r == "RULE-SET,corp-domains,DIRECT")
        );
        assert!(bundle.rules.iter().any(|r| r == "MATCH,Select"));
    }

    #[test]
    fn disambiguates_duplicate_proxy_ids_and_folds_reject_groups() {
        let yaml = r#"
proxies:
  - name: Line-A
    type: trojan
    server: same.example.com
    port: 443
    password: secret
  - name: Line-B
    type: trojan
    server: same.example.com
    port: 443
    password: secret
proxy-groups:
  - name: AdBlock
    type: select
    proxies:
      - REJECT
      - DIRECT
      - Line-A
  - name: Select
    type: select
    proxies:
      - Line-A
      - Line-B
rules:
  - DOMAIN-KEYWORD,ads,AdBlock
  - MATCH,Select
"#;
        let bundle = parse(&Input::new(yaml.as_bytes()), &opts("dedup-id")).unwrap();
        assert_eq!(bundle.proxies.len(), 2);
        let id_a = bundle.proxies[0].id.as_deref().unwrap();
        let id_b = bundle.proxies[1].id.as_deref().unwrap();
        assert_ne!(id_a, id_b);
        assert_eq!(id_b, format!("{id_a}_2"));
        assert_eq!(bundle.groups.len(), 1);
        assert_eq!(bundle.groups[0].name, "Select");
        assert!(
            bundle
                .rules
                .iter()
                .any(|r| r == "DOMAIN-KEYWORD,ads,REJECT")
        );
        assert!(bundle.rules.iter().any(|r| r == "MATCH,Select"));
    }

    #[test]
    fn parses_phase1_provider_account_metadata_and_preserves_host_provider_guard() {
        let payload = r#"{
          "schemaVersion": 1,
          "provider": {
            "id": "acme-cloud",
            "name": "Acme Cloud",
            "logoUrl": "https://static.acme.example/logo.svg",
            "homepageUrl": "https://portal.acme.example",
            "supportUrl": "https://portal.acme.example/support",
            "updateIntervalHours": 12,
            "refreshUrls": ["https://backup.acme.example/api/v1/nodes", "http://evil.example/insecure"],
            "notices": [
              {"id": "m1", "level": "warn", "title": "Maintenance Notice", "message": "Tokyo route upgrade"}
            ]
          },
          "account": {
            "planName": "Pro",
            "status": "active",
            "quotaBytes": 500000,
            "usedBytes": 150000,
            "uploadBytes": 20000,
            "downloadBytes": 80000,
            "expiresAt": 1900000000,
            "uploadLimitBps": 1250000,
            "downloadLimitBps": 6250000
          },
          "proxies": [
            {
              "id": "hk-01-cable",
              "name": "Hong Kong 01",
              "country": "HK",
              "tags": ["iepl"],
              "multiplier": 1.5,
              "type": "cage-cable",
              "server": "hk01.acme.example",
              "port": 443,
              "uuid": "11111111-1111-1111-1111-111111111111",
              "psk": "47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU",
              "tls": {"sni": "hk01.acme.example"}
            }
          ],
          "ruleSets": [
            {"id": "streaming", "name": "Streaming", "rules": ["DOMAIN-SUFFIX,netflix.com"]}
          ]
        }"#.as_bytes();
        let headers = Headers::from_pairs([
            ("Profile-Title", "Header Fallback"),
            ("Profile-Update-Interval", "24"),
            ("ETag", "\"1-2-3-4-nodes\""),
            (
                "Subscription-Userinfo",
                "upload=100; download=200; total=999; expire=1800000000",
            ),
        ]);
        let bundle = parse(
            &Input::new(payload).with_headers(headers),
            &ParseOptions::profile(""),
        )
        .unwrap();
        assert!(bundle.skipped.is_empty(), "{:?}", bundle.skipped);
        assert_eq!(bundle.meta.title.as_deref(), Some("Acme Cloud"));
        assert_eq!(bundle.meta.update_interval_hours, Some(12));
        assert_eq!(bundle.meta.etag.as_deref(), Some("\"1-2-3-4-nodes\""));
        let provider = bundle.meta.provider.as_ref().expect("provider meta");
        assert_eq!(provider.id.as_deref(), Some("acme-cloud"));
        assert_eq!(
            provider.refresh_urls,
            vec!["https://backup.acme.example/api/v1/nodes"]
        );
        assert_eq!(provider.notices.len(), 1);
        let account = bundle.meta.account.as_ref().expect("account meta");
        assert_eq!(account.used_bytes, Some(150000));
        assert_eq!(account.quota_bytes, Some(500000));
        assert_eq!(bundle.meta.userinfo.unwrap().total, Some(500000));
        assert_eq!(bundle.proxies[0].multiplier, Some(1.5));

        // Host config provider.sources must still be flagged as skipped host config
        let host_payload = br#"{"provider":{"sources":[{"id":"a","name":"A","url":"https://a.example"}]},"proxies":[]}"#;
        let host_bundle = parse(&Input::new(host_payload), &ParseOptions::profile("")).unwrap();
        assert!(
            host_bundle
                .skipped
                .iter()
                .any(|s| s.section == SectionKind::Config && s.name.as_deref() == Some("provider"))
        );
    }

    #[test]
    fn parses_discovery_catalog_and_structured_errors() {
        let disc = parse_discovery(
            br#"{
              "schemaVersion": 1,
              "issuer": "https://mast.example",
              "provider": {"id": "mast", "name": "Cage Mast"},
              "capabilities": {
                "nodes": {"endpoint": "https://mast.example/api/v1/nodes", "formats": ["cage"]},
                "ruleSets": {"endpoint": "https://mast.example/api/v1/rule-sets", "publicCatalog": true}
              }
            }"#,
        )
        .unwrap();
        assert_eq!(disc.provider.name.as_deref(), Some("Cage Mast"));
        assert!(disc.capabilities.rule_sets.unwrap().public_catalog);

        let cat = parse_rule_set_catalog(
            r#"{
              "schemaVersion": 1,
              "rev": 3,
              "bundleUrl": "https://mast.example/api/v1/rule-sets/bundle",
              "ruleSets": [
                {"id": "streaming", "name": "Streaming", "version": 2, "ruleCount": 5, "url": "https://mast.example/api/v1/rule-sets/streaming"}
              ]
            }"#
            .as_bytes(),
        )
        .unwrap();
        assert_eq!(cat.rule_sets.len(), 1);
        assert_eq!(cat.rule_sets[0].version, Some(2));

        let err = parse_provider_error(
            403,
            br#"{"error":{"code":"quota_exceeded","message":"Traffic exhausted","actionUrl":"https://portal.example/billing"}}"#,
            &Headers::from_pairs([("Retry-After", "600")]),
        );
        assert_eq!(err.code.as_deref(), Some("quota_exceeded"));
        assert_eq!(
            err.action_url.as_deref(),
            Some("https://portal.example/billing")
        );
        assert_eq!(err.retry_after, Some(600));
        assert!(err.should_stop_auto_refresh());
        assert!(err.display_message().contains("Traffic exhausted"));
    }

    #[test]
    fn parses_full_mast_v1_subscription_bundle_and_single_rule_set_with_zero_skips() {
        let mast_full = r#"{
          "schemaVersion": 1,
          "provider": {
            "id": "acme-mast",
            "name": "Acme Mast",
            "logoUrl": "https://static.acme.example/logo.svg",
            "homepageUrl": "https://portal.acme.example",
            "supportUrl": "https://portal.acme.example/support",
            "contact": {"email": "ops@acme.example"},
            "updateIntervalHours": 12,
            "refreshUrls": ["https://backup.acme.example/api/v1/nodes"],
            "notices": [{"id": "maint-1", "level": "warn", "title": "Maintenance Notice", "message": "Scheduled Tokyo node upgrade"}]
          },
          "account": {
            "status": "active",
            "quotaBytes": 500000000,
            "usedBytes": 0,
            "uploadBytes": 0,
            "downloadBytes": 0,
            "expiresAt": null,
            "uploadLimitBps": 1250000,
            "downloadLimitBps": 6250000,
            "maxConnections": 128
          },
          "proxies": [
            {"id":"hk-01-cable-cdn","name":"HK [IEPL  01] · Cage Cable","tags":["hk","iepl"],"country":"HK","multiplier":1.5,"type":"cage-cable","access":"cdn","carrier":"ws","server":"cdn.acme.example","port":443,"uuid":"11111111-1111-4111-8111-111111111111","psk":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","serviceId":"hk01.acme.example","path":"/sync","tls":{"sni":"hk01.acme.example","fingerprint":"chrome"},"congestion":"bbr-quiche"},
            {"id":"hk-01-vless-tcp","name":"HK [IEPL  01] · VLESS","tags":["hk","iepl"],"country":"HK","multiplier":1.5,"type":"vless","flow":"xtls-rprx-vision","server":"hk01.acme.example","port":8443,"uuid":"11111111-1111-4111-8111-111111111111","tls":{"sni":"hk01.acme.example"}},
            {"id":"hk-01-vless-ws","name":"HK [IEPL  01] · VLESS #2","tags":["hk","iepl"],"country":"HK","multiplier":1.5,"type":"vless","server":"hk01.acme.example","port":8444,"uuid":"11111111-1111-4111-8111-111111111111","tls":{"sni":"hk01.acme.example"},"transport":{"type":"ws","path":"/vws","host":"ws.acme.example"}},
            {"id":"hk-01-trojan-grpc","name":"HK [IEPL  01] · Trojan","tags":["hk","iepl"],"country":"HK","multiplier":1.5,"type":"trojan","server":"hk01.acme.example","port":8445,"password":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","tls":{"sni":"hk01.acme.example"},"transport":{"type":"grpc","serviceName":"GunSvc"}},
            {"id":"hk-01-tuic-edge","name":"HK [IEPL  01] · TUIC","tags":["hk","iepl"],"country":"HK","multiplier":1.5,"type":"tuic","server":"hk01.acme.example","port":8446,"uuid":"11111111-1111-4111-8111-111111111111","password":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","tls":{"sni":"hk01.acme.example","alpn":["h3"]},"congestion":"bbr-quiche","zeroRtt":true},
            {"id":"hk-01-hy2-edge","name":"HK [IEPL  01] · Hysteria2","tags":["hk","iepl"],"country":"HK","multiplier":1.5,"type":"hysteria2","server":"hk01.acme.example","port":8447,"password":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","tls":{"sni":"hk01.acme.example"},"obfsPassword":"salamander-pass"}
          ],
          "ruleSets": [
            {"id":"streaming-jp","name":"JP Streaming","rules":["DOMAIN-SUFFIX,abema.tv","DOMAIN-SUFFIX,dmm.co.jp"]}
          ],
          "groups": [
            {"name":"Auto Select","type":"latency","source":{"type":"all"}},
            {"name":"HK Nodes","type":"latency","source":{"type":"manual","members":["HK [IEPL  01] · Cage Cable","HK [IEPL  01] · VLESS","HK [IEPL  01] · VLESS #2","HK [IEPL  01] · Trojan","HK [IEPL  01] · TUIC","HK [IEPL  01] · Hysteria2"]}},
            {"name":"Manual Select","type":"select","source":{"type":"manual","members":["Auto Select","HK Nodes","HK [IEPL  01] · Cage Cable","HK [IEPL  01] · VLESS","HK [IEPL  01] · VLESS #2","HK [IEPL  01] · Trojan","HK [IEPL  01] · TUIC","HK [IEPL  01] · Hysteria2"]}}
          ],
          "rules": ["GEOIP,CN,DIRECT","MATCH,Manual Select"]
        }"#;
        let bundle = parse(&Input::new(mast_full.as_bytes()), &ParseOptions::profile("")).unwrap();
        assert!(bundle.skipped.is_empty(), "unexpected skipped: {:?}", bundle.skipped);
        assert_eq!(bundle.proxies.len(), 6);
        assert_eq!(bundle.rule_sets.len(), 1);
        assert_eq!(bundle.groups.len(), 3);
        assert_eq!(bundle.rules.len(), 2);
        assert_eq!(bundle.meta.provider.as_ref().unwrap().id.as_deref(), Some("acme-mast"));
        assert_eq!(bundle.meta.account.as_ref().unwrap().quota_bytes, Some(500_000_000));

        let single_rs = r#"{
          "schemaVersion": 1,
          "provider": {"id": "acme-mast", "name": "Acme Mast"},
          "ruleSet": {"id": "streaming-jp", "name": "JP Streaming", "visibility": "public", "version": 1, "ruleCount": 2, "sha256": "a4a93db00a066fd46d6a3a8c14a15a13b8782794bd0e9634b5098e68e58f2169", "publishedAt": 1796577301},
          "ruleSets": [{"id": "streaming-jp", "name": "JP Streaming", "rules": ["DOMAIN-SUFFIX,abema.tv", "DOMAIN-SUFFIX,dmm.co.jp"]}]
        }"#;
        let rs_bundle = parse(&Input::new(single_rs.as_bytes()), &ParseOptions::profile("")).unwrap();
        assert!(rs_bundle.skipped.is_empty(), "{:?}", rs_bundle.skipped);
        assert_eq!(rs_bundle.rule_sets.len(), 1);
        assert_eq!(rs_bundle.meta.rule_set.as_ref().unwrap().version, Some(1));
    }

    #[test]
    fn enforces_discovery_security_origin_sha256_and_native_schema_version() {
        // Reject insecure auth.authorizationServer.
        for bad_auth in ["javascript:alert(1)", "http://evil.example/oauth"] {
            let body = serde_json::json!({
                "schemaVersion": 1,
                "issuer": "https://acme.example",
                "provider": {"name": "Acme"},
                "capabilities": {"auth": {"methods": ["oauth2"], "authorizationServer": bad_auth}}
            });
            assert!(
                parse_discovery(&serde_json::to_vec(&body).unwrap()).is_err(),
                "{bad_auth}"
            );
        }

        // Require issuer to be same-origin with the requested origin (treating default port 443 as equivalent), and strip unsafe contact links.
        let ok_doc = serde_json::json!({
            "schemaVersion": 1,
            "issuer": "https://acme.example",
            "provider": {
                "name": "Acme",
                "contact": {
                    "website": "javascript:alert(1)",
                    "telegram": "@acme_support",
                    "discord": "http://evil.example/invite"
                }
            },
            "capabilities": {
                "auth": {"methods": ["oauth2"], "authorizationServer": "https://auth.acme.example"}
            }
        });
        let raw = serde_json::to_vec(&ok_doc).unwrap();
        let parsed = parse_discovery_for_origin(
            &raw,
            "https://acme.example:443/.well-known/cage-provider.json",
        )
        .unwrap();
        let contact = parsed.provider.contact.unwrap();
        assert_eq!(contact.website, None);
        assert_eq!(contact.telegram.as_deref(), Some("@acme_support"));
        assert_eq!(contact.discord, None);
        assert!(
            parse_discovery_for_origin(
                &raw,
                "https://other.example/.well-known/cage-provider.json"
            )
            .is_err()
        );

        // Managed rule set catalog normalizes valid sha256 hashes to lowercase and discards invalid ones.
        let upper = "A4A93DB00A066FD46D6A3A8C14A15A13B8782794BD0E9634B5098E68E58F2169";
        let cat = serde_json::json!({
            "schemaVersion": 1,
            "ruleSets": [
                {"id": "ok", "name": "OK", "sha256": upper, "url": "https://acme.example/rs/ok"},
                {"id": "bad", "name": "Bad", "sha256": "not-a-hash", "url": "https://acme.example/rs/bad"}
            ]
        });
        let catalog = parse_rule_set_catalog(&serde_json::to_vec(&cat).unwrap()).unwrap();
        assert_eq!(
            catalog.rule_sets[0].sha256.as_deref(),
            Some(upper.to_ascii_lowercase().as_str())
        );
        assert_eq!(catalog.rule_sets[1].sha256, None);

        // Native subscriptions validate schemaVersion (omitted or 1 passes; all others are rejected) and mark config.json's `version` as skipped.
        for bad_ver in [
            serde_json::json!(0),
            serde_json::json!(2),
            serde_json::json!("1"),
            serde_json::json!(null),
        ] {
            let doc = serde_json::json!({"schemaVersion": bad_ver, "proxies": []});
            assert!(
                parse_with(
                    FormatKind::Cage,
                    &Input::new(&serde_json::to_vec(&doc).unwrap()),
                    &ParseOptions::default()
                )
                .is_err(),
                "{bad_ver}"
            );
        }
        let host_config = serde_json::json!({"version": 1, "proxies": []});
        let bundle = parse_with(
            FormatKind::Cage,
            &Input::new(&serde_json::to_vec(&host_config).unwrap()),
            &ParseOptions::default(),
        )
        .unwrap();
        assert!(
            bundle
                .skipped
                .iter()
                .any(|item| item.name.as_deref() == Some("version"))
        );
    }
}
