//! Standalone Clash rule sets. Behavior is declared by the source rather than inferred from the file extension.
use crate::ParseError;
use serde::Deserialize;
use serde_saphyr::{DuplicateKeyPolicy, budget, options};
use std::net::IpAddr;

#[derive(Clone, Copy)]
pub enum ClashRuleBehavior {
    Domain,
    Ipcidr,
    Classical,
}

/// Supports YAML payloads and line-delimited text; unsupported conditions are left to the caller to validate and must not be silently dropped.
pub fn parse_clash_rules(
    body: &[u8],
    behavior: ClashRuleBehavior,
) -> Result<Vec<String>, ParseError> {
    if body.len() > 8 * 1024 * 1024 {
        return Err(ParseError::new("Rule set content is too large"));
    }
    let text = std::str::from_utf8(body)
        .map_err(|_| ParseError::new("Rule set is not valid UTF-8"))?
        .trim_start_matches('\u{feff}');
    let first = text
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with('#'));
    let payload = if first
        .is_some_and(|line| line.starts_with("payload:") || line == "---" || line.starts_with('{'))
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Document {
            payload: Vec<String>,
        }
        let document: Document = serde_saphyr::from_str_with_options(
            text,
            options! {
                budget: budget! {
                    max_reader_input_bytes: Some(8 * 1024 * 1024),
                    max_events: 500_000,
                    max_aliases: 0,
                    max_anchors: 0,
                    max_depth: 16,
                },
                duplicate_keys: DuplicateKeyPolicy::Error,
            },
        )
        .map_err(|e| ParseError::new(format!("Invalid rule set content: {e}")))?;
        document.payload
    } else {
        text.lines().map(str::to_owned).collect()
    };
    let mut rules = Vec::new();
    for (index, entry) in payload.iter().enumerate() {
        let entry = entry.trim();
        if entry.is_empty() || entry.starts_with('#') {
            continue;
        }
        let invalid =
            || ParseError::new(format!("Rule set entry {} is invalid or unsupported: {entry}", index + 1));
        rules.push(match behavior {
            ClashRuleBehavior::Domain => {
                let (prefix, domain) = if let Some(domain) = entry.strip_prefix("+.") {
                    ("DOMAIN-SUFFIX", domain)
                } else if let Some(domain) = entry.strip_prefix('.') {
                    ("SUBDOMAIN", domain)
                } else {
                    ("DOMAIN", entry)
                };
                if domain.trim_end_matches('.').split('.').any(|label| {
                    label.is_empty()
                        || !label
                            .chars()
                            .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_'))
                }) {
                    return Err(invalid());
                }
                if prefix == "SUBDOMAIN" {
                    format!("AND,((DOMAIN-SUFFIX,{domain}),(NOT,((DOMAIN,{domain}))))")
                } else {
                    format!("{prefix},{domain}")
                }
            }
            ClashRuleBehavior::Ipcidr => {
                let (ip, prefix) = entry.split_once('/').ok_or_else(invalid)?;
                let ip: IpAddr = ip.parse().map_err(|_| invalid())?;
                let prefix: u8 = prefix.parse().map_err(|_| invalid())?;
                if prefix > if ip.is_ipv4() { 32 } else { 128 } {
                    return Err(invalid());
                }
                format!(
                    "{},{ip}/{prefix}",
                    if ip.is_ipv4() { "IP-CIDR" } else { "IP-CIDR6" }
                )
            }
            ClashRuleBehavior::Classical => {
                if let Some((condition, option)) = entry.rsplit_once(',')
                    && option.trim().eq_ignore_ascii_case("no-resolve")
                    && matches!(
                        entry
                            .split(',')
                            .next()
                            .unwrap_or("")
                            .trim()
                            .to_ascii_uppercase()
                            .as_str(),
                        "IP-CIDR" | "IP-CIDR6" | "SRC-IP-CIDR" | "GEOIP"
                    )
                {
                    condition.trim().to_owned()
                } else {
                    entry.to_owned()
                }
            }
        });
    }
    if rules.is_empty() {
        return Err(ParseError::new("Rule set contains no valid rules"));
    }
    Ok(rules)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn domain_yaml_and_text_preserve_matching_semantics() {
        let expected = vec![
            "DOMAIN,example.com",
            "DOMAIN-SUFFIX,example.org",
            "AND,((DOMAIN-SUFFIX,example.net),(NOT,((DOMAIN,example.net))))",
        ];
        assert_eq!(
            parse_clash_rules(
                b"payload:\n - example.com\n - '+.example.org'\n - '.example.net'",
                ClashRuleBehavior::Domain
            )
            .unwrap(),
            expected
        );
        assert_eq!(
            parse_clash_rules(
                b"# comment\nexample.com\n+.example.org\n.example.net\n",
                ClashRuleBehavior::Domain
            )
            .unwrap(),
            expected
        );
        for invalid in [
            "payload: []",
            "payload: [example.com, '*.example.org']",
            "DOMAIN,example.com",
            "payload: [example.com]\nrules: []",
        ] {
            assert!(
                parse_clash_rules(invalid.as_bytes(), ClashRuleBehavior::Domain).is_err(),
                "{invalid}"
            );
        }
    }
    #[test]
    fn ip_and_classical_payloads() {
        assert_eq!(
            parse_clash_rules(
                b"payload: ['192.0.2.0/24', '2001:db8::/32']",
                ClashRuleBehavior::Ipcidr
            )
            .unwrap(),
            ["IP-CIDR,192.0.2.0/24", "IP-CIDR6,2001:db8::/32"]
        );
        for invalid in ["192.0.2.0/33", "2001:db8::/129", "example.com/24"] {
            assert!(parse_clash_rules(invalid.as_bytes(), ClashRuleBehavior::Ipcidr).is_err());
        }
        assert_eq!(
            parse_clash_rules(
                b"payload: ['DOMAIN,example.com', 'IP-CIDR,192.0.2.0/24,no-resolve']",
                ClashRuleBehavior::Classical
            )
            .unwrap(),
            ["DOMAIN,example.com", "IP-CIDR,192.0.2.0/24"]
        );
    }
}
