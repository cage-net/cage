use crate::Config;
use geo::GeoData;
use hickory_proto::rr::Name;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", try_from = "RoutingFields")]
pub struct Routing {
    #[serde(skip_serializing_if = "RoutingMode::is_dns_rules")]
    pub mode: RoutingMode,
    #[serde(default)]
    pub rules: Vec<Rule>,
    /// Upstreams tried in failover order when no routing rule matches.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fallback: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RoutingFields {
    #[serde(default)]
    mode: RoutingMode,
    #[serde(default)]
    rules: Vec<Rule>,
    fallback: Option<Vec<String>>,
}

impl TryFrom<RoutingFields> for Routing {
    type Error = &'static str;

    fn try_from(fields: RoutingFields) -> Result<Self, Self::Error> {
        let fallback = match (fields.mode, fields.fallback) {
            (_, Some(fallback)) => fallback,
            (RoutingMode::TrafficRules, None) => Vec::new(),
            (RoutingMode::DnsRules, None) => return Err("DNS routing requires fallback"),
        };
        Ok(Self {
            mode: fields.mode,
            rules: fields.rules,
            fallback,
        })
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RoutingMode {
    #[default]
    DnsRules,
    TrafficRules,
}

impl RoutingMode {
    fn is_dns_rules(&self) -> bool {
        *self == Self::DnsRules
    }
}

/// Each condition object accepts exactly one match criterion.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Match {
    #[serde(rename = "domain.name")]
    Domain(Vec<String>),
    #[serde(rename = "domain.suffix")]
    Suffix(Vec<String>),
    #[serde(rename = "domain.geo")]
    Geosite(Vec<String>),
    #[serde(rename = "query.type")]
    QueryType(Vec<String>),
    #[serde(rename = "inline_script")]
    InlineScript(String),
    /// Reserved syntax for named scripts; currently rejected during validation.
    #[serde(rename = "script")]
    Script(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub r#match: Match,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub geosite: Vec<String>,
    pub upstream: Vec<String>,
}

impl Rule {
    /// Reuses pre-apply QuickJS syntax validation when editing a single rule without executing the matcher.
    pub fn validate_inline_script(&self) -> Result<(), String> {
        if let Match::InlineScript(expression) = &self.r#match {
            if expression.trim().is_empty() {
                return Err("inline script must not be empty".into());
            }
            script::check(&self.script_source(expression))
                .map_err(|error| format!("inline script: {error}"))?;
        }
        Ok(())
    }

    fn sites(&self) -> &[String] {
        match &self.r#match {
            Match::Geosite(sites) => sites,
            _ => &self.geosite,
        }
    }

    fn script_source(&self, expression: &str) -> script::Source {
        script::Source {
            code: format!("function match(query) {{ return (\n{expression}\n); }}"),
            geoip: false,
            geosite: self
                .geosite
                .iter()
                .map(|site| site.to_ascii_uppercase())
                .collect(),
        }
    }
}

impl Routing {
    pub(crate) fn validate(&self, names: &HashSet<String>) -> Result<(), String> {
        if self.mode == RoutingMode::TrafficRules {
            return Ok(());
        }
        let validate_backends = |selected: &[String]| {
            if selected.is_empty() {
                return Err("DNS routing upstream list must not be empty".into());
            }
            let mut seen = HashSet::new();
            for name in selected {
                if !names.contains(&name.to_lowercase()) {
                    return Err(format!("DNS routing upstream '{name}' does not exist"));
                }
                if !seen.insert(name.to_lowercase()) {
                    return Err(format!("duplicate DNS routing upstream '{name}'"));
                }
            }
            Ok(())
        };
        validate_backends(&self.fallback)?;
        for (index, rule) in self.rules.iter().enumerate() {
            let problem = |message: String| format!("DNS routing rule {}: {message}", index + 1);
            match &rule.r#match {
                Match::Domain(values) | Match::Suffix(values) => {
                    if values.is_empty() || values.iter().any(|domain| !valid_domain(domain)) {
                        return Err(problem("domain list must be non-empty and valid".into()));
                    }
                }
                Match::Geosite(values) if values.is_empty() => {
                    return Err(problem("geosite category list must not be empty".into()));
                }
                Match::QueryType(values) => {
                    if values.is_empty()
                        || values.iter().any(|value| parse_query_type(value).is_err())
                    {
                        return Err(problem("query type list is empty or invalid".into()));
                    }
                }
                Match::InlineScript(_) => rule.validate_inline_script().map_err(problem)?,
                Match::Script(_) => {
                    return Err(problem("named script references are not supported yet; use inline_script".into()));
                }
                _ => {}
            }
            if !matches!(rule.r#match, Match::InlineScript(_)) && !rule.geosite.is_empty() {
                return Err(problem("only inline_script rules may declare geosite categories".into()));
            }
            if rule
                .sites()
                .iter()
                .any(|code| code.trim().is_empty() || code.trim() != code)
            {
                return Err(problem("invalid geosite category".into()));
            }
            validate_backends(&rule.upstream)?;
        }
        Ok(())
    }
}

enum CompiledMatch {
    Domain(Vec<String>),
    Suffix(Vec<String>),
    Geosite(Vec<String>),
    QueryType(Vec<hickory_proto::rr::RecordType>),
    Script(script::Script),
}

struct CompiledRule {
    condition: CompiledMatch,
    backends: Vec<usize>,
}

pub(crate) struct Router {
    rules: Vec<CompiledRule>,
    fallback: Vec<usize>,
    geo: GeoData,
}

impl Router {
    pub(crate) fn geo_rule_memory_bytes(&self) -> usize {
        self.geo.estimated_site_bytes()
    }

    fn settings(config: &Config) -> Option<&Routing> {
        config
            .routing
            .as_ref()
            .filter(|routing| routing.mode == RoutingMode::DnsRules)
    }

    pub(crate) fn sites(config: &Config) -> impl Iterator<Item = &str> {
        Self::settings(config)
            .into_iter()
            .flat_map(|routing| &routing.rules)
            .flat_map(Rule::sites)
            .map(String::as_str)
    }

    pub(crate) fn new(config: &Config, files: &geo::DataFiles) -> Result<Self, String> {
        let sites = Self::sites(config).map(str::to_ascii_uppercase).collect();
        let geo = GeoData::from_files(files, &HashSet::new(), &sites)
            .map_err(|error| error.to_string())?;
        Ok(Self::with_geo(config, geo))
    }

    fn with_geo(config: &Config, geo: GeoData) -> Self {
        let indices = |names: &[String]| {
            names
                .iter()
                .map(|name| {
                    config
                        .upstream
                        .iter()
                        .position(|u| u.name.to_lowercase() == name.to_lowercase())
                        .expect("validated DNS backend")
                })
                .collect()
        };
        let rules = Self::settings(config)
            .into_iter()
            .flat_map(|routing| &routing.rules)
            .enumerate()
            .map(|(index, rule)| CompiledRule {
                condition: match &rule.r#match {
                    Match::Domain(values) => CompiledMatch::Domain(
                        values.iter().map(|value| normalized(value)).collect(),
                    ),
                    Match::Suffix(values) => CompiledMatch::Suffix(
                        values.iter().map(|value| normalized(value)).collect(),
                    ),
                    Match::Geosite(values) => CompiledMatch::Geosite(
                        values
                            .iter()
                            .map(|value| value.to_ascii_uppercase())
                            .collect(),
                    ),
                    Match::QueryType(values) => CompiledMatch::QueryType(
                        values
                            .iter()
                            .map(|value| parse_query_type(value).expect("validated DNS query type"))
                            .collect(),
                    ),
                    Match::InlineScript(expression) => CompiledMatch::Script(script::Script::new(
                        &format!("DNS routing {}", index + 1),
                        rule.script_source(expression),
                    )),
                    Match::Script(_) => unreachable!("validated DNS condition"),
                },
                backends: indices(&rule.upstream),
            })
            .collect();
        let fallback = Self::settings(config)
            .map(|routing| indices(&routing.fallback))
            .unwrap_or_else(|| (0..config.upstream.len()).collect());
        Self {
            rules,
            fallback,
            geo,
        }
    }

    #[cfg(test)]
    pub(crate) fn select(
        &self,
        name: &Name,
        record_type: hickory_proto::rr::RecordType,
    ) -> &[usize] {
        self.select_detail(name, record_type).2
    }

    pub(crate) fn select_detail(
        &self,
        name: &Name,
        record_type: hickory_proto::rr::RecordType,
    ) -> (Option<usize>, Option<&'static str>, &[usize]) {
        let domain = normalized(&name.to_ascii());
        for (index, rule) in self.rules.iter().enumerate() {
            let (matched, reason) = match &rule.condition {
                CompiledMatch::Domain(values) => (values.contains(&domain), "domain.name"),
                CompiledMatch::Suffix(values) => (
                    values.iter().any(|suffix| {
                        domain == *suffix
                            || domain
                                .strip_suffix(suffix)
                                .is_some_and(|prefix| prefix.ends_with('.'))
                    }),
                    "domain.suffix",
                ),
                CompiledMatch::Geosite(values) => (
                    values
                        .iter()
                        .any(|code| self.geo.site_matches(code, &domain)),
                    "domain.geo",
                ),
                CompiledMatch::QueryType(values) => (values.contains(&record_type), "query.type"),
                CompiledMatch::Script(script) => (
                    script.matches_dns(&domain, &record_type.to_string(), Some(&self.geo)),
                    "inline_script",
                ),
            };
            if matched {
                return (Some(index), Some(reason), &rule.backends);
            }
        }
        (None, None, &self.fallback)
    }
}

pub(crate) fn parse_query_type(value: &str) -> Result<hickory_proto::rr::RecordType, String> {
    if value.eq_ignore_ascii_case("IXFR") {
        return Ok(hickory_proto::rr::RecordType::IXFR);
    }
    value
        .to_ascii_uppercase()
        .parse()
        .map_err(|_| format!("invalid DNS query type: {value}"))
}

pub(crate) fn valid_domain(domain: &str) -> bool {
    domain.trim() == domain
        && !domain.is_empty()
        && !domain.starts_with('.')
        && !domain.contains(['*', '?', ','])
        && !domain.chars().any(|c| c.is_whitespace() || c.is_control())
        && Name::from_utf8(domain).is_ok()
        && !normalized(domain).is_empty()
}

pub(crate) fn normalized(domain: &str) -> String {
    Name::from_utf8(domain)
        .map(|name| name.to_ascii().trim_end_matches('.').to_ascii_lowercase())
        .unwrap_or_else(|_| domain.trim_end_matches('.').to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn geosite_rules_use_loaded_categories_and_reject_unknown_categories() {
        let directory =
            std::env::temp_dir().join(format!("cage-dns-geosite-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        // Minimal protobuf: one GOOGLE category containing a domain suffix.
        std::fs::write(
            directory.join("geosite.dat"),
            b"\x0a\x19\x0a\x06GOOGLE\x12\x0f\x08\x02\x12\x0bgoogle.test",
        )
        .unwrap();
        let mut settings: Config = serde_json::from_value(serde_json::json!({
            "upstream":[
                {"name":"clean","type":"udp","server":"127.0.0.1"},
                {"name":"default","type":"udp","server":"127.0.0.2"}
            ],
            "routing":{"rules":[{"match":{"domain.geo":["google"]},"upstream":["clean"]}],"fallback":["default"]}
        }))
        .unwrap();
        settings.validate().unwrap();
        let geo = GeoData::from_dir(
            &directory,
            &HashSet::new(),
            &HashSet::from(["GOOGLE".into()]),
        )
        .unwrap();
        let router = Router::with_geo(&settings, geo);
        assert_eq!(
            router.select(
                &Name::from_ascii("www.google.test").unwrap(),
                hickory_proto::rr::RecordType::A
            ),
            [0]
        );
        assert_eq!(
            router.select(
                &Name::from_ascii("notgoogle.test").unwrap(),
                hickory_proto::rr::RecordType::A
            ),
            [1]
        );
        #[cfg(feature = "script")]
        {
            let geo = router.geo;
            let rule = &mut settings.routing.as_mut().unwrap().rules[0];
            rule.r#match = Match::InlineScript(
                "geosite(query.domain, 'google') && query.type === 'AAAA'".into(),
            );
            rule.geosite = vec!["google".into()];
            settings.validate().unwrap();
            let router = Router::with_geo(&settings, geo);
            let name = Name::from_ascii("www.google.test").unwrap();
            assert_eq!(
                router.select(&name, hickory_proto::rr::RecordType::AAAA),
                [0]
            );
            assert_eq!(router.select(&name, hickory_proto::rr::RecordType::A), [1]);
        }
        #[cfg(not(feature = "script"))]
        {
            let rule = &mut settings.routing.as_mut().unwrap().rules[0];
            rule.r#match = Match::InlineScript(
                "geosite(query.domain, 'google') && query.type === 'AAAA'".into(),
            );
            rule.geosite = vec!["google".into()];
            assert!(
                settings
                    .validate()
                    .unwrap_err()
                    .contains("Feature 'script' is not enabled")
            );
        }
        assert!(
            GeoData::from_dir(
                &directory,
                &HashSet::new(),
                &HashSet::from(["UNKNOWN".into()])
            )
            .is_err()
        );
        std::fs::remove_dir_all(directory).unwrap();
    }
}
