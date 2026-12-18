//! Compiled match conditions. Rule values are normalized at compile time, flow domain/address/geo are computed once in [`Subject`]
//! with zero allocations during matching, and domain conditions are indexed to avoid linear scans.
use super::{Cidr, DomainSet, Expression, Tags, inline_script_source, process_name_matches};
use aho_corasick::AhoCorasick;
use flow::{AppProtocol, FlowDescriptor};
use geo::GeoData;
use std::cell::OnceCell;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

/// Match input for a single flow.
pub struct Subject<'a> {
    pub tags: Tags,
    flow: &'a FlowDescriptor,
    geo: Option<&'a GeoData>,
    /// Lowercased domain preserving any trailing dot; used for keyword matching.
    domain: Option<String>,
    destination: Option<IpAddr>,
    source: Option<IpAddr>,
    country: OnceCell<Option<String>>,
}

impl<'a> Subject<'a> {
    pub fn new(flow: &'a FlowDescriptor, geo: Option<&'a GeoData>) -> Self {
        Self {
            tags: Tags::new(),
            flow,
            geo,
            domain: flow.domain.as_deref().map(str::to_ascii_lowercase),
            destination: flow.destination.host.parse().ok(),
            source: flow
                .source
                .as_ref()
                .and_then(|source| source.host.parse().ok()),
            country: OnceCell::new(),
        }
    }

    /// Lowercased domain without trailing dot; used for exact, suffix, and geosite matching.
    fn name(&self) -> Option<&str> {
        self.domain
            .as_deref()
            .map(|domain| domain.trim_end_matches('.'))
    }

    fn country(&self, geo: &GeoData, ip: IpAddr) -> Option<&str> {
        self.country.get_or_init(|| geo.country(ip)).as_deref()
    }
}

fn exact_value(value: &str) -> Option<String> {
    let value = value.trim_matches('.');
    (!value.is_empty()).then(|| value.to_ascii_lowercase())
}

fn suffix_value(value: &str) -> Option<String> {
    exact_value(value)
}

fn keyword_value(value: &str) -> Option<String> {
    (!value.is_empty()).then(|| value.to_ascii_lowercase())
}

fn has_suffix(name: &str, suffix: &str) -> bool {
    name == suffix
        || name.len() > suffix.len()
            && name.ends_with(suffix)
            && name.as_bytes()[name.len() - suffix.len() - 1] == b'.'
}

/// Index for exact, suffix, and keyword domain conditions recording the smallest rule index per value.
#[derive(Default)]
pub struct DomainIndex {
    exact: HashMap<String, usize>,
    suffixes: HashMap<String, usize>,
    keywords: Option<(AhoCorasick, Vec<usize>)>,
    len: usize,
}

impl DomainIndex {
    pub fn estimated_heap_bytes(&self) -> usize {
        let entries = [&self.exact, &self.suffixes].into_iter().map(|map| {
            map.capacity() * (size_of::<(String, usize)>() + 1)
                + map.keys().map(String::capacity).sum::<usize>()
        }).sum::<usize>();
        entries + self.keywords.as_ref().map_or(0, |(automaton, positions)| {
            automaton.memory_usage() + positions.capacity() * size_of::<usize>()
        })
    }

    /// Index domain conditions and return the remaining conditions in original order. Empty-valued domain conditions never match and are dropped.
    pub fn build<'e>(
        conditions: impl IntoIterator<Item = (usize, &'e Expression)>,
    ) -> (Self, Vec<(usize, &'e Expression)>) {
        let mut index = Self::default();
        let mut keywords: Vec<(String, usize)> = Vec::new();
        let mut rest = Vec::new();
        for (position, expression) in conditions {
            let (map, value) = match expression {
                Expression::Domain { value } => (&mut index.exact, exact_value(value)),
                Expression::DomainSuffix { value } => (&mut index.suffixes, suffix_value(value)),
                Expression::DomainKeyword { value } => {
                    index.len += 1;
                    if let Some(value) = keyword_value(value) {
                        keywords.push((value, position));
                    }
                    continue;
                }
                _ => {
                    rest.push((position, expression));
                    continue;
                }
            };
            index.len += 1;
            if let Some(value) = value {
                map.entry(value).or_insert(position);
            }
        }
        if !keywords.is_empty() {
            let (patterns, positions): (Vec<_>, Vec<_>) = keywords.into_iter().unzip();
            let automaton = AhoCorasick::new(patterns).expect("keywords are valid literals");
            index.keywords = Some((automaton, positions));
        }
        (index, rest)
    }

    /// Number of indexed conditions.
    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Smallest index among matching conditions.
    pub fn first(&self, subject: &Subject) -> Option<usize> {
        let domain = subject.domain.as_deref()?;
        let name = domain.trim_end_matches('.');
        let mut first = self.exact.get(name).copied();
        let mut keep = |position: usize| {
            first = Some(first.map_or(position, |current| current.min(position)));
        };
        if !self.suffixes.is_empty() {
            let labels = name.match_indices('.').map(|(index, _)| &name[index + 1..]);
            for suffix in std::iter::once(name).chain(labels) {
                if let Some(&position) = self.suffixes.get(suffix) {
                    keep(position);
                }
            }
        }
        if let Some((automaton, positions)) = &self.keywords {
            for found in automaton.find_overlapping_iter(domain) {
                keep(positions[found.pattern().as_usize()]);
            }
        }
        first
    }

    fn contains(&self, subject: &Subject) -> bool {
        let Some(domain) = subject.domain.as_deref() else {
            return false;
        };
        let name = domain.trim_end_matches('.');
        self.exact.contains_key(name)
            || (!self.suffixes.is_empty()
                && std::iter::once(name)
                    .chain(name.match_indices('.').map(|(index, _)| &name[index + 1..]))
                    .any(|suffix| self.suffixes.contains_key(suffix)))
            || self
                .keywords
                .as_ref()
                .is_some_and(|(automaton, _)| automaton.is_match(domain))
    }
}

/// Compiled condition with the same semantics as [`Expression`].
pub enum Condition {
    Domain(Option<String>),
    Suffix(Option<String>),
    Keyword(Option<String>),
    /// Domain conditions inside an `OR`.
    Domains(Box<DomainIndex>),
    DomainSet(std::sync::Arc<DomainSet>),
    IpCidr(Cidr),
    SourceIpCidr(Cidr),
    SourceMac(flow::MacAddress),
    Lan,
    GeoIp(String),
    GeoSite(String),
    Script(script::Script),
    /// Conditions requiring no preprocessing.
    Other(Expression),
    And(Vec<Condition>),
    Or(Vec<Condition>),
    Not(Box<Condition>),
}

impl Condition {
    pub fn estimated_heap_bytes(&self, seen: &mut HashSet<*const DomainSet>) -> usize {
        match self {
            Self::Domain(value) | Self::Suffix(value) | Self::Keyword(value) =>
                value.as_ref().map_or(0, String::capacity),
            Self::GeoIp(value) | Self::GeoSite(value) => value.capacity(),
            Self::Domains(index) => size_of::<DomainIndex>() + index.estimated_heap_bytes(),
            Self::And(conditions) | Self::Or(conditions) => conditions.capacity() * size_of::<Self>()
                + conditions.iter().map(|item| item.estimated_heap_bytes(seen)).sum::<usize>(),
            Self::Not(condition) => size_of::<Self>() + condition.estimated_heap_bytes(seen),
            Self::Other(expression) => expression.estimated_heap_bytes(seen),
            _ => 0, // DomainSet shares the allocation already owned by the policy.
        }
    }

    pub fn new(expression: &Expression) -> Self {
        match expression {
            Expression::DomainSet(set) => Self::DomainSet(set.clone()),
            Expression::Domain { value } => Self::Domain(exact_value(value)),
            Expression::DomainSuffix { value } => Self::Suffix(suffix_value(value)),
            Expression::DomainKeyword { value } => Self::Keyword(keyword_value(value)),
            Expression::IpCidr { value } => Self::IpCidr(*value),
            Expression::SourceIpCidr { value } => Self::SourceIpCidr(*value),
            Expression::SourceMac { value } => Self::SourceMac(*value),
            Expression::GeoIp { value } if value.eq_ignore_ascii_case("LAN") => Self::Lan,
            Expression::GeoIp { value } => Self::GeoIp(value.clone()),
            Expression::GeoSite { value } => Self::GeoSite(value.to_ascii_uppercase()),
            Expression::And { expressions } => {
                Self::And(expressions.iter().map(Self::new).collect())
            }
            Expression::Or { expressions } => {
                if expressions.iter().any(Expression::uses_script) {
                    return Self::Or(expressions.iter().map(Self::new).collect());
                }
                let (index, rest) = DomainIndex::build(expressions.iter().enumerate());
                // Compare a single domain condition directly to avoid index lookup overhead.
                if index.len() < 2 {
                    return Self::Or(expressions.iter().map(Self::new).collect());
                }
                let mut conditions = vec![Self::Domains(Box::new(index))];
                conditions.extend(
                    rest.into_iter()
                        .map(|(_, expression)| Self::new(expression)),
                );
                Self::Or(conditions)
            }
            Expression::Not { expression } => Self::Not(Box::new(Self::new(expression))),
            Expression::Script { value } => Self::Script(script::Script::new(
                &value.name,
                script::Source {
                    code: value.code.clone(),
                    geoip: value.geoip,
                    geosite: value.geosite.clone(),
                },
            )),
            Expression::ScriptInline { value } => Self::Script(script::Script::new(
                "script.inline",
                inline_script_source(value),
            )),
            other => Self::Other(other.clone()),
        }
    }

    /// Preserve unknown state when connection facts are missing, especially under negation.
    pub fn matches_known(&self, subject: &mut Subject<'_>) -> Option<bool> {
        match self {
            Self::And(conditions) | Self::Or(conditions) => {
                let decisive = matches!(self, Self::Or(_));
                let mut unknown = false;
                for condition in conditions {
                    match condition.matches_known(subject) {
                        Some(value) if value == decisive => return Some(value),
                        None => unknown = true,
                        _ => {}
                    }
                }
                (!unknown).then_some(!decisive)
            }
            Self::Not(child) => child.matches_known(subject).map(|value| !value),
            Self::Domain(_) | Self::Suffix(_) | Self::Keyword(_) | Self::Domains(_) | Self::DomainSet(_)
            | Self::GeoSite(_) if subject.domain.is_none() => None,
            Self::IpCidr(_) | Self::Lan | Self::GeoIp(_) if subject.destination.is_none() => None,
            Self::SourceIpCidr(_) if subject.source.is_none() => None,
            Self::SourceMac(value) => subject.flow.source_mac.map(|mac| mac == *value),
            Self::Other(expr) if expr.missing_field(subject.flow).is_some() => None,
            _ => Some(self.matches(subject)),
        }
    }

    pub fn matches(&self, subject: &mut Subject) -> bool {
        self.match_result(subject) == Some(true)
    }

    // When source MAC or application bundle ID is unavailable, negation must not produce a match.
    fn match_result(&self, subject: &mut Subject) -> Option<bool> {
        Some(match self {
            Self::Other(Expression::Tag { value }) => value.matches(&subject.tags),
            Self::Domain(value) => value
                .as_deref()
                .is_some_and(|value| subject.name() == Some(value)),
            Self::Suffix(value) => value
                .as_deref()
                .zip(subject.name())
                .is_some_and(|(suffix, name)| has_suffix(name, suffix)),
            Self::Keyword(value) => value
                .as_deref()
                .zip(subject.domain.as_deref())
                .is_some_and(|(keyword, domain)| domain.contains(keyword)),
            Self::Domains(index) => index.contains(subject),
            Self::DomainSet(set) => subject.name().is_some_and(|name| set.contains(name)),
            Self::IpCidr(value) => subject.destination.is_some_and(|ip| value.contains(ip)),
            Self::SourceIpCidr(value) => subject.source.is_some_and(|ip| value.contains(ip)),
            Self::SourceMac(value) => return subject.flow.source_mac.map(|mac| mac == *value),
            // Consistent with other geo codes, does not match when geo data is not loaded.
            Self::Lan => subject.geo.is_some() && subject.destination.is_some_and(geo::is_lan),
            Self::GeoIp(code) => subject
                .geo
                .zip(subject.destination)
                .and_then(|(geo, ip)| subject.country(geo, ip))
                .is_some_and(|country| country.eq_ignore_ascii_case(code)),
            Self::GeoSite(code) => subject
                .geo
                .zip(subject.name())
                .is_some_and(|(geo, name)| geo.site_contains(code, name)),
            Self::Script(script) => {
                script.matches_with_tags(subject.flow, subject.geo, &subject.tags)
            }
            Self::Other(expression @ (Expression::BundleId { .. } | Expression::OwnerBundleId { .. }))
                if expression.missing_field(subject.flow).is_some() => return None,
            Self::Other(expression) => other(expression, subject.flow),
            Self::And(conditions) => return Self::combine(conditions, subject, true),
            Self::Or(conditions) => return Self::combine(conditions, subject, false),
            Self::Not(condition) => return condition.match_result(subject).map(|matched| !matched),
        })
    }

    fn combine(conditions: &[Self], subject: &mut Subject, all: bool) -> Option<bool> {
        let mut unknown = false;
        for condition in conditions {
            match condition.match_result(subject) {
                Some(matched) if matched != all => return Some(matched),
                None => unknown = true,
                _ => {}
            }
        }
        (!unknown).then_some(all)
    }
}

fn ancestors(flow: &FlowDescriptor) -> impl Iterator<Item = &str> {
    flow.application
        .iter()
        .flat_map(|app| &app.ancestors)
        .map(String::as_str)
}

fn other(expression: &Expression, flow: &FlowDescriptor) -> bool {
    match expression {
        Expression::BundleId { value } => {
            flow.application
                .as_ref()
                .and_then(|app| app.bundle_id.as_deref())
                == Some(value)
        }
        Expression::SigningId { value } => {
            flow.application
                .as_ref()
                .and_then(|app| app.signing_id.as_deref())
                == Some(value)
        }
        Expression::OwnerBundleId { value } => {
            flow.application
                .as_ref()
                .and_then(|app| app.owner_bundle_id.as_deref())
                == Some(value)
        }
        Expression::ProcessName { value } => flow
            .application
            .as_ref()
            .and_then(|app| app.executable.as_deref())
            .is_some_and(|exec| process_name_matches(exec, value, cfg!(windows))),
        Expression::ProcessPathRegex { value } => flow
            .application
            .as_ref()
            .and_then(|app| app.executable.as_deref())
            .is_some_and(|path| std::path::Path::new(path).is_absolute() && value.0.is_match(path)),
        Expression::AncestorName { value } => {
            ancestors(flow).any(|path| process_name_matches(path, value, cfg!(windows)))
        }
        Expression::AncestorPathRegex { value } => ancestors(flow)
            .any(|path| std::path::Path::new(path).is_absolute() && value.0.is_match(path)),
        Expression::DestinationPort { value } => flow.destination.port == *value,
        Expression::SourcePort { value } => flow
            .source
            .as_ref()
            .is_some_and(|source| source.port == *value),
        Expression::Network { value } => flow.transport == *value,
        Expression::Protocol { value } => {
            flow.protocol == Some(*value)
                || (*value == AppProtocol::Http && flow.protocol == Some(AppProtocol::HttpConnect))
        }
        Expression::Interface { value } => [&flow.network.interface, &flow.network.service]
            .into_iter()
            .flatten()
            .any(|name| name.eq_ignore_ascii_case(value)),
        Expression::InterfaceType { value } => flow.network.interface_type == Some(*value),
        Expression::InboundName { value } => flow
            .inbound
            .as_ref()
            .is_some_and(|inbound| inbound.name.eq_ignore_ascii_case(value)),
        Expression::InboundProto { value } => flow
            .inbound
            .as_ref()
            .is_some_and(|inbound| inbound.proto == *value),
        Expression::InboundPort { value } => flow
            .inbound
            .as_ref()
            .is_some_and(|inbound| inbound.port == *value),
        // Rule sets are expanded when building policy; all other conditions are converted at compile time.
        _ => false,
    }
}
