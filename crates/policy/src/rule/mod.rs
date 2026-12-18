//! Rule expressions, condition parsing, and matching.

pub use config_model::ScriptDefinition;
use flow::{AppProtocol, FlowDescriptor, InboundProtocol, InterfaceType, MacAddress, Transport};
use geo::GeoData;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

mod domain_set;
pub mod v1;
pub use domain_set::DomainSet;
mod matcher;
pub use matcher::{Condition, DomainIndex, Subject};
mod tag;
pub use tag::{Tag, TagValue, Tags};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError(pub String);

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ParseError {}

/// IP CIDR range, serialized as a string such as `10.0.0.0/8`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Cidr {
    address: IpAddr,
    prefix: u8,
}

impl Cidr {
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.address, ip) {
            (IpAddr::V4(network), IpAddr::V4(ip)) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                u32::from(network) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(network), IpAddr::V6(ip)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                u128::from(network) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}

impl FromStr for Cidr {
    type Err = ParseError;

    /// Omitting the prefix length treats the value as a single host address.
    fn from_str(value: &str) -> Result<Self, ParseError> {
        let (address, prefix) = match value.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix)),
            None => (value, None),
        };
        let Ok(address) = address.trim().parse::<IpAddr>() else {
            return error(format!("Invalid IP address: {value}"));
        };
        let max = if address.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            Some(prefix) => match prefix.trim().parse::<u8>() {
                Ok(prefix) if prefix <= max => prefix,
                _ => return error(format!("Invalid prefix length: {value}")),
            },
            None => max,
        };
        Ok(Self { address, prefix })
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.address, self.prefix)
    }
}

impl TryFrom<String> for Cidr {
    type Error = ParseError;

    fn try_from(value: String) -> Result<Self, ParseError> {
        value.parse()
    }
}

impl From<Cidr> for String {
    fn from(value: Cidr) -> Self {
        value.to_string()
    }
}

fn error<T>(message: impl Into<String>) -> Result<T, ParseError> {
    Err(ParseError(message.into()))
}

/// Compiled at config load time and reused during matching; serializes back to the original pattern string.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PathRegex(regex::Regex);

impl PartialEq for PathRegex {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_str() == other.0.as_str()
    }
}

impl Eq for PathRegex {}

impl TryFrom<String> for PathRegex {
    type Error = ParseError;

    fn try_from(value: String) -> Result<Self, ParseError> {
        if value.is_empty() {
            return error("Path regex cannot be empty");
        }
        regex::Regex::new(&value)
            .map(Self)
            .map_err(|err| ParseError(format!("Invalid path regex: {err}")))
    }
}

impl From<PathRegex> for String {
    fn from(value: PathRegex) -> Self {
        value.0.as_str().to_owned()
    }
}

/// Skip regex groups, character classes, escapes, and quantifiers while respecting outer rule delimiters.
fn regex_value_end(input: &str) -> usize {
    let (mut groups, mut classes, mut braces, mut escaped) = (0usize, 0usize, 0usize, false);
    for (index, ch) in input.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' => escaped = true,
            '[' => classes += 1,
            ']' if classes > 0 => classes -= 1,
            _ if classes > 0 => {}
            '(' => groups += 1,
            ')' if groups > 0 => groups -= 1,
            ')' => return index,
            '{' => braces += 1,
            '}' if braces > 0 => braces -= 1,
            ',' if groups == 0 && braces == 0 => return index,
            _ => {}
        }
    }
    input.len()
}

/// Match condition after expanding a named script.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptSet {
    pub name: String,
    pub code: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub geoip: bool,
    /// Uppercased category codes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub geosite: Vec<String>,
}

fn inline_script_source(expression: &str) -> script::Source {
    let body = format!("\"use strict\"; return (\n{expression}\n);");
    let body = serde_json::to_string(&body).expect("string serialization cannot fail");
    script::Source {
        code: format!("globalThis.match = Function(\"flow\", {body});"),
        geoip: false,
        geosite: Vec::new(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Expression {
    Tag {
        value: Tag,
    },
    Domain {
        value: String,
    },
    DomainSuffix {
        value: String,
    },
    DomainKeyword {
        value: String,
    },
    IpCidr {
        value: Cidr,
    },
    SourceIpCidr {
        value: Cidr,
    },
    SourceMac {
        value: MacAddress,
    },
    GeoIp {
        value: String,
    },
    GeoSite {
        value: String,
    },
    BundleId {
        value: String,
    },
    SigningId {
        value: String,
    },
    OwnerBundleId {
        value: String,
    },
    ProcessName {
        value: String,
    },
    ProcessPathRegex {
        value: PathRegex,
    },
    AncestorName {
        value: String,
    },
    AncestorPathRegex {
        value: PathRegex,
    },
    DestinationPort {
        value: u16,
    },
    SourcePort {
        value: u16,
    },
    Network {
        value: Transport,
    },
    Protocol {
        value: AppProtocol,
    },
    Interface {
        value: String,
    },
    InterfaceType {
        value: InterfaceType,
    },
    InboundName {
        value: String,
    },
    InboundProto {
        value: InboundProtocol,
    },
    InboundPort {
        value: u16,
    },
    RuleSet {
        name: String,
    },
    ScriptRef {
        name: String,
    },
    Script {
        value: ScriptSet,
    },
    ScriptInline {
        value: String,
    },
    And {
        expressions: Vec<Expression>,
    },
    Or {
        expressions: Vec<Expression>,
    },
    Not {
        expression: Box<Expression>,
    },
    #[serde(untagged, skip_deserializing)]
    DomainSet(std::sync::Arc<DomainSet>),
}

fn tag_bytes(value: &TagValue) -> usize {
    match value {
        TagValue::Bool(_) => 0,
        TagValue::String(value) => value.capacity(),
    }
}

impl Expression {
    /// Allocations owned by the expression, excluding the inline value.
    /// The same compiled domain set may be retained by several rules.
    pub fn estimated_heap_bytes(&self, seen: &mut HashSet<*const DomainSet>) -> usize {
        match self {
            Self::Domain { value }
            | Self::DomainSuffix { value }
            | Self::DomainKeyword { value }
            | Self::GeoIp { value }
            | Self::GeoSite { value }
            | Self::BundleId { value }
            | Self::SigningId { value }
            | Self::OwnerBundleId { value }
            | Self::ProcessName { value }
            | Self::AncestorName { value }
            | Self::Interface { value }
            | Self::InboundName { value }
            | Self::ScriptInline { value }
            | Self::RuleSet { name: value }
            | Self::ScriptRef { name: value } => value.capacity(),
            Self::Tag { value } => value.key.capacity() + tag_bytes(&value.value),
            Self::Script { value } => {
                value.name.capacity()
                    + value.code.capacity()
                    + value.geosite.capacity() * size_of::<String>()
                    + value.geosite.iter().map(String::capacity).sum::<usize>()
            }
            Self::And { expressions } | Self::Or { expressions } => {
                expressions.capacity() * size_of::<Self>()
                    + expressions
                        .iter()
                        .map(|item| item.estimated_heap_bytes(seen))
                        .sum::<usize>()
            }
            Self::Not { expression } => size_of::<Self>() + expression.estimated_heap_bytes(seen),
            Self::DomainSet(set) if seen.insert(std::sync::Arc::as_ptr(set)) => {
                size_of::<DomainSet>() + set.heap_bytes()
            }
            _ => 0,
        }
    }

    /// Parse a standalone match condition without an action, for use in rule sets.
    pub fn parse_condition(line: &str) -> Result<Self, ParseError> {
        let (expression, rest) = parse_condition(line.trim())?;
        if !rest.trim().is_empty() {
            return error("Unexpected extra fields after match condition");
        }
        Ok(expression)
    }

    /// Parse a rule line (`type,value,policy`), returning the condition expression and policy name. Types are case-insensitive.
    ///
    /// Clash-compatible types: `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `IP-CIDR` (including `IP-CIDR6`),
    /// `GEOIP`, `GEOSITE`, `DST-PORT`, `NETWORK` (`TCP` or `UDP`), `BUNDLE-ID`, `SIGNING-ID`, `PROCESS-NAME`,
    /// `MATCH`, and nested `AND`, `OR`, `NOT`, e.g. `AND,((DOMAIN-SUFFIX,a.com),(DST-PORT,443)),PROXY`.
    /// `PROCESS-PATH-REGEX` (`app.path-regex`) matches the full executable path.
    /// `ANCESTOR-PROCESS-NAME` (`app.ancestor-name`) and `ANCESTOR-PROCESS-PATH-REGEX` (`app.ancestor-path-regex`)
    /// match any ancestor process, excluding the initiating process itself.
    /// `OWNER-BUNDLE-ID` (`app.owner-bundle-id`) matches the owning app's bundle ID, including helper binaries inside its bundle and system services acting on its behalf.
    ///
    /// Also supports Clash `SRC-IP-CIDR`, `SRC-PORT`, plus `INBOUND`, `INBOUND-PROTO`, and `INBOUND-PORT`.
    /// `PROTOCOL` matches the identified application protocol (`TLS`, `QUIC`, `HTTP`, `SSH`).
    /// `INTERFACE` matches the original egress interface device name or network service name; `INTERFACE-TYPE` matches its type (`WIFI`, `WIRED`, `CELLULAR`, `VIRTUAL`).
    ///
    /// Native `object.attribute` aliases are equivalent and can be mixed freely: `domain.name`, `domain.suffix`,
    /// `domain.keyword`, `domain.geo`, `src.ip`, `src.mac` (`SRC-MAC`), `src.port`, `dst.ip`, `dst.ip.geo`, `dst.port`,
    /// `network`, `protocol`, `network.interface`, `network.interface-type`, `inbound.name`, `inbound.proto`,
    /// `inbound.port`, `app.name`, `app.bundle-id`, `app.signing-id`, `app.owner-bundle-id`.
    pub fn parse(line: &str) -> Result<(Self, &str), ParseError> {
        let (expression, rest) = parse_condition(line.trim())?;
        let Some(target) = rest.trim_start().strip_prefix(',') else {
            return error("Missing policy");
        };
        let target = target.trim();
        if target.is_empty() {
            return error("Missing policy");
        }
        // `no-resolve` is a Clash IP rule option; we never resolve domains here, so ignore it.
        let mut fields = target.split(',');
        let target = fields.next().unwrap_or_default().trim();
        if target.is_empty() || target.contains(['(', ')']) {
            return error("Missing policy");
        }
        if fields.any(|field| !field.trim().eq_ignore_ascii_case("no-resolve")) {
            return error("Unexpected extra fields after policy");
        }
        Ok((expression, target))
    }

    pub fn tags(&self, visit: &mut impl FnMut(&Tag)) {
        match self {
            Self::Tag { value } => visit(value),
            Self::And { expressions } | Self::Or { expressions } => {
                for expression in expressions {
                    expression.tags(visit);
                }
            }
            Self::Not { expression } => expression.tags(visit),
            _ => {}
        }
    }

    pub fn reads_tags(&self) -> bool {
        let mut reads = false;
        self.tags(&mut |_| reads = true);
        reads
    }

    /// Connection fact required by this condition but missing from the flow. Missing classifier keys keep standard equality semantics.
    pub fn missing_field(&self, flow: &FlowDescriptor) -> Option<&'static str> {
        let app = flow.application.as_ref();
        match self {
            Self::DomainSet(_)
            | Self::Domain { .. }
            | Self::DomainSuffix { .. }
            | Self::DomainKeyword { .. }
            | Self::GeoSite { .. }
                if flow.domain.is_none() =>
            {
                Some("domain")
            }
            Self::IpCidr { .. } | Self::GeoIp { .. }
                if flow.destination.host.parse::<std::net::IpAddr>().is_err() =>
            {
                Some("destination IP")
            }
            Self::SourceMac { .. } if flow.source_mac.is_none() => Some("source MAC address"),
            Self::SourceIpCidr { .. } | Self::SourcePort { .. } if flow.source.is_none() => {
                Some("source address")
            }
            Self::Protocol { value }
                if value.transport() == flow.transport && flow.protocol.is_none() =>
            {
                Some("application protocol")
            }
            Self::ProcessName { .. } | Self::ProcessPathRegex { .. }
                if app.and_then(|app| app.executable.as_ref()).is_none() =>
            {
                Some("process")
            }
            Self::BundleId { .. } if app.and_then(|app| app.bundle_id.as_ref()).is_none() => {
                Some("application bundle ID")
            }
            Self::SigningId { .. } if app.and_then(|app| app.signing_id.as_ref()).is_none() => {
                Some("application signing ID")
            }
            Self::OwnerBundleId { .. }
                if app.and_then(|app| app.owner_bundle_id.as_ref()).is_none() =>
            {
                Some("owning application")
            }
            Self::AncestorName { .. } | Self::AncestorPathRegex { .. } if app.is_none() => {
                Some("parent processes")
            }
            Self::Interface { .. }
                if flow.network.interface.is_none() && flow.network.service.is_none() =>
            {
                Some("network interface")
            }
            Self::InterfaceType { .. } if flow.network.interface_type.is_none() => {
                Some("network interface type")
            }
            Self::InboundName { .. } | Self::InboundProto { .. } | Self::InboundPort { .. }
                if flow.inbound.is_none() =>
            {
                Some("inbound")
            }
            _ => None,
        }
    }

    /// Whether the expression depends on the flow's domain.
    pub fn uses_domain(&self) -> bool {
        match self {
            Self::DomainSet(_) | Self::Domain { .. }
            | Self::DomainSuffix { .. }
            | Self::DomainKeyword { .. }
            | Self::GeoSite { .. }
            // Cannot predict which fields a script reads, so assume dependence.
            | Self::Script { .. }
            | Self::ScriptInline { .. } => true,
            Self::And { expressions } | Self::Or { expressions } => {
                expressions.iter().any(Self::uses_domain)
            }
            Self::Not { expression } => expression.uses_domain(),
            Self::RuleSet { .. } => false,
            _ => false,
        }
    }

    /// Whether the expression depends on the destination IP address.
    pub fn uses_address(&self) -> bool {
        match self {
            Self::IpCidr { .. } | Self::GeoIp { .. } => true,
            Self::And { expressions } | Self::Or { expressions } => {
                expressions.iter().any(Self::uses_address)
            }
            Self::Not { expression } => expression.uses_address(),
            _ => false,
        }
    }

    /// Whether the expression depends on the application protocol.
    pub fn uses_protocol(&self) -> bool {
        match self {
            Self::Protocol { .. } | Self::Script { .. } | Self::ScriptInline { .. } => true,
            Self::And { expressions } | Self::Or { expressions } => {
                expressions.iter().any(Self::uses_protocol)
            }
            Self::Not { expression } => expression.uses_protocol(),
            _ => false,
        }
    }

    /// Whether the expression depends on the egress interface network service name.
    pub fn uses_interface(&self) -> bool {
        match self {
            Self::Interface { .. } | Self::Script { .. } | Self::ScriptInline { .. } => true,
            Self::And { expressions } | Self::Or { expressions } => {
                expressions.iter().any(Self::uses_interface)
            }
            Self::Not { expression } => expression.uses_interface(),
            _ => false,
        }
    }

    /// Scripts may read or write tags, so condition and rule evaluation order must be preserved.
    pub fn uses_script(&self) -> bool {
        match self {
            Self::Script { .. } | Self::ScriptInline { .. } => true,
            Self::And { expressions } | Self::Or { expressions } => {
                expressions.iter().any(Self::uses_script)
            }
            Self::Not { expression } => expression.uses_script(),
            _ => false,
        }
    }

    /// Validate inline script syntax without executing the match function.
    pub fn validate_inline_scripts(&self) -> Result<(), ParseError> {
        match self {
            Self::ScriptInline { value } => script::check(&inline_script_source(value))
                .map_err(|err| ParseError(format!("Inline script: {err}"))),
            Self::And { expressions } | Self::Or { expressions } => expressions
                .iter()
                .try_for_each(Self::validate_inline_scripts),
            Self::Not { expression } => expression.validate_inline_scripts(),
            _ => Ok(()),
        }
    }

    pub fn matches(&self, flow: &FlowDescriptor) -> bool {
        self.matches_with_geo(flow, None)
    }

    pub fn geo_codes(&self, countries: &mut HashSet<String>, sites: &mut HashSet<String>) {
        match self {
            Self::GeoIp { value } => {
                countries.insert(value.to_ascii_uppercase());
            }
            Self::GeoSite { value } => {
                sites.insert(value.to_ascii_uppercase());
            }
            Self::Script { value } => {
                // Scripts may query any country; any non-LAN code ensures GeoIP data is loaded.
                if value.geoip {
                    countries.insert("US".into());
                }
                sites.extend(value.geosite.iter().cloned());
            }
            Self::And { expressions } | Self::Or { expressions } => {
                for expression in expressions {
                    expression.geo_codes(countries, sites);
                }
            }
            Self::Not { expression } => expression.geo_codes(countries, sites),
            Self::RuleSet { .. } => {}
            _ => {}
        }
    }

    /// One-shot match; compile into a [`Condition`] for repeated evaluation.
    pub fn matches_with_geo(&self, flow: &FlowDescriptor, geo: Option<&GeoData>) -> bool {
        Condition::new(self).matches(&mut Subject::new(flow, geo))
    }
}

fn process_name_matches(executable: &str, value: &str, windows: bool) -> bool {
    let filename = executable.rsplit(['/', '\\']).next().unwrap_or(executable);
    let without_exe = |name: &str| {
        name.len()
            .checked_sub(4)
            .filter(|&end| {
                name.get(end..)
                    .is_some_and(|suffix| suffix.eq_ignore_ascii_case(".exe"))
            })
            .unwrap_or(name.len())
    };
    if windows {
        let filename = &filename[..without_exe(filename)];
        let value = &value[..without_exe(value)];
        !value.is_empty() && filename.eq_ignore_ascii_case(value)
    } else {
        filename.eq_ignore_ascii_case(value)
    }
}

fn parse_condition(input: &str) -> Result<(Expression, &str), ParseError> {
    let end = input.find([',', ')']).unwrap_or(input.len());
    let name = input[..end].trim();
    let kind = name.to_ascii_uppercase();
    let rest = &input[end..];
    match kind.as_str() {
        "MATCH" => Ok((
            Expression::And {
                expressions: Vec::new(),
            },
            rest,
        )),
        "SCRIPT.INLINE" => {
            let Some(quoted) = rest
                .strip_prefix(',')
                .and_then(|rest| rest.trim_start().strip_prefix('"'))
            else {
                return error("Inline script must be wrapped in double quotes");
            };
            let mut remaining = quoted;
            let mut value = String::new();
            loop {
                let Some((part, after)) = remaining.split_once('"') else {
                    return error("Inline script is missing a closing quote");
                };
                value.push_str(part);
                if let Some(next) = after.strip_prefix('"') {
                    value.push('"');
                    remaining = next;
                } else {
                    if value.trim().is_empty() {
                        return error("Inline script cannot be empty");
                    }
                    return Ok((Expression::ScriptInline { value }, after));
                }
            }
        }
        "AND" | "OR" | "NOT" => {
            let Some(mut rest) = rest
                .strip_prefix(',')
                .and_then(|rest| rest.trim_start().strip_prefix('('))
            else {
                return error(format!("Conditions for {name} rule must be wrapped in parentheses"));
            };
            let mut expressions = Vec::new();
            loop {
                let Some(item) = rest.trim_start().strip_prefix('(') else {
                    return error(format!("Conditions for {name} rule must be wrapped in parentheses"));
                };
                let (expression, after) = parse_condition(item)?;
                let Some(after) = after.trim_start().strip_prefix(')') else {
                    return error(format!("Mismatched parentheses in {name} rule"));
                };
                expressions.push(expression);
                let after = after.trim_start();
                if let Some(next) = after.strip_prefix(',') {
                    rest = next;
                } else if let Some(next) = after.strip_prefix(')') {
                    rest = next;
                    break;
                } else {
                    return error(format!("Mismatched parentheses in {name} rule"));
                }
            }
            let expression = match kind.as_str() {
                "AND" => Expression::And { expressions },
                "OR" => Expression::Or { expressions },
                _ => {
                    let [expression] = <[Expression; 1]>::try_from(expressions)
                        .map_err(|_| ParseError("NOT rule accepts only one condition".into()))?;
                    Expression::Not {
                        expression: Box::new(expression),
                    }
                }
            };
            Ok((expression, rest))
        }
        _ => {
            let Some(rest) = rest.strip_prefix(',') else {
                return error(format!("{name} rule is missing a value"));
            };
            let end = if kind == "TAG" {
                tag::value_end(rest)
            } else if matches!(
                kind.as_str(),
                "PROCESS-PATH-REGEX"
                    | "APP.PATH-REGEX"
                    | "ANCESTOR-PROCESS-PATH-REGEX"
                    | "APP.ANCESTOR-PATH-REGEX"
            ) {
                regex_value_end(rest)
            } else {
                rest.find([',', ')']).unwrap_or(rest.len())
            };
            let value = rest[..end].trim();
            if value.is_empty() {
                return error(format!("Value for {name} rule cannot be empty"));
            }
            let expression = parse_leaf(&kind, name, value)?;
            Ok((expression, &rest[end..]))
        }
    }
}

// Shared leaf validation for textual and structured conditions.
fn parse_leaf(kind: &str, name: &str, value: &str) -> Result<Expression, ParseError> {
    let value = value.trim();
    if value.is_empty() {
        return error(format!("Value for {name} rule cannot be empty"));
    }
    let value_owned = value.to_owned();
    let expression = match kind {
        "TAG" => Expression::Tag {
            value: Tag::parse(value)?,
        },
        "DOMAIN" | "DOMAIN.NAME" => Expression::Domain { value: value_owned },
        "IP-CIDR" | "IP-CIDR6" | "DST.IP" => Expression::IpCidr {
            value: value.parse()?,
        },
        "SRC-IP-CIDR" | "SRC.IP" => Expression::SourceIpCidr {
            value: value.parse()?,
        },
        "SRC-MAC" | "SRC.MAC" => Expression::SourceMac {
            value: value
                .parse()
                .map_err(|error: &str| ParseError(error.into()))?,
        },
        "GEOIP" | "DST.IP.GEO" => Expression::GeoIp {
            value: value_owned.to_ascii_uppercase(),
        },
        "GEOSITE" | "DOMAIN.GEO" => Expression::GeoSite {
            value: value_owned.to_ascii_uppercase(),
        },
        "DOMAIN-SUFFIX" | "DOMAIN.SUFFIX" => Expression::DomainSuffix { value: value_owned },
        "DOMAIN-KEYWORD" | "DOMAIN.KEYWORD" => Expression::DomainKeyword { value: value_owned },
        "BUNDLE-ID" | "APP.BUNDLE-ID" => Expression::BundleId { value: value_owned },
        "SIGNING-ID" | "APP.SIGNING-ID" => Expression::SigningId { value: value_owned },
        "OWNER-BUNDLE-ID" | "APP.OWNER-BUNDLE-ID" => {
            Expression::OwnerBundleId { value: value_owned }
        }
        "PROCESS-NAME" | "APP.NAME" => Expression::ProcessName { value: value_owned },
        "PROCESS-PATH-REGEX" | "APP.PATH-REGEX" => Expression::ProcessPathRegex {
            value: value_owned.try_into()?,
        },
        "ANCESTOR-PROCESS-NAME" | "APP.ANCESTOR-NAME" => {
            Expression::AncestorName { value: value_owned }
        }
        "ANCESTOR-PROCESS-PATH-REGEX" | "APP.ANCESTOR-PATH-REGEX" => {
            Expression::AncestorPathRegex {
                value: value_owned.try_into()?,
            }
        }
        "DST-PORT" | "DST.PORT" | "SRC-PORT" | "SRC.PORT" => match value.parse::<u16>() {
            Ok(port) if port != 0 => {
                if kind.starts_with("SRC") {
                    Expression::SourcePort { value: port }
                } else {
                    Expression::DestinationPort { value: port }
                }
            }
            _ => return error(format!("Invalid port: {value}")),
        },
        "NETWORK" => match value.to_ascii_uppercase().as_str() {
            "TCP" => Expression::Network {
                value: Transport::Tcp,
            },
            "UDP" => Expression::Network {
                value: Transport::Udp,
            },
            _ => return error(format!("Invalid transport protocol: {value}")),
        },
        "PROTOCOL" => match AppProtocol::ALL
            .into_iter()
            .find(|protocol| protocol.name().eq_ignore_ascii_case(value))
        {
            Some(value) => Expression::Protocol { value },
            None => return error(format!("Invalid application protocol: {value}")),
        },
        "INTERFACE" | "NETWORK.INTERFACE" => Expression::Interface { value: value_owned },
        "INTERFACE-TYPE" | "NETWORK.INTERFACE-TYPE" => match value.to_ascii_uppercase().as_str() {
            "WIFI" => Expression::InterfaceType {
                value: InterfaceType::Wifi,
            },
            "WIRED" => Expression::InterfaceType {
                value: InterfaceType::Wired,
            },
            "CELLULAR" => Expression::InterfaceType {
                value: InterfaceType::Cellular,
            },
            "VIRTUAL" => Expression::InterfaceType {
                value: InterfaceType::Virtual,
            },
            _ => return error(format!("Invalid interface type: {value}")),
        },
        "INBOUND" | "INBOUND.NAME" => Expression::InboundName { value: value_owned },
        "INBOUND-PROTO" | "INBOUND.PROTO" => match value.to_ascii_uppercase().as_str() {
            "HYSTERIA2" => Expression::InboundProto {
                value: InboundProtocol::Hysteria2,
            },
            "ANYTLS" => Expression::InboundProto {
                value: InboundProtocol::AnyTls,
            },
            "TROJAN" => Expression::InboundProto {
                value: InboundProtocol::Trojan,
            },
            "CAGE-CABLE" => Expression::InboundProto {
                value: InboundProtocol::CageCable,
            },
            "CAGE-WIRE" => Expression::InboundProto {
                value: InboundProtocol::CageWire,
            },
            "TUIC" => Expression::InboundProto {
                value: InboundProtocol::Tuic,
            },
            "VLESS" => Expression::InboundProto {
                value: InboundProtocol::Vless,
            },
            "SOCKS5" => Expression::InboundProto {
                value: InboundProtocol::Socks5,
            },
            "HTTP" => Expression::InboundProto {
                value: InboundProtocol::Http,
            },
            "TUN" => Expression::InboundProto {
                value: InboundProtocol::Tun,
            },
            "TRANSPARENT" => Expression::InboundProto {
                value: InboundProtocol::Transparent,
            },
            _ => return error(format!("Invalid inbound protocol: {value}")),
        },
        "INBOUND-PORT" | "INBOUND.PORT" => match value.parse::<u16>() {
            Ok(port) if port != 0 => Expression::InboundPort { value: port },
            _ => return error(format!("Invalid port: {value}")),
        },
        "RULE-SET" | "RULE.SET" => Expression::RuleSet { name: value_owned },
        "SCRIPT.REF" => Expression::ScriptRef { name: value_owned },
        _ => return error(format!("Unsupported rule type: {name}")),
    };
    Ok(expression)
}

/// Config editing uses the target span in the raw line so only the name is replaced while preserving comment prefixes, whitespace, and options.
pub fn stored_target(line: &str) -> Option<std::ops::Range<usize>> {
    let trimmed = line.trim_start();
    let active = trimmed.strip_prefix("# disabled:").unwrap_or(trimmed);
    let (_, name) = Expression::parse(active).ok()?;
    let start = name.as_ptr() as usize - line.as_ptr() as usize;
    Some(start..start + name.len())
}

/// Rewrite rule-set references and final target along parse boundaries without touching regexes, tag strings, or comments.
pub fn rewrite_references(
    input: &str,
    condition_only: bool,
    set: impl Fn(&str) -> Result<String, String>,
    script: impl Fn(&str) -> Result<String, String>,
    target: impl Fn(&str) -> Result<String, String>,
) -> Result<String, String> {
    fn visit(
        input: &str,
        offset: usize,
        edits: &mut Vec<(usize, usize, String)>,
        set: &impl Fn(&str) -> Result<String, String>,
        script: &impl Fn(&str) -> Result<String, String>,
    ) -> Result<(), String> {
        let input_trimmed = input.trim_start();
        let offset = offset + input.len() - input_trimmed.len();
        let (expression, rest) = parse_condition(input_trimmed).map_err(|e| e.to_string())?;
        let is_script = matches!(expression, Expression::ScriptRef { .. });
        match expression {
            Expression::RuleSet { name } | Expression::ScriptRef { name } => {
                let start = input_trimmed.find(',').unwrap() + 1;
                let end = input_trimmed.len() - rest.len();
                let replacement = if is_script {
                    script(&name)?
                } else {
                    set(&name)?
                };
                edits.push((offset + start, offset + end, replacement));
            }
            Expression::And { .. } | Expression::Or { .. } | Expression::Not { .. } => {
                if let Some(start) = input_trimmed.find('(') {
                    let mut cursor = start + 1;
                    loop {
                        let tail = &input_trimmed[cursor..];
                        let spaces = tail.len() - tail.trim_start().len();
                        cursor += spaces;
                        if !input_trimmed[cursor..].starts_with('(') {
                            break;
                        }
                        cursor += 1;
                        visit(
                            &input_trimmed[cursor..],
                            offset + cursor,
                            edits,
                            set,
                            script,
                        )?;
                        let (_, after) =
                            parse_condition(&input_trimmed[cursor..]).map_err(|e| e.to_string())?;
                        cursor = input_trimmed.len() - after.len();
                        cursor += input_trimmed[cursor..].len()
                            - input_trimmed[cursor..].trim_start().len();
                        cursor += 1; // closing paren of sub-condition
                        cursor += input_trimmed[cursor..].len()
                            - input_trimmed[cursor..].trim_start().len();
                        if !input_trimmed[cursor..].starts_with(',') {
                            break;
                        }
                        cursor += 1;
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }
    if input.trim().is_empty() || input.trim_start().starts_with('#') {
        return Ok(input.into());
    }
    let mut edits = Vec::new();
    visit(input, 0, &mut edits, &set, &script)?;
    if condition_only {
        Expression::parse_condition(input).map_err(|e| e.to_string())?;
    } else {
        let (_, name) = Expression::parse(input).map_err(|e| e.to_string())?;
        let start = name.as_ptr() as usize - input.as_ptr() as usize;
        edits.push((start, start + name.len(), target(name)?));
    }
    let mut result = input.to_owned();
    edits.sort_by_key(|e| e.0);
    for (start, end, value) in edits.into_iter().rev() {
        result.replace_range(start..end, &value);
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flow::{ApplicationIdentity, Endpoint, NetworkContext, Transport};

    #[test]
    fn source_mac_matches_across_address_changes_and_preserves_missing_values() {
        let (mac, _) = Expression::parse("SRC-MAC,02:AB:22:33:44:55,REJECT").unwrap();
        let (alias, _) = Expression::parse("src.mac,02:ab:22:33:44:55,REJECT").unwrap();
        assert_eq!(mac, alias);
        let (negated, _) = Expression::parse("NOT,((src.mac,02:ab:22:33:44:55)),REJECT").unwrap();
        let mut connection = flow("example.test");
        assert!(!mac.matches(&connection));
        assert!(!negated.matches(&connection));

        connection.source_mac = Some("02:ab:22:33:44:55".parse().unwrap());
        for host in ["192.0.2.15", "2001:db8::15"] {
            connection.source = Some(Endpoint {
                host: host.into(),
                port: 1234,
            });
            assert!(mac.matches(&connection));
            assert!(!negated.matches(&connection));
        }
        connection.source_mac = Some("02:ab:22:33:44:56".parse().unwrap());
        assert!(negated.matches(&connection));
        assert!(Expression::parse("SRC-MAC,ff:ff:ff:ff:ff:ff,REJECT").is_err());
        assert!(Expression::parse("SRC-MAC,02:ab:22,REJECT").is_err());
    }

    fn flow(domain: &str) -> FlowDescriptor {
        FlowDescriptor {
            source_mac: None,
            route_trace: None,
            id: 1,
            transport: Transport::Tcp,
            source: None,
            destination: Endpoint {
                host: "1.1.1.1".into(),
                port: 443,
            },
            domain: Some(domain.into()),
            domain_source: None,
            query_domain: None,
            tags: Default::default(),
            protocol: None,
            application: None,
            network: NetworkContext {
                interface: None,
                interface_type: None,
                service: None,
                is_bound: None,
            },
            inbound: None,
        }
    }

    #[test]
    fn domain_suffix_respects_label_boundary() {
        let rule = Expression::DomainSuffix {
            value: "example.com".into(),
        };
        assert!(rule.matches(&flow("example.com")));
        assert!(rule.matches(&flow("api.Example.com.")));
        assert!(!rule.matches(&flow("notexample.com")));
    }

    #[test]
    fn domain_keyword_matches_substring_ignoring_case() {
        let rule = Expression::DomainKeyword {
            value: "Google".into(),
        };
        assert!(rule.matches(&flow("www.google.com")));
        assert!(rule.matches(&flow("mail.GOOGLEapis.cn.")));
        assert!(!rule.matches(&flow("example.com")));
        let empty = Expression::DomainKeyword { value: "".into() };
        assert!(!empty.matches(&flow("example.com")));
    }

    fn parse(line: &str) -> Result<(Expression, &str), String> {
        Expression::parse(line).map_err(|error| error.0)
    }

    #[test]
    fn parses_simple_rules() {
        assert_eq!(
            parse("DOMAIN-SUFFIX, google.com ,PROXY"),
            Ok((
                Expression::DomainSuffix {
                    value: "google.com".into()
                },
                "PROXY"
            ))
        );
        assert_eq!(
            parse("domain-keyword,ads,REJECT"),
            Ok((
                Expression::DomainKeyword {
                    value: "ads".into()
                },
                "REJECT"
            ))
        );
        assert_eq!(
            parse("DST-PORT,443,PASS"),
            Ok((Expression::DestinationPort { value: 443 }, "PASS"))
        );
        assert_eq!(
            parse("MATCH,PASS"),
            Ok((
                Expression::And {
                    expressions: vec![]
                },
                "PASS"
            ))
        );
    }

    #[test]
    fn parses_nested_logic() {
        let (expression, target) = parse(
            "AND,((DOMAIN-SUFFIX,a.com),(NOT,((DST-PORT,80))),(OR,((BUNDLE-ID,x),(SIGNING-ID,y)))),PROXY",
        )
        .unwrap();
        assert_eq!(target, "PROXY");
        assert_eq!(
            expression,
            Expression::And {
                expressions: vec![
                    Expression::DomainSuffix {
                        value: "a.com".into()
                    },
                    Expression::Not {
                        expression: Box::new(Expression::DestinationPort { value: 80 })
                    },
                    Expression::Or {
                        expressions: vec![
                            Expression::BundleId { value: "x".into() },
                            Expression::SigningId { value: "y".into() },
                        ]
                    },
                ]
            }
        );
    }

    #[test]
    fn native_types_equal_clash_types() {
        for (native, clash) in [
            ("domain.name,a.com", "DOMAIN,a.com"),
            ("domain.suffix,a.com", "DOMAIN-SUFFIX,a.com"),
            ("domain.keyword,ads", "DOMAIN-KEYWORD,ads"),
            ("domain.geo,cn", "GEOSITE,cn"),
            ("src.ip,10.0.0.0/8", "SRC-IP-CIDR,10.0.0.0/8"),
            ("src.port,5000", "SRC-PORT,5000"),
            ("dst.ip,10.0.0.0/8", "IP-CIDR,10.0.0.0/8"),
            ("dst.ip,fc00::/7", "IP-CIDR6,fc00::/7"),
            ("dst.ip.geo,cn", "GEOIP,cn"),
            ("dst.port,443", "DST-PORT,443"),
            ("network,udp", "NETWORK,UDP"),
            ("app.name,curl", "PROCESS-NAME,curl"),
            ("app.bundle-id,x", "BUNDLE-ID,x"),
            ("app.signing-id,y", "SIGNING-ID,y"),
            ("app.owner-bundle-id,z", "OWNER-BUNDLE-ID,z"),
            ("match", "MATCH"),
        ] {
            assert_eq!(
                parse(&format!("{native},REJECT")),
                parse(&format!("{clash},REJECT")),
                "{native}"
            );
        }
        assert_eq!(
            parse("and,((domain.suffix,a.com),(not,((dst.port,80)))),PROXY"),
            parse("AND,((DOMAIN-SUFFIX,a.com),(NOT,((DST-PORT,80)))),PROXY")
        );
        assert!(parse("app.name,,PROXY").is_err());
        assert!(parse("app.path,curl,PROXY").is_err());
        assert!(parse("process.name,curl,PROXY").is_err());
        assert!(parse("src.port,0,PROXY").is_err());
        assert!(parse("src.ip,example.com,PROXY").is_err());
    }

    #[test]
    fn rejects_malformed_rules() {
        for line in [
            "",
            "DOMAIN-SUFFIX,a.com",
            "DOMAIN-SUFFIX,,PROXY",
            "DOMAIN-SUFFIX,a.com,PROXY,extra",
            "DST-PORT,0,PASS",
            "DST-PORT,65536,PASS",
            "IP-CIDR,10.0.0.0/33,PASS",
            "IP-CIDR,example.com,PASS",
            "IP-CIDR6,::1/129,PASS",
            "NOT,((DST-PORT,1),(DST-PORT,2)),PASS",
            "AND,((DST-PORT,1),PROXY",
            "AND,(DST-PORT,1),PROXY",
            "MATCH",
        ] {
            assert!(parse(line).is_err(), "should reject: {line}");
        }
    }

    #[test]
    fn parses_domain_and_ip_rules() {
        let cidr = |value: &str| Expression::IpCidr {
            value: value.parse().unwrap(),
        };
        assert_eq!(
            parse("DOMAIN,www.example.com,PROXY"),
            Ok((
                Expression::Domain {
                    value: "www.example.com".into()
                },
                "PROXY"
            ))
        );
        assert_eq!(
            parse("IP-CIDR,10.0.0.0/8,PASS,no-resolve"),
            Ok((cidr("10.0.0.0/8"), "PASS"))
        );
        assert_eq!(
            parse("IP-CIDR6,fc00::/7,PASS"),
            Ok((cidr("fc00::/7"), "PASS"))
        );
        assert!(parse("IP-CIDR,10.0.0.0/8,PASS,other").is_err());
    }

    #[test]
    fn domain_matches_exactly() {
        let rule = Expression::Domain {
            value: "Example.com".into(),
        };
        assert!(rule.matches(&flow("example.com.")));
        assert!(!rule.matches(&flow("api.example.com")));
    }

    #[test]
    fn ip_cidr_matches_destination_host() {
        let at = |host: &str| FlowDescriptor {
            source_mac: None,
            route_trace: None,
            destination: Endpoint {
                host: host.into(),
                port: 443,
            },
            ..flow("example.com")
        };
        let v4 = Expression::IpCidr {
            value: "192.168.0.0/16".parse().unwrap(),
        };
        assert!(v4.matches(&at("192.168.3.4")));
        assert!(!v4.matches(&at("192.169.0.1")));
        assert!(!v4.matches(&at("fe80::1")));
        assert!(!v4.matches(&at("example.com")));
        let v6 = Expression::IpCidr {
            value: "fc00::/7".parse().unwrap(),
        };
        assert!(v6.matches(&at("fd12::1")));
        assert!(!v6.matches(&at("2001:db8::1")));
        let any = Expression::IpCidr {
            value: "0.0.0.0/0".parse().unwrap(),
        };
        assert!(any.matches(&at("8.8.8.8")));
    }

    #[test]
    fn source_rules_match_source_endpoint() {
        let with_source = |host: &str, port: u16| FlowDescriptor {
            source_mac: None,
            route_trace: None,
            source: Some(Endpoint {
                host: host.into(),
                port,
            }),
            ..flow("example.com")
        };
        let (ip, _) = parse("src.ip,192.168.0.0/16,PASS").unwrap();
        assert!(ip.matches(&with_source("192.168.1.2", 5000)));
        assert!(!ip.matches(&with_source("10.0.0.1", 5000)));
        assert!(!ip.matches(&flow("example.com")));
        let (port, _) = parse("src.port,5000,PASS").unwrap();
        assert!(port.matches(&with_source("10.0.0.1", 5000)));
        assert!(!port.matches(&with_source("10.0.0.1", 443)));
        assert!(!port.matches(&flow("example.com")));
    }

    #[test]
    fn network_rule_distinguishes_transport() {
        let (udp, target) = parse("NETWORK,udp,REJECT").unwrap();
        assert_eq!(target, "REJECT");
        let mut datagram = flow("example.com");
        datagram.transport = Transport::Udp;
        assert!(udp.matches(&datagram));
        assert!(!udp.matches(&flow("example.com")));
        assert!(parse("NETWORK,icmp,REJECT").is_err());
        let (both, _) = parse("AND,((NETWORK,UDP),(DST-PORT,443)),REJECT").unwrap();
        assert!(both.matches(&datagram));
    }

    #[test]
    fn protocol_rule_requires_identified_protocol() {
        let (ssh, _) = parse("protocol,SSH,DIRECT").unwrap();
        assert_eq!(parse("PROTOCOL,ssh,DIRECT").unwrap().0, ssh);
        let mut identified = flow("example.com");
        identified.protocol = Some(AppProtocol::Ssh);
        assert!(ssh.matches(&identified));
        identified.protocol = Some(AppProtocol::Tls);
        assert!(!ssh.matches(&identified));
        assert!(!ssh.matches(&flow("example.com")));
        assert!(ssh.uses_protocol());
        assert!(
            parse("NOT,((PROTOCOL,QUIC)),REJECT")
                .unwrap()
                .0
                .uses_protocol()
        );
        assert!(parse("PROTOCOL,ftp,DIRECT").is_err());
    }

    #[test]
    fn proxy_protocol_rules_and_http_compatibility() {
        let mut connection = flow("proxy.example");
        for protocol in [
            AppProtocol::Socks4,
            AppProtocol::Socks5,
            AppProtocol::HttpConnect,
        ] {
            let (rule, _) = parse(&format!("PROTOCOL,{},DIRECT", protocol.name())).unwrap();
            assert!(!rule.matches(&connection));
            connection.protocol = Some(protocol);
            assert!(rule.matches(&connection));
            let encoded = serde_json::to_string(&rule).unwrap();
            let decoded: Expression = serde_json::from_str(&encoded).unwrap();
            assert!(decoded.matches(&connection));
            connection.protocol = None;
        }
        let (http, _) = parse("PROTOCOL,HTTP,DIRECT").unwrap();
        let (connect, _) = parse("PROTOCOL,HTTP-CONNECT,DIRECT").unwrap();
        connection.protocol = Some(AppProtocol::HttpConnect);
        assert!(http.matches(&connection));
        assert!(connect.matches(&connection));
        connection.protocol = Some(AppProtocol::Http);
        assert!(http.matches(&connection));
        assert!(!connect.matches(&connection));
    }

    #[test]
    fn interface_rules_match_name_and_type() {
        let (name, _) = parse("INTERFACE,EN7,DIRECT").unwrap();
        let (kind, _) = parse("network.interface-type,wired,DIRECT").unwrap();
        let (not_wifi, _) = parse("NOT,((INTERFACE-TYPE,WIFI)),DIRECT").unwrap();
        let mut connection = flow("example.com");
        // When egress is unknown, interface conditions do not match.
        assert!(!name.matches(&connection));
        assert!(!kind.matches(&connection));
        assert!(not_wifi.matches(&connection));
        connection.network.interface = Some("en7".into());
        connection.network.interface_type = Some(InterfaceType::Wired);
        assert!(name.matches(&connection));
        assert!(kind.matches(&connection));
        assert!(not_wifi.matches(&connection));
        connection.network.interface = Some("en0".into());
        connection.network.interface_type = Some(InterfaceType::Wifi);
        assert!(!name.matches(&connection));
        connection.network.service = Some("Wi-Fi".into());
        assert!(
            parse("INTERFACE,wi-fi,DIRECT")
                .unwrap()
                .0
                .matches(&connection)
        );
        assert!(
            parse("AND,((DST-PORT,443),(INTERFACE,Wi-Fi)),DIRECT")
                .unwrap()
                .0
                .uses_interface()
        );
        assert!(!kind.uses_interface());
        assert!(!kind.matches(&connection));
        assert!(!not_wifi.matches(&connection));
        assert!(parse("INTERFACE-TYPE,ethernet,DIRECT").is_err());
    }

    #[test]
    fn inbound_rules_match_name_protocol_and_listener_port() {
        let mut connection = flow("example.com");
        let (name, _) = parse("inbound.name,main,DIRECT").unwrap();
        let (proto, _) = parse("INBOUND-PROTO,HTTP,REJECT").unwrap();
        let (port, _) = parse("inbound.port,1081,PASS").unwrap();
        assert!(!name.matches(&connection));
        assert!(!proto.matches(&connection));
        assert!(!port.matches(&connection));
        connection.inbound = Some(flow::InboundContext {
            user_id: None,
            name: "Main".into(),
            proto: InboundProtocol::Http,
            port: 1081,
        });
        assert!(name.matches(&connection));
        assert!(proto.matches(&connection));
        assert!(port.matches(&connection));
        assert_eq!(
            parse("INBOUND-PROTO,SOCKS5,PASS").unwrap().0,
            Expression::InboundProto {
                value: InboundProtocol::Socks5
            }
        );
        for (name, protocol) in [
            ("HYSTERIA2", InboundProtocol::Hysteria2),
            ("TUIC", InboundProtocol::Tuic),
            ("VLESS", InboundProtocol::Vless),
            ("TROJAN", InboundProtocol::Trojan),
            ("ANYTLS", InboundProtocol::AnyTls),
        ] {
            connection.inbound.as_mut().unwrap().proto = protocol;
            let rule = parse(&format!("INBOUND.PROTO,{name},DIRECT")).unwrap().0;
            assert!(rule.matches(&connection));
        }
        assert!(parse("INBOUND-PROTO,UDP,PASS").is_err());
        assert!(parse("inbound.port,0,PASS").is_err());
    }

    #[test]
    fn cidr_round_trips_through_json() {
        let rule = Expression::IpCidr {
            value: "10.0.0.0/8".parse().unwrap(),
        };
        let json = serde_json::to_string(&rule).unwrap();
        assert_eq!(json, r#"{"op":"ip_cidr","value":"10.0.0.0/8"}"#);
        assert_eq!(serde_json::from_str::<Expression>(&json).unwrap(), rule);
        assert!(serde_json::from_str::<Expression>(r#"{"op":"ip_cidr","value":"x"}"#).is_err());
    }

    #[test]
    fn parses_process_name_rules() {
        assert_eq!(
            parse("PROCESS-NAME,Telegram,PROXY"),
            Ok((
                Expression::ProcessName {
                    value: "Telegram".into()
                },
                "PROXY"
            ))
        );
        assert_eq!(
            parse("process-name,curl,PASS"),
            Ok((
                Expression::ProcessName {
                    value: "curl".into()
                },
                "PASS"
            ))
        );
    }

    #[test]
    fn path_regex_distinguishes_chrome_channels_and_preserves_regex_syntax() {
        let (rule, policy) =
            parse(r"PROCESS-PATH-REGEX,(?i)/Google Chrome (Beta|Dev)\.app/.*Helper \(GPU\)$,PROXY")
                .unwrap();
        assert_eq!(policy, "PROXY");
        let mut descriptor = flow("example.com");
        descriptor.application = Some(ApplicationIdentity {
            bundle_id: None,
            executable: None,
            signing_id: None,
            pid: None,
            uid: None,
            ancestors: Vec::new(),
            owner_bundle_id: None,
        });
        for (path, expected) in [
            (
                "/Applications/Google Chrome Beta.app/Contents/Frameworks/Helpers/Google Chrome Helper (GPU)",
                true,
            ),
            (
                "/Applications/Google Chrome Dev.app/Contents/Frameworks/Helpers/Google Chrome Helper (GPU)",
                true,
            ),
            (
                "/Applications/google chrome beta.app/Contents/Helpers/Google Chrome Helper (GPU)",
                true,
            ),
            (
                "/Applications/Google Chrome.app/Contents/Helpers/Google Chrome Helper (GPU)",
                false,
            ),
            (
                "/Applications/Google Chrome Canary.app/Contents/Helpers/Google Chrome Helper (GPU)",
                false,
            ),
            ("Google Chrome Helper (GPU)", false),
        ] {
            let path = if cfg!(windows) && path.starts_with('/') {
                format!("C:{path}")
            } else {
                path.into()
            };
            descriptor.application.as_mut().unwrap().executable = Some(path.clone());
            assert_eq!(rule.matches(&descriptor), expected, "{path}");
        }
        descriptor.application.as_mut().unwrap().executable = None;
        assert!(!rule.matches(&descriptor));
        descriptor.application = None;
        assert!(!rule.matches(&descriptor));

        let condition = r"app.path-regex,^/tmp/[a-z,)]{1,3}/tool$";
        let expression = Expression::parse_condition(condition).unwrap();
        let json = serde_json::to_string(&expression).unwrap();
        assert_eq!(
            serde_json::from_str::<Expression>(&json).unwrap(),
            expression
        );
        let nested = r"AND,((app.path-regex,^/tmp/[a-z,)]{1,3}/tool$),(NETWORK,TCP)),REJECT";
        assert!(parse(nested).is_ok());
        for value in ["", "[", "(?i", "(?=Chrome)"] {
            assert!(parse(&format!("PROCESS-PATH-REGEX,{value},PASS")).is_err());
        }
        assert!(
            serde_json::from_str::<Expression>(r#"{"op":"process_path_regex","value":"["}"#)
                .is_err()
        );
    }

    #[test]
    fn windows_process_name_matches_with_optional_exe_suffix() {
        for executable in [
            "Telegram.EXE",
            r"C:\Program Files\Telegram\Telegram.EXE",
            r"\device\harddiskvolume3\Telegram\Telegram.EXE",
            "Telegram",
            "über.exe",
        ] {
            let name = if executable == "über.exe" {
                "über"
            } else {
                "telegram"
            };
            for value in [
                name.to_owned(),
                format!("{name}.exe"),
                format!("{name}.EXE"),
            ] {
                assert!(process_name_matches(executable, &value, true));
            }
        }
        for (executable, value) in [
            (r"C:\Telegram.exe\curl.exe", "telegram"),
            ("telegram.exe.bak", "telegram"),
            ("telegram.exe.exe", "telegram"),
            ("telegram", "tele"),
            (".exe", ""),
            (".exe", ".exe"),
            ("über", "telegram"),
        ] {
            assert!(!process_name_matches(executable, value, true));
        }
        assert!(!process_name_matches("Telegram.exe", "telegram", false));
        assert!(!process_name_matches("Telegram", "telegram.exe", false));
    }

    #[test]
    fn process_name_matches_ignoring_case_and_path() {
        let rule = Expression::ProcessName {
            value: "telegram".into(),
        };
        let mut app_flow = flow("example.com");
        app_flow.application = Some(ApplicationIdentity {
            bundle_id: None,
            executable: Some("Telegram".into()),
            signing_id: None,
            pid: None,
            uid: None,
            ancestors: Vec::new(),
            owner_bundle_id: None,
        });
        assert!(rule.matches(&app_flow));

        let mut path_flow = flow("example.com");
        path_flow.application = Some(ApplicationIdentity {
            bundle_id: None,
            executable: Some("/Applications/Telegram.app/Contents/MacOS/Telegram".into()),
            signing_id: None,
            pid: None,
            uid: None,
            ancestors: Vec::new(),
            owner_bundle_id: None,
        });
        assert!(rule.matches(&path_flow));

        let windows_rule = Expression::ProcessName {
            value: "telegram.exe".into(),
        };
        for path in [
            r"C:\Program Files\Telegram\Telegram.EXE",
            r"\device\harddiskvolume3\Telegram\Telegram.EXE",
        ] {
            path_flow.application.as_mut().unwrap().executable = Some(path.into());
            assert!(windows_rule.matches(&path_flow));
            assert_eq!(rule.matches(&path_flow), cfg!(windows));
        }
        path_flow.application.as_mut().unwrap().executable =
            Some(r"C:\Telegram.exe\curl.exe".into());
        assert!(!windows_rule.matches(&path_flow));

        let mut other_flow = flow("example.com");
        other_flow.application = Some(ApplicationIdentity {
            bundle_id: None,
            executable: Some("curl".into()),
            signing_id: None,
            pid: None,
            uid: None,
            ancestors: Vec::new(),
            owner_bundle_id: None,
        });
        assert!(!rule.matches(&other_flow));
    }
}
