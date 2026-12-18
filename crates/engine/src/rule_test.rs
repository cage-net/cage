//! Read-only rule testing: reuses the active policy, leaf predicates, and outbound selection, with three-valued logic for missing conditions.
use super::{Engine, Route, resolve};
use flow::{AppProtocol, Endpoint, FlowDescriptor, NetworkContext, Transport};
use policy::rule::{Condition, Expression, Subject};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

#[cfg(test)]
#[path = "rule_test_tests.rs"]
mod tests;

fn default_port() -> u16 {
    443
}
fn default_transport() -> Transport {
    Transport::Tcp
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Request {
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default = "default_transport")]
    pub transport: Transport,
    #[serde(default)]
    pub address: Option<IpAddr>,
    #[serde(default)]
    pub resolve: bool,
    #[serde(default)]
    pub protocol: Option<AppProtocol>,
    #[serde(default)]
    pub process: Option<String>,
}

impl Request {
    pub fn validate(&self) -> Result<(), String> {
        if self.port == 0 {
            return Err("Port must be between 1 and 65535".into());
        }
        if self.host.parse::<IpAddr>().is_err() {
            // Delegate domain validation to the DNS library; reject URLs, host:port, and empty targets.
            if self.host.is_empty()
                || self.host.contains(['/', ':', '*'])
                || self.host.chars().any(char::is_whitespace)
            {
                return Err("Expected a domain or IP address, without a URL or port".into());
            }
            dns::lookup::request(&self.host, Some("A"))?;
        } else if self.address.is_some() || self.resolve {
            return Err("--ip and --resolve require a domain target".into());
        }
        if self.address.is_some() && self.resolve {
            return Err("Choose either --ip or --resolve".into());
        }
        if self
            .protocol
            .is_some_and(|protocol| protocol.transport() != self.transport)
        {
            return Err("Application protocol does not support the selected transport".into());
        }
        Ok(())
    }

    fn flow(&self, address: Option<IpAddr>) -> FlowDescriptor {
        FlowDescriptor {
            source_mac: None,
            route_trace: None,
            id: 0,
            transport: self.transport,
            source: None,
            destination: Endpoint {
                host: address.map_or_else(|| self.host.clone(), |ip| ip.to_string()),
                port: self.port,
            },
            domain: self
                .host
                .parse::<IpAddr>()
                .is_err()
                .then(|| self.host.to_ascii_lowercase()),
            domain_source: None,
            query_domain: None,
            tags: Default::default(),
            protocol: self.protocol,
            application: self
                .process
                .as_ref()
                .map(|process| flow::ApplicationIdentity {
                    bundle_id: None,
                    executable: Some(process.clone()),
                    signing_id: None,
                    pid: None,
                    uid: None,
                    ancestors: Vec::new(),
                    owner_bundle_id: None,
                }),
            network: NetworkContext {
                interface: None,
                interface_type: None,
                service: None,
                is_bound: None,
            },
            inbound: None,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub request: Request,
    pub results: Vec<Evaluation>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Evaluation {
    pub address: Option<IpAddr>,
    pub certain: bool,
    pub missing: Vec<String>,
    /// All rules from top to bottom that could be the first match; the last entry is a definite match or the default policy.
    pub matches: Vec<RuleMatch>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tags: flow::Tags,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tag_assignments: Vec<TagAssignment>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TagAssignment {
    pub rule: String,
    pub key: String,
    pub value: flow::TagValue,
    pub certain: bool,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleMatch {
    pub rule: Option<String>,
    pub target: String,
    pub route: String,
    pub outbound: Option<String>,
}

enum Truth {
    Yes,
    No,
    Unknown(BTreeSet<&'static str>),
}

fn unknown(field: &'static str) -> Truth {
    Truth::Unknown(BTreeSet::from([field]))
}

/// Definite false in AND and definite true in OR short-circuit unknown branches; NOT preserves unknown.
fn partial(
    expression: &Expression,
    flow: &FlowDescriptor,
    subject: &mut Subject<'_>,
    uncertain_tags: &mut BTreeMap<String, BTreeSet<&'static str>>,
) -> Truth {
    use Expression::*;
    match expression {
        And { expressions } | Or { expressions } => {
            let and = matches!(expression, And { .. });
            let mut missing = BTreeSet::new();
            for expression in expressions {
                match partial(expression, flow, subject, uncertain_tags) {
                    Truth::No if and => return Truth::No,
                    Truth::Yes if !and => return Truth::Yes,
                    Truth::Unknown(fields) => missing.extend(fields),
                    _ => {}
                }
            }
            if !missing.is_empty() {
                Truth::Unknown(missing)
            } else if and {
                Truth::Yes
            } else {
                Truth::No
            }
        }
        Not { expression } => match partial(expression, flow, subject, uncertain_tags) {
            Truth::Yes => Truth::No,
            Truth::No => Truth::Yes,
            value => value,
        },
        Tag { value } => {
            if let Some(fields) = uncertain_tags.get(&value.key)
                && !fields.is_empty()
            {
                Truth::Unknown(fields.clone())
            } else if value.matches(&subject.tags) {
                Truth::Yes
            } else {
                Truth::No
            }
        }
        ProcessPathRegex { .. }
            if flow
                .application
                .as_ref()
                .and_then(|app| app.executable.as_ref())
                .is_some_and(|path| !std::path::Path::new(path).is_absolute()) =>
        {
            unknown("process path")
        }
        Script { .. } | ScriptInline { .. } | ScriptRef { .. } => {
            unknown("script result (not simulated)")
        }
        RuleSet { .. } => unknown("unexpanded rule set"),
        _ => {
            if let Some(field) = expression.missing_field(flow) {
                return unknown(field);
            }
            if Condition::new(expression).matches(subject) {
                Truth::Yes
            } else {
                Truth::No
            }
        }
    }
}

impl Engine {
    fn test_match(&self, rule: Option<&str>, route: Route) -> RuleMatch {
        let target = self.rule_identity(rule).map_or_else(
            || match route {
                Route::Direct => "DIRECT".into(),
                Route::Pass => "PASS".into(),
                Route::Block => "REJECT".into(),
                Route::Proxy(index) => self.proxy_name(index).unwrap_or("PROXY").to_owned(),
            },
            |id| id.target,
        );
        RuleMatch {
            rule: rule.map(str::to_owned),
            target,
            route: match route {
                Route::Direct => "direct",
                Route::Pass => "pass",
                Route::Block => "blocked",
                Route::Proxy(_) => "proxy",
            }
            .into(),
            outbound: match route {
                Route::Proxy(index) => self.proxy_name(index).map(str::to_owned),
                _ => None,
            },
        }
    }

    fn test_flow(&self, flow: &FlowDescriptor) -> Evaluation {
        let mut evaluation = Evaluation {
            address: flow.destination.host.parse().ok(),
            certain: true,
            missing: Vec::new(),
            matches: Vec::new(),
            tags: flow::Tags::new(),
            tag_assignments: Vec::new(),
        };
        // Preserve runtime precedence of DNS, control interface, and Fake IP.
        let controller = self
            .controller
            .as_ref()
            .is_some_and(|c| c.matches(&flow.destination.host));
        let dns = self
            .dns
            .as_ref()
            .is_some_and(|dns| dns.hijacks(flow.transport, flow.destination.port));
        if controller || dns {
            let (route, rule) = self.decide_with_rule(flow);
            evaluation.matches.push(self.test_match(rule, route));
            if rule == Some("CONTROLLER") {
                evaluation.certain = false;
                evaluation
                    .missing
                    .push("source address (controller access requires a local source)".into());
                evaluation
                    .matches
                    .push(self.test_match(rule, Route::Direct));
            }
            return evaluation;
        }
        let mut candidate = flow.clone();
        let mut fake = false;
        if let Ok(address) = flow.destination.host.parse() {
            match dns::FakeIp::global().lookup(address) {
                dns::FakeIpLookup::Real => {}
                dns::FakeIpLookup::Missing => {
                    evaluation
                        .matches
                        .push(self.test_match(Some(super::FAKE_IP_RULE), Route::Block));
                    return evaluation;
                }
                dns::FakeIpLookup::Domain(name) => {
                    fake = true;
                    candidate.destination.host = dns::FakeIp::global()
                        .addresses(&name)
                        .and_then(|addresses| addresses.first().map(ToString::to_string))
                        .unwrap_or_else(|| name.clone());
                    if candidate.domain.is_none() {
                        candidate.domain = Some(name);
                    }
                }
            }
        }
        let flow = &candidate;
        let effective = |route| {
            if fake && route == Route::Pass {
                Route::Direct
            } else {
                route
            }
        };
        let mut subject = Subject::new(flow, self.geo.as_deref());
        let mut uncertain_tags: BTreeMap<String, BTreeSet<&'static str>> = BTreeMap::new();
        let mut missing = BTreeSet::new();
        for item in &self.policy.classifier {
            let truth = partial(&item.when, flow, &mut subject, &mut uncertain_tags);
            if matches!(truth, Truth::No) {
                continue;
            }
            for (key, value) in &item.set {
                match &truth {
                    Truth::Yes => {
                        subject.tags.insert(key.clone(), value.clone());
                        uncertain_tags.remove(key);
                    }
                    Truth::Unknown(fields) => {
                        if subject.tags.get(key) != Some(value) || uncertain_tags.contains_key(key)
                        {
                            uncertain_tags
                                .entry(key.clone())
                                .or_default()
                                .extend(fields);
                        }
                    }
                    Truth::No => unreachable!(),
                }
                evaluation.tag_assignments.push(TagAssignment {
                    rule: item.label.clone(),
                    key: key.clone(),
                    value: value.clone(),
                    certain: matches!(truth, Truth::Yes),
                });
            }
        }
        for (index, item) in self.policy.rules.iter().enumerate() {
            let truth = partial(&item.when, flow, &mut subject, &mut uncertain_tags);
            match truth {
                Truth::No => continue,
                Truth::Unknown(fields) => missing.extend(fields),
                Truth::Yes => {
                    evaluation.matches.push(self.test_match(
                        Some(&self.rule_texts[index]),
                        effective(resolve(self.routes[index], &self.auto_groups, flow, false)),
                    ));
                    evaluation.certain = missing.is_empty();
                    evaluation.missing = missing.into_iter().map(str::to_owned).collect();
                    subject
                        .tags
                        .retain(|key, _| uncertain_tags.get(key).is_none_or(BTreeSet::is_empty));
                    evaluation.tags = subject.tags;
                    return evaluation;
                }
            }
            evaluation.matches.push(self.test_match(
                Some(&self.rule_texts[index]),
                effective(resolve(self.routes[index], &self.auto_groups, flow, false)),
            ));
        }
        evaluation.matches.push(self.test_match(
            self.mode_rule,
            effective(resolve(
                *self.routes.last().unwrap(),
                &self.auto_groups,
                flow,
                false,
            )),
        ));
        evaluation.certain = missing.is_empty();
        evaluation.missing = missing.into_iter().map(str::to_owned).collect();
        subject
            .tags
            .retain(|key, _| uncertain_tags.get(key).is_none_or(BTreeSet::is_empty));
        evaluation.tags = subject.tags;
        evaluation
    }

    /// Does not dial or create a session; resolves via the same snapshot's DNS without recording regular query or quality stats.
    pub async fn test_rule(
        &self,
        request: Request,
        exit: outbound::Exit,
    ) -> Result<Report, String> {
        request.validate()?;
        let mut warnings = Vec::new();
        let mut addresses = Vec::new();
        if request.resolve {
            let dns = self
                .dns()
                .ok_or("DNS is not configured; use --ip to provide an address")?;
            let context = dns::QueryContext {
                transport: Transport::Tcp,
                exit,
            };
            // Preserve A and AAAA failures separately so a failure in one address family does not mask the other.
            let dns = &dns;
            let name = &request.host;
            let query = |kind| async move {
                let wire = dns::lookup::request(name, Some(kind))?;
                let response = dns
                    .exchange_diagnostic(context, &wire)
                    .await
                    .map_err(|e| e.to_string())?;
                dns::lookup::addresses(&response).map_err(|e| e.to_string())
            };
            let (a, aaaa) = tokio::join!(query("A"), query("AAAA"));
            for (kind, result) in [("A", a), ("AAAA", aaaa)] {
                match result {
                    Ok(found) => {
                        for address in found {
                            if !addresses.contains(&address) {
                                addresses.push(address);
                            }
                        }
                    }
                    Err(error) => warnings.push(format!("{kind} lookup failed: {error}")),
                }
            }
            if addresses.is_empty() {
                return Err(format!(
                    "DNS returned no addresses for {}{}",
                    request.host,
                    if warnings.is_empty() {
                        String::new()
                    } else {
                        format!(": {}", warnings.join("; "))
                    }
                ));
            }
        } else if let Some(address) = request.address.or_else(|| request.host.parse().ok()) {
            addresses.push(address);
        }
        let inputs: Vec<_> = if addresses.is_empty() {
            vec![None]
        } else {
            addresses.into_iter().map(Some).collect()
        };
        let results = inputs
            .into_iter()
            .map(|address| self.test_flow(&request.flow(address)))
            .collect();
        warnings.push(
            "Rule evaluation only; capture and bypass settings may affect real traffic.".into(),
        );
        Ok(Report {
            request,
            results,
            warnings,
        })
    }
}
