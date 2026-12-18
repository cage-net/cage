pub mod rule;

use flow::FlowDescriptor;
use geo::GeoData;
use rule::{Condition, DomainIndex, Expression, ParseError, Subject, TagValue, Tags};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

fn tags_heap_bytes(tags: &Tags) -> usize {
    tags.iter().map(|(key, value)| {
        size_of::<(String, TagValue)>() + key.capacity() + match value {
            TagValue::Bool(_) => 0,
            TagValue::String(text) => text.capacity(),
        }
    }).sum()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Decision {
    Pass,
    Direct,
    Block,
    Proxy { outbound: String },
}

impl Decision {
    /// `PASS`, `DIRECT`, and `REJECT` map to built-in decisions; any other name is treated as an outbound name.
    pub fn from_target(target: &str) -> Self {
        if target.eq_ignore_ascii_case("PASS") {
            Self::Pass
        } else if target.eq_ignore_ascii_case("DIRECT") {
            Self::Direct
        } else if target.eq_ignore_ascii_case("REJECT") {
            Self::Block
        } else {
            Self::Proxy {
                outbound: target.to_owned(),
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyRule {
    pub when: Expression,
    pub action: Decision,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClassifierRule {
    pub label: String,
    pub when: Expression,
    pub set: Tags,
}

#[derive(Debug, Default)]
pub struct Evaluation {
    pub matched: Option<usize>,
    pub tags: Tags,
    /// Indices of executed classifier rules; collected for diagnostics only.
    pub assignments: Vec<usize>,
    pub assignments_truncated: bool,
    pub matches: Vec<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policy {
    pub classifier: Vec<ClassifierRule>,
    pub rules: Vec<PolicyRule>,
    pub default: Decision,
}

impl PolicyRule {
    pub fn parse(line: &str) -> Result<Self, ParseError> {
        let (when, target) = Expression::parse(line)?;
        Ok(Self { when, action: Decision::from_target(target) })
    }
}

impl Policy {
    /// Parse routing rules evaluated top to bottom, defaulting to direct when unmatched.
    pub fn parse<I>(rules: I) -> Result<Self, ParseError>
    where
        I: IntoIterator,
        I::Item: AsRef<str>,
    {
        let rules = rules
            .into_iter()
            .map(|rule| {
                let rule = rule.as_ref();
                PolicyRule::parse(rule)
                    .map_err(|error| ParseError(format!("Rule '{}': {error}", rule.trim())))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let policy = Self { classifier: Vec::new(), rules, default: Decision::Direct };
        policy.validate_tags()?;
        Ok(policy)
    }

    pub fn conditions(&self) -> impl Iterator<Item = &Expression> {
        self.classifier.iter().map(|item| &item.when)
            .chain(self.rules.iter().map(|item| &item.when))
    }

    /// Routing rules that depend on classification inherit the required connection facts.
    pub fn rule_uses(&self, rule: &PolicyRule, field: fn(&Expression) -> bool) -> bool {
        field(&rule.when) || ((rule.when.reads_tags() || rule.when.uses_script())
            && self.classifier.iter().any(|item| field(&item.when)))
    }

    pub fn validate_tags(&self) -> Result<(), ParseError> {
        let mut types = std::collections::HashMap::new();
        let mut check = |key: &str, value: &TagValue| {
            let boolean = matches!(value, TagValue::Bool(_));
            match types.get(key) {
                Some(previous) if *previous != boolean =>
                    Err(ParseError(format!("Inconsistent value type for classifier dimension {key}"))),
                Some(_) => Ok(()),
                None => {
                    types.insert(key.to_owned(), boolean);
                    Ok(())
                }
            }
        };
        for item in &self.classifier {
            for (key, value) in &item.set {
                check(key, value)?;
            }
        }
        for condition in self.conditions() {
            let mut result = Ok(());
            condition.tags(&mut |tag| {
                if result.is_ok() {
                    result = check(&tag.key, &tag.value);
                }
            });
            result?;
        }
        Ok(())
    }

    pub fn inspect(&self, flow: &FlowDescriptor, geo: Option<&GeoData>) -> Evaluation {
        Matcher::compile(self, true).run(flow, geo, true, true, false)
    }

    pub fn uses_domain(&self) -> bool {
        self.rules.iter().any(|rule| self.rule_uses(rule, Expression::uses_domain))
    }

    pub fn uses_protocol(&self) -> bool {
        self.rules.iter().any(|rule| self.rule_uses(rule, Expression::uses_protocol))
    }

    pub fn uses_interface(&self) -> bool {
        self.conditions().any(Expression::uses_interface)
    }

    pub fn decide(&self, flow: &FlowDescriptor) -> &Decision {
        self.decide_with_geo(flow, None)
    }

    pub fn decide_with_geo(&self, flow: &FlowDescriptor, geo: Option<&GeoData>) -> &Decision {
        self.decide_with_rule(flow, geo).0
    }

    pub fn decide_with_rule(
        &self,
        flow: &FlowDescriptor,
        geo: Option<&GeoData>,
    ) -> (&Decision, Option<usize>) {
        let matched = Matcher::new(self).first(flow, geo);
        (matched.map_or(&self.default, |index| &self.rules[index].action), matched)
    }
}

/// Run classifiers in configuration order first, then find the first routing match using the domain index and remaining rules.
pub struct Matcher {
    classifier: Vec<(Condition, Tags)>,
    domains: DomainIndex,
    rest: Vec<(usize, Condition)>,
}

impl Matcher {
    /// Policy text is retained separately; shared domain sets are counted once.
    pub fn estimated_rule_bytes(&self, policy: &Policy) -> usize {
        let mut seen = HashSet::new();
        let target_bytes = |decision: &Decision| match decision {
            Decision::Proxy { outbound } => outbound.capacity(),
            _ => 0,
        };
        let rules = policy.rules.iter().map(|rule| {
            rule.when.estimated_heap_bytes(&mut seen) + target_bytes(&rule.action)
        }).sum::<usize>();
        let classifier = policy.classifier.iter().map(|rule| {
            rule.label.capacity() + rule.when.estimated_heap_bytes(&mut seen) + tags_heap_bytes(&rule.set)
        }).sum::<usize>();
        let compiled = self.classifier.iter().map(|(condition, tags)| {
            condition.estimated_heap_bytes(&mut seen) + tags_heap_bytes(tags)
        }).sum::<usize>() + self.rest.iter().map(|(_, condition)| {
            condition.estimated_heap_bytes(&mut seen)
        }).sum::<usize>();
        policy.rules.capacity() * size_of::<PolicyRule>()
            + policy.classifier.capacity() * size_of::<ClassifierRule>()
            + rules + classifier + target_bytes(&policy.default)
            + size_of::<Self>() + self.domains.estimated_heap_bytes()
            + self.classifier.capacity() * size_of::<(Condition, Tags)>()
            + self.rest.capacity() * size_of::<(usize, Condition)>()
            + compiled
    }

    pub fn new(policy: &Policy) -> Self {
        Self::compile(policy, false)
    }

    fn compile(policy: &Policy, trace: bool) -> Self {
        let conditions = policy.rules.iter().map(|rule| &rule.when).enumerate();
        let (domains, rest) = if trace {
            (DomainIndex::default(), conditions.collect())
        } else {
            DomainIndex::build(conditions)
        };
        Self {
            classifier: policy.classifier.iter()
                .map(|item| (Condition::new(&item.when), item.set.clone()))
                .collect(),
            domains,
            rest: rest.into_iter()
                .map(|(index, expression)| (index, Condition::new(expression)))
                .collect(),
        }
    }

    pub fn first(&self, flow: &FlowDescriptor, geo: Option<&GeoData>) -> Option<usize> {
        self.evaluate(flow, geo).matched
    }

    pub fn evaluate(&self, flow: &FlowDescriptor, geo: Option<&GeoData>) -> Evaluation {
        self.run(flow, geo, false, false, false)
    }

    pub fn evaluate_recorded(&self, flow: &FlowDescriptor, geo: Option<&GeoData>) -> Evaluation {
        self.run(flow, geo, false, true, false)
    }

    /// Fields absent from DNS queries stay unknown, so negated compound conditions cannot match via missing facts.
    pub fn first_query(&self, flow: &FlowDescriptor, geo: Option<&GeoData>) -> Option<usize> {
        self.run(flow, geo, false, false, true).matched
    }

    fn run(&self, flow: &FlowDescriptor, geo: Option<&GeoData>, trace: bool, record: bool, query: bool) -> Evaluation {
        let mut subject = Subject::new(flow, geo);
        let mut evaluation = Evaluation::default();
        let mut assignments = 0;
        for (index, (condition, values)) in self.classifier.iter().enumerate() {
            if condition.matches_known(&mut subject) == Some(true) {
                subject.tags.extend(values.iter().map(|(key, value)| (key.clone(), value.clone())));
                if record && (trace || assignments < 64) {
                    evaluation.assignments.push(index);
                    assignments += values.len();
                    evaluation.assignments_truncated = !trace && assignments > 64;
                } else if record {
                    evaluation.assignments_truncated = true;
                }
            }
        }
        let indexed = self.domains.first(&subject);
        for (index, condition) in &self.rest {
            if indexed.is_some_and(|indexed| *index >= indexed) {
                break;
            }
            let matched = if query {
                condition.matches_known(&mut subject) == Some(true)
            } else {
                condition.matches(&mut subject)
            };
            if trace {
                evaluation.matches.push(matched);
            }
            if matched && evaluation.matched.is_none() {
                evaluation.matched = Some(*index);
                if !trace {
                    break;
                }
            }
        }
        evaluation.matched = evaluation.matched.or(indexed);
        evaluation.tags = subject.tags;
        evaluation
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flow::{Endpoint, FlowDescriptor, NetworkContext, Transport};

    fn script_rule(code: &str) -> PolicyRule {
        PolicyRule {
            when: Expression::Script {
                value: rule::ScriptSet {
                    name: "tags".into(),
                    code: code.into(),
                    geoip: false,
                    geosite: Vec::new(),
                },
            },
            action: Decision::Block,
        }
    }

    #[test]
    fn classifies_all_dimensions_before_routing_and_scripts_only_read_them() {
        let mut policy = Policy::parse(["TAG,browser=false,REJECT", "MATCH,DIRECT"]).unwrap();
        let classify = |when, key: &str, value| ClassifierRule {
            label: key.into(),
            when: Expression::parse_condition(when).unwrap(),
            set: Tags::from([(key.into(), value)]),
        };
        policy.classifier = vec![
            classify("MATCH", "browser", TagValue::Bool(true)),
            classify("TAG,browser", "service", TagValue::String("github".into())),
            classify("DOMAIN,github.com", "browser", TagValue::Bool(false)),
        ];
        let script = script_rule("function match(flow) { return flow.tags.service === 'github'; }");
        policy.rules.push(script);
        let matcher = Matcher::new(&policy);
        let flow = flow("github.com", 443);
        let evaluated = matcher.evaluate_recorded(&flow, None);
        assert_eq!(evaluated.matched, Some(0));
        assert_eq!(evaluated.assignments, [0, 1, 2]);
        assert_eq!(evaluated.tags.get("browser"), Some(&TagValue::Bool(false)));
        let report = policy.inspect(&flow, None);
        assert_eq!(report.matches, [true, true, cfg!(feature = "script")]);
        assert_eq!(report.tags, evaluated.tags);
        assert_eq!(matcher.first(&flow, None), evaluated.matched);
    }

    fn flow(domain: &str, port: u16) -> FlowDescriptor {
        FlowDescriptor {
            source_mac: None,
            route_trace: None,
            id: 1,
            transport: Transport::Tcp,
            source: None,
            destination: Endpoint {
                host: "1.1.1.1".into(),
                port,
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
    fn unmatched_tcp_and_udp_use_direct_without_a_catch_all_rule() {
        for rules in [vec![], vec!["DST-PORT,22,REJECT"]] {
            let policy = Policy::parse(rules).unwrap();
            for transport in [Transport::Tcp, Transport::Udp] {
                let mut connection = flow("other.example", 443);
                connection.transport = transport;
                assert_eq!(
                    policy.decide_with_rule(&connection, None),
                    (&Decision::Direct, None)
                );
            }
        }
    }

    #[test]
    fn parsed_policy_matches_in_order() {
        let policy = Policy::parse([
            "DOMAIN-KEYWORD,ads,REJECT",
            "DOMAIN-SUFFIX,example.com,socks5",
            "DST-PORT,22,PASS",
            "MATCH,REJECT",
        ])
        .unwrap();
        let proxy = Decision::Proxy {
            outbound: "socks5".into(),
        };
        assert_eq!(
            policy.decide(&flow("ads.example.com", 443)),
            &Decision::Block
        );
        assert_eq!(policy.decide(&flow("api.example.com", 443)), &proxy);
        assert_eq!(policy.decide(&flow("other.org", 22)), &Decision::Pass);
        assert_eq!(policy.decide(&flow("other.org", 443)), &Decision::Block);
    }

    #[test]
    fn detects_domain_dependence() {
        let uses = |rules: &[&str]| Policy::parse(rules).unwrap().uses_domain();
        assert!(uses(&["DOMAIN-SUFFIX,a.com,PROXY"]));
        assert!(uses(&[
            "AND,((DST-PORT,443),(NOT,((DOMAIN,a.com)))),REJECT"
        ]));
        assert!(!uses(&[
            "IP-CIDR,10.0.0.0/8,PASS",
            "DST-PORT,22,REJECT",
            "MATCH,PASS"
        ]));
        assert!(!uses(&[]));
    }

    #[test]
    fn distinguishes_pass_and_direct() {
        let policy = Policy::parse([
            "DOMAIN,pass.example,PASS",
            "DOMAIN,direct.example,DIRECT",
            "MATCH,PASS",
        ])
        .unwrap();
        assert_eq!(policy.rules[0].action, Decision::Pass);
        assert_eq!(policy.rules[1].action, Decision::Direct);
        assert_eq!(policy.decide(&flow("pass.example", 80)), &Decision::Pass);
        assert_eq!(
            policy.decide(&flow("direct.example", 80)),
            &Decision::Direct
        );
        assert_eq!(policy.decide(&flow("unknown.org", 80)), &Decision::Pass);
    }

    /// Indexed matching must select the same rule as linear evaluation, including interleaved rule types, duplicate values, and domain conditions inside `OR`.
    #[test]
    fn indexed_matching_equals_rule_by_rule_matching() {
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut next = |bound: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % bound as u64) as usize
        };
        let names = [
            "a.example",
            "B.a.example",
            "c.test",
            "a.c.test",
            "x.org",
            "ads.x.org",
        ];
        let leaf = |next: &mut dyn FnMut(usize) -> usize| -> String {
            let name = names[next(names.len())];
            match next(6) {
                0 => format!("DOMAIN,{name}"),
                1 => format!("DOMAIN-SUFFIX,.{name}."),
                2 => format!("DOMAIN-KEYWORD,{}", &name[..2.min(name.len())]),
                3 => format!("IP-CIDR,10.0.{}.0/24", next(3)),
                4 => format!("DST-PORT,{}", 440 + next(5)),
                _ => format!("NETWORK,{}", ["TCP", "UDP"][next(2)]),
            }
        };
        for _ in 0..300 {
            let rules: Vec<String> = (0..1 + next(12))
                .map(|_| match next(4) {
                    0 => {
                        let items: Vec<_> = (0..2 + next(3))
                            .map(|_| format!("({})", leaf(&mut next)))
                            .collect();
                        format!("OR,({}),R{}", items.join(","), next(3))
                    }
                    _ => format!("{},R{}", leaf(&mut next), next(3)),
                })
                .collect();
            let policy = Policy::parse(&rules).unwrap();
            let matcher = Matcher::new(&policy);
            for _ in 0..20 {
                let mut connection = flow(
                    &format!(
                        "{}{}",
                        ["", "www.", "ads."][next(3)],
                        names[next(names.len())]
                    ),
                    440 + next(5) as u16,
                );
                if next(4) == 0 {
                    connection.domain = None;
                }
                connection.destination.host = format!("10.0.{}.1", next(4));
                let expected = policy
                    .rules
                    .iter()
                    .position(|rule| rule.when.matches_with_geo(&connection, None));
                assert_eq!(
                    matcher.first(&connection, None),
                    expected,
                    "{rules:?} {connection:?}"
                );
                for rule in &policy.rules {
                    if let Expression::Or { expressions } = &rule.when {
                        let any = expressions
                            .iter()
                            .any(|item| item.matches_with_geo(&connection, None));
                        assert_eq!(
                            rule.when.matches_with_geo(&connection, None),
                            any,
                            "{rules:?} {connection:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn parse_error_names_the_rule() {
        let invalid_rule = "FOO,bar,PASS";
        let error = Policy::parse(["MATCH,PASS", invalid_rule]).unwrap_err();
        assert!(error.0.contains(invalid_rule));
        assert!(
            Policy::parse(Vec::<String>::new())
                .unwrap()
                .rules
                .is_empty()
        );
    }
}
