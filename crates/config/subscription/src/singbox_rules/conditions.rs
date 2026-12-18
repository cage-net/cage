//! Validates rule structures and converts them into Cage match conditions.
use super::{
    MAX_BYTES, MAX_DEPTH, MAX_ITEMS, error,
    model::{Document, Headless, List, check_version},
};
use crate::ParseError;

enum Condition {
    Atom(String),
    And(Vec<Condition>),
    Or(Vec<Condition>),
    Not(Box<Condition>),
}
impl Condition {
    fn combine(items: Vec<Self>, and: bool) -> Result<Self, ParseError> {
        if items.is_empty() {
            return Err(error("Rule set contains an empty match condition"));
        }
        if items.len() == 1 {
            return Ok(items.into_iter().next().unwrap());
        }
        Ok(if and {
            Self::And(items)
        } else {
            Self::Or(items)
        })
    }
    fn render(&self, output: &mut String) -> Result<(), ParseError> {
        match self {
            Self::Atom(atom) => output.push_str(atom),
            Self::And(items) | Self::Or(items) => {
                output.push_str(if matches!(self, Self::And(_)) {
                    "AND,("
                } else {
                    "OR,("
                });
                for (index, item) in items.iter().enumerate() {
                    if index > 0 {
                        output.push(',');
                    }
                    output.push('(');
                    item.render(output)?;
                    output.push(')');
                }
                output.push(')');
            }
            Self::Not(item) => {
                output.push_str("NOT,((");
                item.render(output)?;
                output.push_str("))");
            }
        }
        if output.len() > MAX_BYTES {
            return Err(error("Expanded rule set is too large"));
        }
        Ok(())
    }
    fn emit(self, output: &mut Vec<String>, bytes: &mut usize) -> Result<(), ParseError> {
        if let Self::Or(items) = self {
            for item in items {
                item.emit(output, bytes)?;
            }
        } else {
            let mut line = String::new();
            self.render(&mut line)?;
            *bytes += line.len();
            if *bytes > MAX_BYTES || output.len() >= MAX_ITEMS {
                return Err(error("Expanded rule set is too large"));
            }
            output.push(line);
        }
        Ok(())
    }
}

fn atoms(kind: &str, values: &List<String>) -> Result<Vec<Condition>, ParseError> {
    values
        .values()
        .into_iter()
        .map(|value| {
            if value.is_empty()
                || value.trim() != value
                || value.contains([',', '(', ')'])
                || value.chars().any(char::is_control)
            {
                return Err(error(format!("Invalid rule set match value: {value}")));
            }
            Ok(Condition::Atom(format!("{kind},{value}")))
        })
        .collect()
}

fn build(rule: Headless, depth: usize, count: &mut usize) -> Result<Condition, ParseError> {
    *count += 1;
    if depth > MAX_DEPTH || *count > MAX_ITEMS {
        return Err(error("Rule set has too many entries or exceeds maximum nesting depth"));
    }
    let mut destination = atoms("DOMAIN", &rule.domain)?;
    for suffix in rule.domain_suffix.values() {
        if let Some(domain) = suffix.strip_prefix('.') {
            let atom = atoms("DOMAIN-SUFFIX", &List::One(domain.to_owned()))?
                .pop()
                .unwrap();
            let exact = atoms("DOMAIN", &List::One(domain.to_owned()))?
                .pop()
                .unwrap();
            destination.push(Condition::And(vec![atom, Condition::Not(Box::new(exact))]));
        } else {
            destination.extend(atoms("DOMAIN-SUFFIX", &List::One(suffix))?);
        }
    }
    destination.extend(atoms("DOMAIN-KEYWORD", &rule.domain_keyword)?);
    destination.extend(atoms("IP-CIDR", &rule.ip_cidr)?);
    let mut clauses = Vec::new();
    if !destination.is_empty() {
        clauses.push(Condition::combine(destination, false)?);
    }
    for (kind, list) in [
        ("SRC-IP-CIDR", &rule.source_ip_cidr),
        ("NETWORK", &rule.network),
        ("PROCESS-NAME", &rule.process_name),
    ] {
        if kind == "NETWORK"
            && list
                .values()
                .iter()
                .any(|value| !matches!(value.as_str(), "tcp" | "udp"))
        {
            return Err(error("Rule set contains an invalid network condition"));
        }
        let values = atoms(kind, list)?;
        if !values.is_empty() {
            clauses.push(Condition::combine(values, false)?);
        }
    }
    for (kind, list) in [("DST-PORT", &rule.port), ("SRC-PORT", &rule.source_port)] {
        let values = list
            .values()
            .into_iter()
            .map(|port| Condition::Atom(format!("{kind},{port}")))
            .collect::<Vec<_>>();
        if !values.is_empty() {
            clauses.push(Condition::combine(values, false)?);
        }
    }
    let condition = match rule.kind.as_str() {
        "logical" => {
            if !clauses.is_empty() {
                return Err(error("Logical rule cannot also contain normal match conditions"));
            }
            let and = match rule.mode.as_deref() {
                Some("and") => true,
                Some("or") => false,
                _ => return Err(error("Logical rule mode must be 'and' or 'or'")),
            };
            let children = rule
                .rules
                .ok_or_else(|| error("Logical rule is missing 'rules'"))?
                .into_iter()
                .map(|child| build(child, depth + 1, count))
                .collect::<Result<_, _>>()?;
            Condition::combine(children, and)?
        }
        "" | "default" => {
            if rule.mode.is_some() || rule.rules.is_some() {
                return Err(error("Normal rule cannot contain 'mode' or 'rules'"));
            }
            Condition::combine(clauses, true)?
        }
        _ => return Err(error(format!("Unsupported rule type: {}", rule.kind))),
    };
    Ok(if rule.invert {
        Condition::Not(Box::new(condition))
    } else {
        condition
    })
}

pub(super) fn convert(doc: Document) -> Result<Vec<String>, ParseError> {
    check_version(doc.version)?;
    if doc.rules.is_empty() {
        return Err(error("Rule set contains no valid rules"));
    }
    let mut result = Vec::new();
    let mut count = 0;
    let mut bytes = 0;
    for rule in doc.rules {
        build(rule, 0, &mut count)?.emit(&mut result, &mut bytes)?;
    }
    Ok(result)
}
