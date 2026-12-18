//! Large domain-only rule sets share one sorted index across rules and classifiers.
use super::{Expression, ParseError};
use serde::{Serialize, Serializer, ser::SerializeStruct};

#[derive(Debug, PartialEq, Eq)]
pub struct DomainSet {
    exact: Vec<Box<str>>,
    suffixes: Vec<Box<str>>,
}

impl DomainSet {
    pub(crate) fn heap_bytes(&self) -> usize {
        [&self.exact, &self.suffixes].into_iter().map(|entries| {
            entries.capacity() * size_of::<Box<str>>()
                + entries.iter().map(|entry| entry.len()).sum::<usize>()
        }).sum()
    }

    pub fn from_lines(lines: &[String]) -> Result<Option<Self>, ParseError> {
        let mut set = Self {
            exact: Vec::new(),
            suffixes: Vec::new(),
        };
        for line in lines {
            let (list, value) = match Expression::parse_condition(line)
                .map_err(|err| ParseError(format!("Condition '{}': {err}", line.trim())))?
            {
                Expression::Domain { value } => (&mut set.exact, value),
                Expression::DomainSuffix { value } => (&mut set.suffixes, value),
                _ => return Ok(None),
            };
            let value = value.trim_matches('.');
            if !value.is_empty() {
                list.push(value.to_ascii_lowercase().into_boxed_str());
            }
        }
        for list in [&mut set.exact, &mut set.suffixes] {
            list.sort_unstable();
            list.dedup();
        }
        Ok(Some(set))
    }

    pub(crate) fn contains(&self, name: &str) -> bool {
        let find = |entries: &[Box<str>], value: &str| {
            entries
                .binary_search_by(|entry| entry.as_ref().cmp(value))
                .is_ok()
        };
        find(&self.exact, name)
            || (!self.suffixes.is_empty()
                && std::iter::once(name)
                    .chain(name.match_indices('.').map(|(i, _)| &name[i + 1..]))
                    .any(|suffix| find(&self.suffixes, suffix)))
    }
}

// Keep the existing expression format for diagnostics and policy exports.
impl Serialize for DomainSet {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        struct Entries<'a>(&'a DomainSet);
        impl Serialize for Entries<'_> {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                #[derive(Serialize)]
                struct Entry<'a> {
                    op: &'static str,
                    value: &'a str,
                }
                let mut seq =
                    serializer.serialize_seq(Some(self.0.exact.len() + self.0.suffixes.len()))?;
                for (op, entries) in [
                    ("domain", &self.0.exact),
                    ("domain_suffix", &self.0.suffixes),
                ] {
                    for value in entries {
                        seq.serialize_element(&Entry { op, value })?;
                    }
                }
                seq.end()
            }
        }
        let mut state = serializer.serialize_struct("Expression", 2)?;
        state.serialize_field("op", "or")?;
        state.serialize_field("expressions", &Entries(self))?;
        state.end()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_set_keeps_exact_and_label_suffix_semantics_and_exports_an_or() {
        let input = [
            "DOMAIN,WWW.Example.org.",
            "DOMAIN-SUFFIX,.Example.com.",
            "DOMAIN-SUFFIX,example.com",
        ]
        .map(String::from);
        let set = DomainSet::from_lines(&input).unwrap().unwrap();
        for (name, matched) in [
            ("www.example.org", true),
            ("x.www.example.org", false),
            ("example.com", true),
            ("sub.example.com", true),
            ("notexample.com", false),
        ] {
            assert_eq!(set.contains(name), matched);
        }
        let expr = Expression::DomainSet(std::sync::Arc::new(set));
        let wire = serde_json::to_value(expr).unwrap();
        assert!(
            matches!(serde_json::from_value::<Expression>(wire).unwrap(),
            Expression::Or { expressions } if expressions.len() == 2)
        );
        assert!(DomainSet::from_lines(&["DOMAIN,a.example,unexpected".into()]).is_err());
        assert!(
            DomainSet::from_lines(&["DST-PORT,443".into()])
                .unwrap()
                .is_none()
        );
    }
}
