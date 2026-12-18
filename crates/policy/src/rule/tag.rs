//! Flow tags: keys match by exact name, and values support only booleans and JSON strings.
use super::ParseError;
pub use flow::{TagValue, Tags};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tag {
    pub key: String,
    pub value: TagValue,
}

impl Tag {
    /// Without `=`, defaults to boolean `true`; string values must be JSON double-quoted.
    pub fn parse(input: &str) -> Result<Self, ParseError> {
        let (key, value) = match input.split_once('=') {
            Some((key, value)) => (key.trim(), value.trim()),
            None => (input.trim(), "true"),
        };
        if !flow::valid_tag_key(key) {
            return Err(ParseError(format!("Invalid tag key: {key}")));
        }
        let value = serde_json::from_str::<TagValue>(value)
            .map_err(|_| ParseError("Tag value must be true, false, or a double-quoted string".into()))?;
        Ok(Self {
            key: key.to_owned(),
            value,
        })
    }

    pub fn matches(&self, tags: &Tags) -> bool {
        tags.get(&self.key) == Some(&self.value)
    }
}

/// Skip commas, parentheses, and escapes inside JSON strings; outer characters are still handled by the rule parser.
pub(crate) fn value_end(input: &str) -> usize {
    let (mut quoted, mut escaped) = (false, false);
    for (index, ch) in input.char_indices() {
        if escaped {
            escaped = false;
        } else if quoted && ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            quoted = !quoted;
        } else if !quoted && matches!(ch, ',' | ')') {
            return index;
        }
    }
    input.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rule::Expression;

    #[test]
    fn shorthand_typed_values_and_namespaces() {
        assert_eq!(
            Tag::parse("browser").unwrap(),
            Tag::parse("browser=true").unwrap()
        );
        assert_ne!(
            Tag::parse("browser=false").unwrap(),
            Tag::parse("browser=\"false\"").unwrap()
        );
        assert_ne!(
            Tag::parse("browser").unwrap(),
            Tag::parse("vendor:browser").unwrap()
        );
        for invalid in [
            "",
            "Browser",
            "a.b",
            "a:b:c",
            "cage:browser",
            "browser=1",
            "app=chrome",
            "app=null",
            "app=[]",
            "browser=true,REJECT",
        ] {
            assert!(Tag::parse(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn quoted_delimiters_round_trip_in_conditions() {
        let value = r#"note="a,b)\"=€""#;
        let condition = format!("AND,((TAG,{value}),(TAG,browser)),DIRECT");
        let (expression, target) = Expression::parse(&condition).unwrap();
        assert_eq!(target, "DIRECT");
        let Expression::And { expressions } = expression else {
            panic!()
        };
        assert_eq!(
            expressions[0],
            Expression::Tag {
                value: Tag::parse(value).unwrap()
            }
        );
        assert!(Expression::parse("TAG,note=\"unclosed,DIRECT").is_err());
    }
}
