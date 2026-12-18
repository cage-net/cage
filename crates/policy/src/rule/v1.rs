//! Compilation of the strict v1 document model into the existing policy AST.
//! Structured rules do not need to round-trip through the textual rule grammar.

use super::{Expression, ParseError, Tag, TagValue, parse_leaf};
use crate::{ClassifierRule, Decision, PolicyRule};
use config_model::v1::{
    self as model, ClassifierCondition, ClassifierConditionObject, OneOrMany, RuleAction,
    RuleCondition, RuleConditionObject, RuleEntry,
};

fn error(message: impl Into<String>) -> ParseError {
    ParseError(message.into())
}

fn any<T>(
    values: &OneOrMany<T>,
    compile: impl Fn(&T) -> Result<Expression, ParseError>,
) -> Result<Expression, ParseError> {
    match values.as_slice() {
        [] => Err(error("Condition value list cannot be empty")),
        [value] => compile(value),
        values => Ok(Expression::Or {
            expressions: values.iter().map(compile).collect::<Result<_, _>>()?,
        }),
    }
}

fn strings(kind: &str, values: &OneOrMany<String>) -> Result<Expression, ParseError> {
    any(values, |value| parse_leaf(kind, kind, value))
}

fn ports(kind: &str, values: &OneOrMany<u16>) -> Result<Expression, ParseError> {
    any(values, |value| parse_leaf(kind, kind, &value.to_string()))
}

fn tag_value(value: &model::TagValue) -> TagValue {
    match value {
        model::TagValue::String(value) => TagValue::String(value.clone()),
        model::TagValue::Bool(value) => TagValue::Bool(*value),
    }
}

fn tags(key: &str, values: &OneOrMany<model::TagValue>) -> Result<Expression, ParseError> {
    if !flow::valid_tag_key(key) {
        return Err(error(format!("Invalid tag key: {key}")));
    }
    any(values, |value| {
        Ok(Expression::Tag {
            value: Tag {
                key: key.to_owned(),
                value: tag_value(value),
            },
        })
    })
}

fn children<T>(
    conditions: &[T],
    compile: impl Fn(&T) -> Result<Expression, ParseError>,
) -> Result<Vec<Expression>, ParseError> {
    if conditions.is_empty() {
        return Err(error("AND/OR conditions cannot be empty"));
    }
    conditions.iter().map(compile).collect()
}

// Classifier and rule conditions share all built-in variants. The compiler
// match is exhaustive for both types, so changes to the document model cannot
// silently fall through or discard a new condition.
macro_rules! compile_object {
    ($object:ident, $kind:ident, $compile:ident $(, $extra:pat => $result:expr)*) => {
        match $object {
            $kind::Match {} => Ok(Expression::And { expressions: Vec::new() }),
            $kind::And { conditions } => Ok(Expression::And { expressions: children(conditions, $compile)? }),
            $kind::Or { conditions } => Ok(Expression::Or { expressions: children(conditions, $compile)? }),
            $kind::Not { condition } => Ok(Expression::Not { expression: Box::new($compile(condition)?) }),
            $kind::Tag { key, value } => tags(key, value),
            $kind::DstPort { value } => ports("DST.PORT", value),
            $kind::SrcPort { value } => ports("SRC.PORT", value),
            $kind::InboundPort { value } => ports("INBOUND.PORT", value),
            $kind::DomainName { value } => strings("DOMAIN.NAME", value),
            $kind::DomainSuffix { value } => strings("DOMAIN.SUFFIX", value),
            $kind::DomainKeyword { value } => strings("DOMAIN.KEYWORD", value),
            $kind::DomainGeo { value } => strings("DOMAIN.GEO", value),
            $kind::DstIp { value } => strings("DST.IP", value),
            $kind::SrcIp { value } => strings("SRC.IP", value),
            $kind::SrcMac { value } => strings("SRC.MAC", value),
            $kind::DstIpGeo { value } => strings("DST.IP.GEO", value),
            $kind::Network { value } => strings("NETWORK", value),
            $kind::Protocol { value } => strings("PROTOCOL", value),
            $kind::NetworkInterface { value } => strings("NETWORK.INTERFACE", value),
            $kind::NetworkInterfaceType { value } => strings("NETWORK.INTERFACE-TYPE", value),
            $kind::InboundName { value } => strings("INBOUND.NAME", value),
            $kind::InboundProto { value } => strings("INBOUND.PROTO", value),
            $kind::RuleSet { value } => strings("RULE.SET", value),
            $kind::AppName { value } => strings("APP.NAME", value),
            $kind::AppPathRegex { value } => strings("APP.PATH-REGEX", value),
            $kind::AppAncestorName { value } => strings("APP.ANCESTOR-NAME", value),
            $kind::AppAncestorPathRegex { value } => strings("APP.ANCESTOR-PATH-REGEX", value),
            $kind::AppBundleId { value } => strings("APP.BUNDLE-ID", value),
            $kind::AppSigningId { value } => strings("APP.SIGNING-ID", value),
            $kind::AppOwnerBundleId { value } => strings("APP.OWNER-BUNDLE-ID", value),
            $($extra => $result,)*
        }
    };
}

fn classifier_uses_script(expression: &Expression) -> bool {
    match expression {
        Expression::ScriptRef { .. }
        | Expression::Script { .. }
        | Expression::ScriptInline { .. } => true,
        Expression::And { expressions } | Expression::Or { expressions } => {
            expressions.iter().any(classifier_uses_script)
        }
        Expression::Not { expression } => classifier_uses_script(expression),
        _ => false,
    }
}

/// Compile a classifier condition. The text shorthand also prohibits scripts.
pub fn compile_classifier_condition(
    condition: &ClassifierCondition,
) -> Result<Expression, ParseError> {
    let expression = match condition {
        ClassifierCondition::Text(text) => Expression::parse_condition(text),
        ClassifierCondition::Object(object) => compile_object!(
            object,
            ClassifierConditionObject,
            compile_classifier_condition
        ),
    }?;
    if classifier_uses_script(&expression) {
        return Err(error("Classifier conditions must use built-in conditions or rule sets"));
    }
    Ok(expression)
}

/// Compile a routing condition. Referenced rule sets and named scripts remain
/// symbolic until the engine resolves the document's resource namespace.
pub fn compile_rule_condition(condition: &RuleCondition) -> Result<Expression, ParseError> {
    match condition {
        RuleCondition::Text(text) => Expression::parse_condition(text),
        RuleCondition::Object(object) => compile_object!(
            object, RuleConditionObject, compile_rule_condition,
            RuleConditionObject::ScriptRef { value } => strings("SCRIPT.REF", value),
            RuleConditionObject::ScriptInline { value } => {
                if value.trim().is_empty() {
                    Err(error("Inline script cannot be empty"))
                } else {
                    Ok(Expression::ScriptInline { value: value.clone() })
                }
            }
        ),
    }
}

/// Compile an enabled rule. Preserve metadata and disabled entries in the source
/// document; only executable rules are returned to the policy engine.
pub fn compile_rule(rule: &RuleEntry) -> Result<Option<PolicyRule>, ParseError> {
    let compiled = match rule {
        RuleEntry::Text(text) if text.trim().is_empty() || text.trim_start().starts_with('#') => {
            return Ok(None);
        }
        RuleEntry::Text(text) => PolicyRule::parse(text)?,
        RuleEntry::Object(rule) => {
            if rule.enabled == Some(false) {
                return Ok(None);
            }
            let RuleAction::Route { target } = &rule.action;
            let target = target.trim();
            if target.is_empty() || target.contains([',', '(', ')']) {
                return Err(error("Invalid rule target"));
            }
            PolicyRule {
                when: compile_rule_condition(&rule.when)?,
                action: Decision::from_target(target),
            }
        }
    };
    compiled.when.validate_inline_scripts()?;
    Ok(Some(compiled))
}

/// Compile an enabled classifier; resource resolution and cross-rule tag type
/// validation still belong to the composed policy.
pub fn compile_classifier(
    rule: &model::ClassifierRule,
    index: usize,
) -> Result<Option<ClassifierRule>, ParseError> {
    if rule.enabled == Some(false) {
        return Ok(None);
    }
    if rule.set.is_empty() {
        return Err(error("set must specify at least one classifier dimension"));
    }
    let set = rule
        .set
        .iter()
        .map(|(key, value)| {
            if !flow::valid_tag_key(key) {
                return Err(error(format!("Invalid classifier dimension '{key}'")));
            }
            Ok((key.clone(), tag_value(value)))
        })
        .collect::<Result<_, _>>()?;
    let label = rule
        .name
        .clone()
        .or_else(|| rule.id.clone())
        .unwrap_or_else(|| match &rule.when {
            ClassifierCondition::Text(text) if text.len() <= 80 => text.clone(),
            _ => format!("Classifier rule {}", index + 1),
        });
    Ok(Some(ClassifierRule {
        label,
        when: compile_classifier_condition(&rule.when)?,
        set,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn combined_conditions_and_actions_match_text_rules() {
        let structured = serde_json::from_value(json!({
            "when":{"type":"and","conditions":[
                {"type":"dst.port","value":[80,443]},
                {"type":"not","condition":{"type":"domain.suffix","value":"example.test"}},
                {"type":"app.bundle-id","value":"com.example.test"}
            ]}, "action":{"type":"route","target":"DIRECT"}
        }))
        .unwrap();
        let compiled = compile_rule(&structured).unwrap().unwrap();
        let expected = PolicyRule::parse("AND,((OR,((DST-PORT,80),(DST-PORT,443))),(NOT,((DOMAIN-SUFFIX,example.test))),(BUNDLE-ID,com.example.test)),DIRECT").unwrap();
        assert_eq!(compiled.when, expected.when);
        assert_eq!(compiled.action, expected.action);
    }

    #[test]
    fn structured_regex_and_tag_values_preserve_delimiters() {
        let condition = serde_json::from_value(json!({
            "type":"and","conditions":[
                {"type":"app.path-regex","value":"(a,b){1,2}"},
                {"type":"tag","key":"note","value":"a,b)"},
                {"type":"app.signing-id","value":"test"}
            ]
        }))
        .unwrap();
        let actual = compile_rule_condition(&condition).unwrap();
        let expected = Expression::parse_condition(
            "AND,((APP.PATH-REGEX,(a,b){1,2}),(TAG,note=\"a,b)\"),(APP.SIGNING-ID,test))",
        )
        .unwrap();
        assert_eq!(actual, expected);
    }

    #[test]
    fn rejects_empty_lists_bad_ports_and_scripts_in_classifiers() {
        for condition in [
            json!({"type":"or","conditions":[]}),
            json!({"type":"dst.port","value":0}),
            json!({"type":"domain.suffix","value":[]}),
        ] {
            let condition = serde_json::from_value(condition).unwrap();
            assert!(compile_rule_condition(&condition).is_err());
        }
        for condition in [json!("SCRIPT.REF,test"), json!("NOT,((SCRIPT.REF,test))")] {
            let condition = serde_json::from_value(condition).unwrap();
            assert!(compile_classifier_condition(&condition).is_err());
        }
    }

    #[test]
    fn disabled_rules_and_comments_do_not_compile() {
        for rule in [
            json!("# comment"),
            json!({"enabled":false,"when":{"type":"dst.port","value":0},"action":{"type":"route","target":"DIRECT"}}),
        ] {
            let rule = serde_json::from_value(rule).unwrap();
            assert!(compile_rule(&rule).unwrap().is_none());
        }
        let classifier = serde_json::from_value(json!({
            "name":"web","when":{"type":"dst.port","value":443},"set":{"web":true}
        }))
        .unwrap();
        let compiled = compile_classifier(&classifier, 0).unwrap().unwrap();
        assert_eq!(compiled.label, "web");
        assert_eq!(compiled.set.get("web"), Some(&TagValue::Bool(true)));
    }
}

fn rewrite_names(
    names: &mut OneOrMany<String>,
    resolve: &impl Fn(&str) -> Result<String, String>,
) -> Result<(), String> {
    match names {
        OneOrMany::One(name) => *name = resolve(name)?,
        OneOrMany::Many(names) => {
            for name in names {
                *name = resolve(name)?;
            }
        }
    }
    Ok(())
}

pub fn rewrite_classifier_condition(
    condition: &mut ClassifierCondition,
    set: &impl Fn(&str) -> Result<String, String>,
) -> Result<(), String> {
    match condition {
        ClassifierCondition::Text(text) => {
            *text = super::rewrite_references(
                text,
                true,
                set,
                |name| Ok(name.into()),
                |name| Ok(name.into()),
            )?;
        }
        ClassifierCondition::Object(object) => match object {
            ClassifierConditionObject::RuleSet { value } => rewrite_names(value, set)?,
            ClassifierConditionObject::And { conditions }
            | ClassifierConditionObject::Or { conditions } => {
                for condition in conditions {
                    rewrite_classifier_condition(condition, set)?;
                }
            }
            ClassifierConditionObject::Not { condition } => {
                rewrite_classifier_condition(condition, set)?
            }
            _ => {}
        },
    }
    Ok(())
}

fn rewrite_rule_condition(
    condition: &mut RuleCondition,
    set: &impl Fn(&str) -> Result<String, String>,
    script: &impl Fn(&str) -> Result<String, String>,
) -> Result<(), String> {
    match condition {
        RuleCondition::Text(text) => {
            *text = super::rewrite_references(text, true, set, script, |name| Ok(name.into()))?;
        }
        RuleCondition::Object(object) => match object {
            RuleConditionObject::RuleSet { value } => rewrite_names(value, set)?,
            RuleConditionObject::ScriptRef { value } => rewrite_names(value, script)?,
            RuleConditionObject::And { conditions } | RuleConditionObject::Or { conditions } => {
                for condition in conditions {
                    rewrite_rule_condition(condition, set, script)?;
                }
            }
            RuleConditionObject::Not { condition } => {
                rewrite_rule_condition(condition, set, script)?
            }
            _ => {}
        },
    }
    Ok(())
}

pub fn rewrite_rule(
    rule: &mut RuleEntry,
    set: &impl Fn(&str) -> Result<String, String>,
    script: &impl Fn(&str) -> Result<String, String>,
    target: &impl Fn(&str) -> Result<String, String>,
) -> Result<(), String> {
    match rule {
        RuleEntry::Text(text) => {
            *text = super::rewrite_references(text, false, set, script, target)?
        }
        RuleEntry::Object(rule) if rule.enabled != Some(false) => {
            rewrite_rule_condition(&mut rule.when, set, script)?;
            let RuleAction::Route { target: name } = &mut rule.action;
            *name = target(name)?;
        }
        RuleEntry::Object(_) => {}
    }
    Ok(())
}
