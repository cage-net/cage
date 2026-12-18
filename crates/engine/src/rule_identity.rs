use config_model::v1::{RuleAction, RuleEntry};
use flow::RuleIdentity;
use policy::{Policy, rule};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

fn digest(value: &impl serde::Serialize) -> String {
    format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(value).expect("rule should serialize"))
    )
}
pub(crate) fn identities<'a>(
    rules: impl Iterator<Item = &'a RuleEntry>,
    policy: &Policy,
) -> HashMap<String, RuleIdentity> {
    let classification = digest(
        &policy
            .classifier
            .iter()
            .map(|item| (&item.when, &item.set))
            .collect::<Vec<_>>(),
    );
    let depends_on_classification =
        |condition: &rule::Expression| condition.reads_tags() || condition.uses_script();
    rules
        .zip(&policy.rules)
        .map(|(entry, expanded)| {
            let (condition, target, id) = match entry {
                RuleEntry::Text(text) => {
                    let (condition, target) =
                        rule::Expression::parse(text).expect("rule should already be validated");
                    (condition, target, None)
                }
                RuleEntry::Object(source) => {
                    let condition = rule::v1::compile_rule_condition(&source.when)
                        .expect("rule should already be validated");
                    let RuleAction::Route { target } = &source.action;
                    (condition, target.as_str(), source.id.as_deref())
                }
            };
            let text = entry.display();
            (
                text.clone(),
                RuleIdentity {
                    id: id.map(str::to_owned).unwrap_or_else(|| digest(&condition)),
                    revision: if depends_on_classification(&expanded.when) {
                        digest(&(expanded, &classification, env!("CAGE_CORE_BUILD")))
                    } else {
                        digest(&(expanded, env!("CAGE_CORE_BUILD")))
                    },
                    text,
                    target: target.to_owned(),
                },
            )
        })
        .chain([(
            String::new(),
            RuleIdentity {
                id: "default".into(),
                revision: if policy
                    .rules
                    .iter()
                    .any(|item| depends_on_classification(&item.when))
                {
                    digest(&(
                        &policy.default,
                        &policy.rules,
                        &classification,
                        env!("CAGE_CORE_BUILD"),
                    ))
                } else {
                    digest(&(&policy.default, env!("CAGE_CORE_BUILD")))
                },
                text: String::new(),
                target: "DIRECT".into(),
            },
        )])
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ProxyConfig;
    fn config(rules: &[&str]) -> ProxyConfig {
        crate::fixtures::parse(serde_json::json!({"rules":rules})).unwrap()
    }
    #[test]
    fn tag_assignment_changes_route_and_default_revisions() {
        let with_value = |value| {
            crate::fixtures::parse(serde_json::json!({"rules":["TAG,browser,DIRECT"],"classifiers":[{"when":"MATCH","set":{"browser":value}}]})).unwrap()
        };
        let a = with_value(true);
        let b = with_value(false);
        let a = identities(a.active_rules(), &a.policy().unwrap());
        let b = identities(b.active_rules(), &b.policy().unwrap());
        assert_eq!(a["TAG,browser,DIRECT"].id, b["TAG,browser,DIRECT"].id);
        assert_ne!(
            a["TAG,browser,DIRECT"].revision,
            b["TAG,browser,DIRECT"].revision
        );
        assert_ne!(a[""].revision, b[""].revision);
    }
    #[test]
    fn reordering_aliases_and_target_changes_have_explicit_identity_semantics() {
        let a = config(&["DST-PORT,443,DIRECT", "MATCH,REJECT"]);
        let b = config(&["MATCH,REJECT", "dst.port,443,REJECT"]);
        let a = identities(a.active_rules(), &a.policy().unwrap());
        let b = identities(b.active_rules(), &b.policy().unwrap());
        assert_eq!(a["DST-PORT,443,DIRECT"].id, b["dst.port,443,REJECT"].id);
        assert_ne!(
            a["DST-PORT,443,DIRECT"].revision,
            b["dst.port,443,REJECT"].revision
        );
        assert_eq!(a["MATCH,REJECT"], b["MATCH,REJECT"]);
        assert_ne!(a[""].id, a["MATCH,REJECT"].id);
    }
    #[test]
    fn referenced_set_changes_revision_without_changing_rule_identity() {
        let mut a = config(&["RULE-SET,web,DIRECT"]);
        a.rule_sets =
            serde_json::from_value(serde_json::json!([{"name":"web","rules":["DST-PORT,443"]}]))
                .unwrap();
        let mut b = a.clone();
        b.rule_sets[0].rules = vec!["DST-PORT,80".into()];
        let a = identities(a.active_rules(), &a.policy().unwrap());
        let b = identities(b.active_rules(), &b.policy().unwrap());
        assert_eq!(a["RULE-SET,web,DIRECT"].id, b["RULE-SET,web,DIRECT"].id);
        assert_ne!(
            a["RULE-SET,web,DIRECT"].revision,
            b["RULE-SET,web,DIRECT"].revision
        );
    }
    #[cfg(feature = "script")]
    #[test]
    fn script_changes_revision_without_changing_rule_identity() {
        let with_code = |code: &str| {
            let mut config = config(&["script.ref,s,DIRECT"]);
            config.scripts =
                serde_json::from_value(serde_json::json!([{"name":"s","code":code}])).unwrap();
            identities(config.active_rules(), &config.policy().unwrap())
        };
        let a = with_code("function match() { return true; }");
        let b = with_code("function match() { return false; }");
        assert_eq!(a["script.ref,s,DIRECT"].id, b["script.ref,s,DIRECT"].id);
        assert_ne!(
            a["script.ref,s,DIRECT"].revision,
            b["script.ref,s,DIRECT"].revision
        );
    }
}
