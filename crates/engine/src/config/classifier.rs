//! Classifier document and runtime compilation share the v1 contract.
use config_model::v1::{ClassifierCondition, ClassifierRule as Document};
use policy::{ClassifierRule, rule::Expression};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ClassifierConfig(Document);

impl ClassifierConfig {
    pub(super) fn id(&self) -> Option<&str> {
        self.0.id.as_deref()
    }

    pub(super) fn enabled(&self) -> bool {
        self.0.enabled.unwrap_or(true)
    }

    pub(crate) fn label(&self, index: usize) -> String {
        self.0
            .name
            .clone()
            .or_else(|| self.0.id.clone())
            .unwrap_or_else(|| match &self.0.when {
                ClassifierCondition::Text(text) if text.len() <= 80 => text.clone(),
                _ => format!("Classifier {}", index + 1),
            })
    }

    pub(super) fn compile(
        &self,
        index: usize,
        resolve: impl FnOnce(&Expression) -> Result<Expression, String>,
    ) -> Result<ClassifierRule, String> {
        let mut compiled = policy::rule::v1::compile_classifier(&self.0, index)
            .map_err(|error| error.to_string())?
            .ok_or("Cannot compile a disabled classifier rule")?;
        compiled.when = resolve(&compiled.when)?;
        if compiled.when.uses_script() {
            return Err("Classifier condition must use built-in conditions or rule sets".into());
        }
        Ok(compiled)
    }

    pub(crate) fn rewrite_sets(
        &mut self,
        resolve: &impl Fn(&str) -> Result<String, String>,
    ) -> Result<(), String> {
        if !self.enabled() {
            return Ok(());
        }
        policy::rule::v1::rewrite_classifier_condition(&mut self.0.when, resolve)
    }
}
