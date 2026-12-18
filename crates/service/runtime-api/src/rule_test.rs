//! A unified rule-test report that may originate from the running engine, saved config, or an explicit offline file.
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub source: Source,
    pub revision: Option<u64>,
    #[serde(flatten)]
    pub report: engine::rule_test::Report,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Source {
    Running,
    Saved,
    File,
}
