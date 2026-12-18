use serde::{Deserialize, Serialize};

/// Accepts either a raw number or a string with a unit suffix. Default units and parsing rules are defined by the consumer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(untagged)]
pub enum NumericUnit<T> {
    Number(T),
    Text(String),
}
