//! Standalone sing-box rule set decoding. JSON and SRS share rule structures and condition conversion.
use crate::ParseError;

mod conditions;
mod json;
mod model;
mod srs;
#[cfg(test)]
mod tests;

pub use json::parse_singbox_rules;
pub use srs::parse_srs_rules;

const MAX_INPUT_BYTES: usize = 8 * 1024 * 1024;
const MAX_BYTES: usize = 32 * 1024 * 1024;
const MAX_ITEMS: usize = 1_000_000;
const MAX_DEPTH: usize = 32;

fn error(message: impl Into<String>) -> ParseError {
    ParseError::new(message)
}
