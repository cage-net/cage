use super::{MAX_INPUT_BYTES, conditions::convert, error, model::Document};
use crate::ParseError;

pub fn parse_singbox_rules(body: &[u8]) -> Result<Vec<String>, ParseError> {
    if body.len() > MAX_INPUT_BYTES {
        return Err(error("Rule set content is too large"));
    }
    let doc: Document =
        serde_json::from_slice(body).map_err(|e| error(format!("Invalid sing-box rule set: {e}")))?;
    convert(doc)
}
