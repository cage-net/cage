//! Shared rule structures decoded from JSON and SRS.
use super::error;
use crate::ParseError;
use serde::Deserialize;

#[derive(Default, Deserialize)]
#[serde(untagged)]
pub(super) enum List<T> {
    One(T),
    Many(Vec<T>),
    #[default]
    Empty,
}
impl<T: Clone> List<T> {
    pub(super) fn values(&self) -> Vec<T> {
        match self {
            Self::One(value) => vec![value.clone()],
            Self::Many(values) => values.clone(),
            Self::Empty => Vec::new(),
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Headless {
    #[serde(rename = "type")]
    pub(super) kind: String,
    pub(super) mode: Option<String>,
    pub(super) rules: Option<Vec<Headless>>,
    pub(super) invert: bool,
    pub(super) domain: List<String>,
    pub(super) domain_suffix: List<String>,
    pub(super) domain_keyword: List<String>,
    pub(super) ip_cidr: List<String>,
    pub(super) source_ip_cidr: List<String>,
    pub(super) network: List<String>,
    pub(super) port: List<u16>,
    pub(super) source_port: List<u16>,
    pub(super) process_name: List<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Document {
    pub(super) version: u8,
    pub(super) rules: Vec<Headless>,
}

pub(super) fn check_version(version: u8) -> Result<(), ParseError> {
    if !(1..=5).contains(&version) {
        return Err(error(format!(
            "Unsupported sing-box rule set version {version}; supported versions are 1 to 5"
        )));
    }
    Ok(())
}
