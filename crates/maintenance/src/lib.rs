//! Persistent, versioned deployments. Platform adapters own service/driver mutations.
//!
//! The caller must authenticate the manifest (an unsigned hash is not a trust root),
//! secure the installation directory, and hold the transaction for the entire operation.
//! No platform commands are inferred from files supplied by a package.
pub mod netfilter_scan;
pub mod overlay;
mod package;
mod transaction;
pub mod update;

#[cfg(windows)]
pub mod windows;

#[cfg(target_os = "macos")]
pub mod macos;

pub use package::{Component, Manifest, PayloadFile, inspect_directory};
pub use transaction::{Backend, Deployment, Event, Installation, Phase, Transaction};

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug)]
pub struct Error(pub String);

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(value: std::io::Error) -> Self {
        Self(value.to_string())
    }
}

impl From<serde_json::Error> for Error {
    fn from(value: serde_json::Error) -> Self {
        Self(value.to_string())
    }
}

pub(crate) fn reject(message: impl Into<String>) -> Error {
    Error(message.into())
}
