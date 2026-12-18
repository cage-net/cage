//! Rust lifecycle and error handling for the NetFilter SDK C API.
pub use netfilter2_sys as sys;

#[cfg(windows)]
mod api;
#[cfg(windows)]
pub use api::{Api, Driver, Error};
