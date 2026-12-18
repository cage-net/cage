//! Controlled query protocol for connection history; storage and collection are enabled by the `connection-history` feature.

#[cfg(feature = "connection-history")]
mod store;
#[cfg(feature = "connection-history")]
pub use store::History;

pub use runtime_api::history::{Page, Query, Request};
