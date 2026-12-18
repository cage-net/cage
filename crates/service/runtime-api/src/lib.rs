//! Data types, message framing, and client for the local control protocol.
mod client;
pub mod ipc;
mod messages;
mod protocol;
pub mod rule_test;

pub use client::{ClientError, RuntimeClient, portable_endpoint, service_endpoint};
pub use messages::*;
pub use protocol::*;
