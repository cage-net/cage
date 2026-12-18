//! Shared background runtime for the desktop app, CLI, and system service.
mod controller;
pub mod diagnostics;
pub mod dns_quality;
pub mod dns_records;
pub mod egress;
pub mod events;
pub mod group_health;
pub mod history;
pub mod link_check;
pub mod logging;
pub mod management_auth;
pub mod measurement;
pub mod memory;
mod observation_db;
mod observation_driver;
pub mod providers;
pub mod quality;
pub mod rule_test;
pub mod rule_usage;
mod storage;
#[cfg(test)]
mod tests;
mod traffic_rates;
mod transport;
pub mod usage;
pub use controller::{Backend, BuildInfo, Controller, Listener, Ready, Worker};
pub use transport::ControlServer;

pub use runtime_api::{
    Action, ClientError, CodedError, ErrorKind, PROTOCOL_VERSION, Request, Response, RuntimeClient,
    RuntimeStatus, VERSION, apply_action, check_response, check_response_coded, portable_endpoint,
    service_endpoint, toggle_action,
};
use std::sync::atomic::AtomicBool;
pub use storage::{
    CONFIG_FILE, DataUsage, STATE_FILE, SavedState, Storage, data_usage, load_state, save_state,
};

#[cfg(feature = "mitm")]
pub use tls_capture::Request as TlsCaptureRequest;

pub fn build_features() -> Vec<&'static str> {
    let mut features = engine::build_features();
    if cfg!(feature = "mitm") {
        features.push("mitm");
    }
    if cfg!(feature = "connection-history") {
        features.push("connection-history");
    }
    features.sort_unstable();
    features.dedup();
    features
}

pub fn stopped(stop: &AtomicBool) -> bool {
    stop.load(std::sync::atomic::Ordering::Acquire)
}

pub async fn wait_stop(stop: &AtomicBool) {
    while !stopped(stop) {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}
