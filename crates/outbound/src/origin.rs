//! Connection origin metadata for outbound dials, used to attribute side-channel records. Task-local context is active only while the wrapped future is polled;
//! background tasks spawned inside an outbound must capture and store it at creation time.
use std::{future::Future, sync::Arc};

tokio::task_local! { static ORIGIN: Arc<Origin>; }

/// Unknown fields remain empty rather than being synthesized from other metadata.
#[derive(Debug, Clone, Default)]
pub struct Origin {
    /// Pre-interception flow metadata for DNS, reused by per-query rules.
    pub dns_flow: Option<Box<flow::FlowDescriptor>>,
    /// Runtime instance ID and connection ID for registered connections; `None` for unregistered ingress.
    pub connection: Option<(String, u64)>,
    pub app_name: String,
    pub app_identifier: String,
    pub app_path: String,
    /// Application-side address.
    pub client: Option<String>,
    /// Outbound name handling this connection.
    pub route: String,
}

pub async fn scope<T>(origin: Arc<Origin>, future: impl Future<Output = T>) -> T {
    ORIGIN.scope(origin, future).await
}

pub fn current() -> Option<Arc<Origin>> {
    ORIGIN.try_with(Clone::clone).ok()
}
