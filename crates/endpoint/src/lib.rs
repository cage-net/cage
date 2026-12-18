//! Endpoints: underlying networks providing connectivity to arbitrary targets. IP tunnels expose TCP streams and UDP sessions upward through a userspace stack,
//! usable directly by routing rules or to carry upstream proxy connections.
mod network;
mod stack;
pub use stack::Buffers as StackBuffers;
pub mod warp;
pub mod wireguard;
