//! Core network observation primitives. Provides connection facts, timing, and quality metrics without depending on outbound protocols, session management, or storage.
mod identity;
pub use identity::QualityIdentity;
pub mod bandwidth;
pub mod link;
mod observer;
pub mod quality;
pub mod timing;
pub use observer::{Batch, Cursor, Observer, Snapshot, Subscription};
