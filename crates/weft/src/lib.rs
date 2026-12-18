//! Weft: Cage's custom userspace network stack.
//!
//! TCP sequence numbers, buffering, reassembly, and loss recovery are all implemented in this crate, along with packet encoding and decoding.
//! The protocol core takes timestamps from the caller rather than reading the system clock, enabling deterministic link-level testing.

mod cubic;
pub mod icmp;
pub mod ip;
pub mod packet;
pub mod packet_pool;
mod prr;
mod rack;
pub mod receive;
pub mod runtime;
pub mod send;
pub mod sequence;
pub mod table;
pub mod tcp;
pub mod udp;
mod udp_path;
mod wire;
