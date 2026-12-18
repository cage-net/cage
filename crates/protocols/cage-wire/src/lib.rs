//! Cage Wire v1: sequential authenticated carriers over TCP and TLS 1.3.

pub mod carrier;
pub mod client;
mod early;
pub mod flow;
mod flow_trailer;
pub mod server;
#[cfg(test)]
mod tests;
mod udp;
pub mod wire;

pub use client::Client;
pub use wire::EXPORTER_LABEL;
// Shared local default. The peer grants individual idle slots, never a negotiated pool size.
const DEFAULT_IDLE_PER_USER: usize = 16;
pub const RELAY_BUFFER: usize = 64 * 1024;

pub use cage_proto::credentials::{encode_psk, parse_psk};

pub fn validate_service_id(service_id: &str) -> Result<(), String> {
    cage_proto::credentials::validate_service_id(service_id).map_err(str::to_owned)
}

#[cfg(target_os = "linux")]
pub fn can_offload(stream: &dyn outbound::Stream) -> bool {
    client::offload_state(stream)
        .or_else(|| server::offload_state(stream))
        .is_some()
}
#[cfg(target_os = "linux")]
pub fn ready_to_offload(stream: &dyn outbound::Stream) -> bool {
    client::offload_state(stream)
        .or_else(|| server::offload_state(stream))
        .is_some_and(|(_, ready, _)| ready)
}
#[cfg(target_os = "linux")]
pub async fn offload(stream: &mut outbound::BoxStream) -> std::io::Result<()> {
    let is_client = client::offload_state(&**stream);
    let Some((pipe, true, lowat)) = is_client.or_else(|| server::offload_state(&**stream)) else {
        return Ok(());
    };
    let wrapped = std::mem::replace(stream, Box::new(tokio::io::empty()));
    let raw = if is_client.is_some() {
        client::take_raw(wrapped)?
    } else {
        server::take_raw(wrapped)?
    };
    let (mut raw, prefix) = outbound::take_read_prefix(raw);
    transport::ktls::offload_with_tcp_lowat(&mut raw, pipe, lowat).await?;
    *stream = transport::ktls::with_read_prefix(raw, prefix);
    Ok(())
}
