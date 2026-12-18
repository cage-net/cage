//! Trojan share URI encoding (`trojan://`).
use crate::Config;
use outbound::uri::{format_host, format_uri, percent_encode_component};
use transport::uri::{push_tls_query, push_transport_query};

pub fn to_uri(config: &Config, name: &str) -> Result<String, String> {
    if config.password.is_empty() {
        return Err("Trojan password cannot be empty".into());
    }
    let mut query = Vec::new();
    push_tls_query(&mut query, Some(&config.tls), true)?;
    push_transport_query(&mut query, &config.transport);
    let address = format!(
        "{}:{}",
        format_host(&config.server.host),
        config.server.port
    );
    let auth = percent_encode_component(&config.password);
    Ok(format_uri(
        "trojan",
        Some(&auth),
        &address,
        &query,
        Some(name),
    ))
}
