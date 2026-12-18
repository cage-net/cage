//! VLESS share URI encoding (`vless://`).
use crate::Config;
use outbound::uri::{format_host, format_uri, format_uuid};
use transport::uri::{push_tls_query, push_transport_query};

pub fn to_uri(config: &Config, name: &str) -> Result<String, String> {
    let mut query = Vec::new();
    push_tls_query(&mut query, config.tls.as_ref(), true)?;
    push_transport_query(&mut query, &config.transport);
    query.push(("encryption", "none".into()));
    if let Some(flow) = &config.flow
        && !flow.is_empty()
    {
        query.push(("flow", flow.clone()));
    }
    let address = format!(
        "{}:{}",
        format_host(&config.server.host),
        config.server.port
    );
    Ok(format_uri(
        "vless",
        Some(&format_uuid(config.uuid)),
        &address,
        &query,
        Some(name),
    ))
}
