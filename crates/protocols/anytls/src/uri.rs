use crate::Config;
use outbound::uri::{format_host, format_uri, percent_encode_component};
use transport::uri::push_tls_query;

pub fn to_uri(config: &Config, name: &str) -> Result<String, String> {
    if config.password.is_empty() {
        return Err("AnyTLS password cannot be empty".into());
    }
    let mut query = Vec::new();
    push_tls_query(&mut query, Some(&config.tls), false)?;
    if let Some((key, _)) = query.iter_mut().find(|(key, _)| *key == "allowInsecure") {
        *key = "insecure";
    }
    let address = format!(
        "{}:{}",
        format_host(&config.server.host),
        config.server.port
    );
    let auth = percent_encode_component(&config.password);
    Ok(format_uri(
        "anytls",
        Some(&auth),
        &address,
        &query,
        Some(name),
    ))
}
