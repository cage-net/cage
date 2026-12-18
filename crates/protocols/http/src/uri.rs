//! HTTP proxy share URI encoding (`http://`), compatible with Shadowrocket Base64 and plaintext formats.
use outbound::Target;
use outbound::uri::format_base64_host_port_uri;

pub fn to_uri(server: &Target, name: &str) -> String {
    format_base64_host_port_uri("http", server, name)
}
