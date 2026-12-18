//! SOCKS5 share URI encoding (`socks://`, `socks5://`), compatible with both Shadowrocket Base64 and plaintext formats.
use outbound::Target;
use outbound::uri::format_base64_host_port_uri;

pub fn to_uri(server: &Target, name: &str) -> String {
    format_base64_host_port_uri("socks", server, name)
}
