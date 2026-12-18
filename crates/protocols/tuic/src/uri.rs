//! TUIC v5 share URI encoding (`tuic://`).
use crate::{Config, Congestion, UdpMode};
use outbound::uri::{QuicUriParts, encode_alpn, format_quic_uri};

fn congestion_name(value: Congestion) -> &'static str {
    match value {
        Congestion::Cubic => "cubic",
        Congestion::Bbr => "bbr",
        Congestion::BbrQuiche => "bbr_quiche",
        Congestion::Bbr2 => "bbr2",
        Congestion::NewReno => "new_reno",
        Congestion::Taut => "taut",
    }
}

pub fn to_uri(config: &Config, name: &str) -> Result<String, String> {
    if config.password.is_empty() {
        return Err("TUIC password cannot be empty".into());
    }
    let alpn = encode_alpn(&config.alpn)?;
    let parts = QuicUriParts {
        server: config.server.clone(),
        uuid: config.uuid,
        password: config.password.clone(),
        server_name: config.server_name.clone(),
        skip_cert_verify: config.skip_cert_verify,
        client_fingerprint: config.client_fingerprint.clone(),
        quic_version: config.quic_version,
        congestion: congestion_name(config.congestion),
        udp_mode: match config.udp_mode {
            UdpMode::Native => "native",
            UdpMode::Quic => "quic",
        },
        zero_rtt: config.zero_rtt,
    };
    Ok(format_quic_uri(
        "tuic",
        &parts,
        &[],
        (!alpn.is_empty()).then_some(alpn.as_str()),
        name,
    ))
}
