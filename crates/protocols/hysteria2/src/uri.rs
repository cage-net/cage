//! Hysteria2 share URI encoding (`hysteria2://`, `hy2://`).
use crate::{Config, DEFAULT_HOP_INTERVAL, Hop, MIN_HOP_INTERVAL, parse_ports};
use outbound::uri::{format_host, format_uri, percent_encode_component};
use outbound::{QuicTransmit, QuicWindows, Target};
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UriConfig {
    pub server: String,
    pub port: String,
    pub hop_interval: Option<u64>,
    pub password: String,
    pub server_name: Option<String>,
    pub skip_cert_verify: bool,
    pub client_fingerprint: Option<String>,
    pub quic_version: Option<outbound::QuicVersion>,
    pub obfs_password: Option<String>,
}

impl UriConfig {
    pub fn from_config(config: &Config) -> Self {
        let (port, hop_interval) = match &config.hop {
            Some(hop) => (
                compact_ports(&hop.ports),
                (hop.interval != DEFAULT_HOP_INTERVAL).then(|| hop.interval.as_secs()),
            ),
            None => (config.server.port.to_string(), None),
        };
        Self {
            server: config.server.host.clone(),
            port,
            hop_interval,
            password: config.password.clone(),
            server_name: config.server_name.clone(),
            skip_cert_verify: config.skip_cert_verify,
            client_fingerprint: config.client_fingerprint.clone(),
            quic_version: config.quic_version,
            obfs_password: config.obfs_password.clone(),
        }
    }

    pub fn to_config(
        &self,
        windows: QuicWindows,
        transmit: QuicTransmit,
    ) -> Result<Config, String> {
        let ports = parse_ports(&self.port)?;
        let target = Target {
            host: self.server.clone(),
            port: ports[0],
        };
        let interval = self
            .hop_interval
            .map(Duration::from_secs)
            .unwrap_or(DEFAULT_HOP_INTERVAL);
        if interval < MIN_HOP_INTERVAL {
            return Err("Hop interval must be at least 5 seconds".into());
        }
        let config = Config {
            server: target,
            password: self.password.clone(),
            server_name: self.server_name.clone(),
            verify_name: None,
            skip_cert_verify: self.skip_cert_verify,
            client_fingerprint: self.client_fingerprint.clone(),
            quic_version: self.quic_version,
            ech: None,
            obfs_password: self.obfs_password.clone(),
            windows,
            transmit,
            hop: (ports.len() > 1).then_some(Hop { ports, interval }),
        };
        config.validate()?;
        Ok(config)
    }
}

fn compact_ports(ports: &[u16]) -> String {
    if ports.is_empty() {
        return String::new();
    }
    let mut out = Vec::new();
    let mut start = ports[0];
    let mut end = ports[0];
    for &port in &ports[1..] {
        if port == end + 1 {
            end = port;
        } else {
            out.push(if start == end {
                start.to_string()
            } else {
                format!("{start}-{end}")
            });
            start = port;
            end = port;
        }
    }
    out.push(if start == end {
        start.to_string()
    } else {
        format!("{start}-{end}")
    });
    out.join(",")
}

pub fn to_uri(config: &UriConfig, name: &str) -> Result<String, String> {
    config.to_config(QuicWindows::default(), QuicTransmit::default())?;
    let mut query = Vec::new();
    if let Some(sni) = &config.server_name
        && !sni.is_empty()
    {
        query.push(("sni", sni.clone()));
    }
    query.push((
        "insecure",
        if config.skip_cert_verify { "1" } else { "0" }.into(),
    ));
    if let Some(version) = config.quic_version {
        query.push(("quic_version", version.name().into()));
    }
    if let Some(profile) = &config.client_fingerprint {
        query.push(("fp", profile.clone()));
    }
    if let Some(obfs) = &config.obfs_password
        && !obfs.is_empty()
    {
        query.push(("obfs", "salamander".into()));
        query.push(("obfs-password", obfs.clone()));
    }
    if let Some(interval) = config.hop_interval {
        query.push(("hop_interval", interval.to_string()));
    }
    let auth = percent_encode_component(&config.password);
    let address = format!("{}:{}", format_host(&config.server), config.port);
    Ok(format_uri(
        "hysteria2",
        Some(&auth),
        &address,
        &query,
        Some(name),
    ))
}
