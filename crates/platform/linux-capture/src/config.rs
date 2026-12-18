use config_model::{ApplicationFilter, ApplicationFilterMode, BackendKind};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, net::SocketAddr};

/// Linux capture scope independent of proxy rules. Does not modify networking unless explicitly enabled.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Config {
    pub inbound: String,
    #[serde(default)]
    pub local: bool,
    #[serde(default)]
    pub interfaces: Vec<String>,
    pub destinations: Vec<IpNet>,
    #[serde(default)]
    pub ports: Vec<u16>,
    /// System resolvers and similar services bypass local capture via dedicated UIDs.
    #[serde(default)]
    pub bypass_uids: Vec<u32>,
    #[serde(default = "cgroup_path")]
    pub cgroup_path: std::path::PathBuf,
    #[serde(default = "capture_mark")]
    pub capture_mark: u32,
    #[serde(default = "route_table")]
    pub route_table: u32,
    #[serde(default = "rule_priority")]
    pub rule_priority: u32,
    #[serde(default = "tc_priority")]
    pub tc_priority: u32,
}

#[cfg(test)]
mod bypass_tests {
    use super::*;

    #[test]
    fn bypass_prefixes_round_trip_to_guard_and_kernel_abi() {
        let config: Config = serde_json::from_value(serde_json::json!({
            "inbound": "transparent", "local": true, "destinations": ["0.0.0.0/0", "::/0"],
            "cgroupPath": std::env::temp_dir()
        }))
        .unwrap();
        let mut resolved = config
            .resolve(
                &[
                    "127.0.0.1:12345".parse().unwrap(),
                    "[::1]:12345".parse().unwrap(),
                ],
                255,
            )
            .unwrap();
        resolved.bypass_cidr = vec![
            "192.168.1.99/24".parse().unwrap(),
            "fc00::/7".parse().unwrap(),
        ];
        let restored: ResolvedConfig =
            serde_json::from_str(&serde_json::to_string(&resolved).unwrap()).unwrap();
        let bytes = restored.kernel_bytes(true, 1, 1);
        assert_eq!(bytes.len(), 10376);
        assert_eq!(&bytes[640..644], &2u32.to_ne_bytes());
        assert_eq!(&bytes[644..648], &[192, 168, 1, 0]);
        assert_eq!(&bytes[660..664], &24u32.to_ne_bytes());
        assert_eq!(&bytes[664..668], &4u32.to_ne_bytes());
        assert_eq!(
            &bytes[668..684],
            &"fc00::".parse::<std::net::Ipv6Addr>().unwrap().octets()
        );
        assert_eq!(&bytes[684..688], &7u32.to_ne_bytes());
        assert_eq!(&bytes[688..692], &6u32.to_ne_bytes());
        resolved.bypass_cidr = vec!["10.0.0.0/8".parse().unwrap(); 65];
        assert!(resolved.validate().is_err());
    }

    #[test]
    fn bypass_ports_round_trip_and_kernel_bitmap() {
        let settings: Config = serde_json::from_value(serde_json::json!({
            "inbound":"transparent", "local":true, "destinations":["0.0.0.0/0"]
        }))
        .unwrap();
        let mut resolved = settings
            .resolve(&["127.0.0.1:12345".parse().unwrap()], 255)
            .unwrap();
        resolved.bypass_ports = vec![1, 53, 443, 65535, 443];
        let restored: ResolvedConfig =
            serde_json::from_value(serde_json::to_value(&resolved).unwrap()).unwrap();
        let bytes = restored.kernel_bytes(true, 1, 1);
        for port in 0usize..65536 {
            assert_eq!(
                bytes[2184 + port / 8] & (1 << (port % 8)) != 0,
                [1, 53, 443, 65535].contains(&port)
            );
        }
        resolved.bypass_ports.push(0);
        assert!(resolved.validate().is_err());
    }

    #[test]
    fn application_filter_round_trip_and_kernel_mode() {
        let settings: Config = serde_json::from_value(serde_json::json!({
            "inbound":"transparent", "local":true, "destinations":["0.0.0.0/0"]
        }))
        .unwrap();
        let mut resolved = settings
            .resolve(&["127.0.0.1:12345".parse().unwrap()], 255)
            .unwrap();
        for (mode, value) in [("all", 0u32), ("include", 1), ("exclude", 2)] {
            resolved.application_filter = serde_json::from_value(serde_json::json!({
                "mode":mode, "processNames":["long-executable-name", "café"]
            }))
            .unwrap();
            resolved.validate().unwrap();
            let restored: ResolvedConfig =
                serde_json::from_str(&serde_json::to_string(&resolved).unwrap()).unwrap();
            assert_eq!(restored.application_filter, resolved.application_filter);
            assert_eq!(
                &restored.kernel_bytes(true, 1, 1)[2180..2184],
                &value.to_ne_bytes()
            );
        }
        resolved.application_filter.exclude = vec!["€".repeat(86)];
        assert!(resolved.validate().unwrap_err().contains("UTF-8"));
    }
}

fn capture_mark() -> u32 {
    1
}
fn route_table() -> u32 {
    100
}
fn rule_priority() -> u32 {
    100
}
fn tc_priority() -> u32 {
    100
}
fn cgroup_path() -> std::path::PathBuf {
    "/sys/fs/cgroup".into()
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResolvedConfig {
    #[serde(default)]
    pub application_filter: ApplicationFilter,
    #[serde(default)]
    pub bypass_cidr: Vec<IpNet>,
    #[serde(default)]
    pub bypass_ports: Vec<u16>,
    pub settings: Config,
    pub ipv4: Option<SocketAddr>,
    pub ipv6: Option<SocketAddr>,
    pub bypass_mark: u32,
}

impl Config {
    /// The CLI passes the resolved listen addresses of the target inbound to the manager without depending on the shared rule engine.
    pub fn resolve(
        &self,
        addresses: &[SocketAddr],
        bypass_mark: u32,
    ) -> Result<ResolvedConfig, String> {
        let mut resolved = ResolvedConfig {
            application_filter: ApplicationFilter::default(),
            bypass_cidr: Vec::new(),
            bypass_ports: Vec::new(),
            settings: self.clone(),
            ipv4: None,
            ipv6: None,
            bypass_mark,
        };
        for address in addresses {
            let slot = if address.is_ipv4() {
                &mut resolved.ipv4
            } else {
                &mut resolved.ipv6
            };
            if slot.replace(*address).is_some() {
                return Err("eBPF inbound supports at most one listen address per address family".into());
            }
        }
        resolved.validate()?;
        Ok(resolved)
    }
}

impl ResolvedConfig {
    pub fn validate(&self) -> Result<(), String> {
        self.application_filter.validate()?;
        if self.bypass_ports.contains(&0) {
            return Err("bypass port must be an integer between 1 and 65535".into());
        }
        self.application_filter.validate_backend(BackendKind::Linux)?;
        if self.bypass_cidr.len() > 64 {
            return Err("Linux native bypass supports at most 64 CIDRs".into());
        }
        let config = &self.settings;
        if config.inbound.is_empty() || (!config.local && config.interfaces.is_empty()) {
            return Err("configure an eBPF inbound and capture scope".into());
        }
        if config.destinations.is_empty()
            || config.destinations.len() > 16
            || config.ports.len() > 32
            || config.bypass_uids.len() > 32
        {
            return Err("eBPF capture requires 1 to 16 destination CIDRs, and at most 32 ports and 32 bypass UIDs".into());
        }
        if config.capture_mark == 0
            || config.capture_mark >= 0x80000000
            || self.bypass_mark == 0
            || config.capture_mark == self.bypass_mark
            || (config.capture_mark | 0x80000000) == self.bypass_mark
        {
            return Err(
                "capture mark must be between 1 and 2147483647; bypass mark must be non-zero and differ from capture and fragment marks".into(),
            );
        }
        if config.route_table == 0
            || (253..=255).contains(&config.route_table)
            || !(1..32766).contains(&config.rule_priority)
            || !(1..=65535).contains(&config.tc_priority)
        {
            return Err("invalid route table or rule priority".into());
        }
        let mut names = HashSet::new();
        for name in &config.interfaces {
            if name == "lo"
                || name.is_empty()
                || name.len() >= libc::IFNAMSIZ
                || name
                    .bytes()
                    .any(|byte| byte == 0 || byte.is_ascii_whitespace() || byte == b'/')
                || !names.insert(name)
            {
                return Err("invalid or duplicate capture interface name; lo is managed by the local capture option".into());
            }
        }
        if config.ports.contains(&0) {
            return Err("capture port cannot be zero".into());
        }
        if config.local && !config.cgroup_path.is_absolute() {
            return Err("application capture cgroup path must be absolute".into());
        }
        for (address, ipv6) in [(self.ipv4, false), (self.ipv6, true)] {
            if let Some(address) = address
                && (address.port() == 0 || address.is_ipv6() != ipv6)
            {
                return Err("invalid transparent listen address".into());
            }
        }
        for prefix in &config.destinations {
            if (prefix.addr().is_ipv4() && self.ipv4.is_none())
                || (prefix.addr().is_ipv6() && self.ipv6.is_none())
            {
                return Err("destination CIDR is missing a transparent listener for its address family".into());
            }
        }
        Ok(())
    }

    /// Matches shared.h; encodes fields explicitly instead of relying on Rust struct padding.
    pub(crate) fn kernel_bytes(
        &self,
        enabled: bool,
        netns_cookie: u64,
        lo_ifindex: u32,
    ) -> Vec<u8> {
        let config = &self.settings;
        let mut bytes = Vec::with_capacity(10376);
        let listen4 = self.ipv4.map(|address| {
            if address.ip().is_unspecified() {
                "127.0.0.1".parse().unwrap()
            } else {
                address.ip()
            }
        });
        for value in [
            u32::from(enabled),
            config.capture_mark,
            self.bypass_mark,
            config.destinations.len() as u32,
            config.ports.len() as u32,
        ] {
            bytes.extend_from_slice(&value.to_ne_bytes());
        }
        bytes.extend_from_slice(&match listen4 {
            Some(std::net::IpAddr::V4(ip)) => ip.octets(),
            _ => [0; 4],
        });
        bytes.extend_from_slice(&match self.ipv6.map(|address| address.ip()) {
            Some(std::net::IpAddr::V6(ip)) if ip.is_unspecified() => {
                std::net::Ipv6Addr::LOCALHOST.octets()
            }
            Some(std::net::IpAddr::V6(ip)) => ip.octets(),
            _ => [0; 16],
        });
        for address in [self.ipv4, self.ipv6] {
            bytes.extend_from_slice(&address.map_or(0, |address| address.port()).to_be_bytes());
        }
        for index in 0..32 {
            bytes.extend_from_slice(&config.ports.get(index).copied().unwrap_or(0).to_be_bytes());
        }
        for index in 0..16 {
            let mut address = [0u8; 16];
            let (bits, family) = match config.destinations.get(index) {
                Some(IpNet::V4(net)) => {
                    address[..4].copy_from_slice(&net.network().octets());
                    (u32::from(net.prefix_len()), 4u32)
                }
                Some(IpNet::V6(net)) => {
                    address.copy_from_slice(&net.network().octets());
                    (u32::from(net.prefix_len()), 6u32)
                }
                None => (0, 0),
            };
            bytes.extend_from_slice(&address);
            bytes.extend_from_slice(&bits.to_ne_bytes());
            bytes.extend_from_slice(&family.to_ne_bytes());
        }
        bytes.extend_from_slice(&0u32.to_ne_bytes());
        bytes.extend_from_slice(&netns_cookie.to_ne_bytes());
        bytes.extend_from_slice(&lo_ifindex.to_ne_bytes());
        bytes.extend_from_slice(&(config.bypass_uids.len() as u32).to_ne_bytes());
        for index in 0..32 {
            bytes.extend_from_slice(
                &config
                    .bypass_uids
                    .get(index)
                    .copied()
                    .unwrap_or(0)
                    .to_ne_bytes(),
            );
        }
        bytes.extend_from_slice(&(self.bypass_cidr.len() as u32).to_ne_bytes());
        for index in 0..64 {
            let mut address = [0u8; 16];
            let (bits, family) = match self.bypass_cidr.get(index) {
                Some(IpNet::V4(net)) => {
                    address[..4].copy_from_slice(&net.network().octets());
                    (u32::from(net.prefix_len()), 4u32)
                }
                Some(IpNet::V6(net)) => {
                    address.copy_from_slice(&net.network().octets());
                    (u32::from(net.prefix_len()), 6u32)
                }
                None => (0, 0),
            };
            bytes.extend_from_slice(&address);
            bytes.extend_from_slice(&bits.to_ne_bytes());
            bytes.extend_from_slice(&family.to_ne_bytes());
        }
        let mode: u32 = match self.application_filter.mode {
            ApplicationFilterMode::All => 0,
            ApplicationFilterMode::Include => 1,
            ApplicationFilterMode::Exclude => 2,
        };
        bytes.extend_from_slice(&mode.to_ne_bytes());
        let mut ports = [0u8; 8192];
        for &port in &self.bypass_ports {
            ports[usize::from(port) / 8] |= 1 << (port % 8);
        }
        bytes.extend_from_slice(&ports);
        bytes
    }
}
