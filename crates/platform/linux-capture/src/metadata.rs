use flow::{ApplicationIdentity, FlowDescriptor, InterfaceType, MacAddress, NetworkContext, Transport};
use libbpf_rs::{MapCore, MapFlags, MapHandle};
use std::{
    collections::HashMap,
    ffi::{CStr, CString},
    net::{IpAddr, SocketAddr},
    sync::Mutex,
};

#[derive(Clone)]
pub(crate) struct Interface {
    pub index: u32,
    pub name: String,
    pub kind: Option<InterfaceType>,
}

pub(crate) fn interfaces() -> Result<Vec<Interface>, String> {
    let args = ["-j", "-d", "link", "show"].map(String::from);
    let json = crate::routing::command("ip", &args, None)?;
    let links: Vec<serde_json::Value> =
        serde_json::from_str(&json).map_err(|error| error.to_string())?;
    Ok(links
        .into_iter()
        .filter_map(|link| {
            let index = link["ifindex"].as_u64()? as u32;
            let name = link["ifname"].as_str()?.to_owned();
            let sysfs = std::path::PathBuf::from("/sys/class/net").join(&name);
            let same_device = std::fs::read_to_string(sysfs.join("ifindex"))
                .ok()
                .and_then(|value| value.trim().parse::<u32>().ok())
                == Some(index);
            let kind =
                if link["link_type"] == "loopback" || link["linkinfo"]["info_kind"].is_string() {
                    Some(InterfaceType::Virtual)
                } else if same_device && sysfs.join("wireless").exists() {
                    Some(InterfaceType::Wifi)
                } else if link["link_type"] == "ether" {
                    Some(InterfaceType::Wired)
                } else {
                    None
                };
            Some(Interface { index, name, kind })
        })
        .collect())
}

/// Map is created by the guard daemon; the proxy opens an independent FD and looks up flows by original addresses.
pub struct Metadata {
    map: MapHandle,
    interfaces: Mutex<HashMap<u32, Interface>>,
}

impl Metadata {
    pub(crate) fn from_map_id(id: u32) -> Result<Self, String> {
        let map = MapHandle::from_map_id(id)
            .map_err(|error| format!("failed to open flows metadata map: {error}"))?;
        if map.key_size() != 44 || map.value_size() != 56 || map.name() != "flows" {
            return Err("invalid flows metadata map layout".into());
        }
        Ok(Self {
            map,
            interfaces: Mutex::new(
                interfaces()?
                    .into_iter()
                    .map(|interface| (interface.index, interface))
                    .collect(),
            ),
        })
    }

    /// Keep fields unknown on lookup failure instead of inferring from the proxy process or loopback interface.
    pub fn enrich(&self, descriptor: &mut FlowDescriptor) -> Option<u32> {
        let source = descriptor.source.as_ref()?;
        let source = SocketAddr::new(source.host.parse().ok()?, source.port);
        let destination = SocketAddr::new(
            descriptor.destination.host.parse().ok()?,
            descriptor.destination.port,
        );
        let value = self
            .map
            .lookup(
                &flow_key(source, destination, descriptor.transport)?,
                MapFlags::ANY,
            )
            .ok()??;
        let updated = u64::from_ne_bytes(value[32..40].try_into().ok()?);
        if age(updated)? > 30_000_000_000 {
            return None;
        }
        descriptor.source_mac = MacAddress::from_source(value[48..54].try_into().ok()?);
        let pid = u32::from_ne_bytes(value[24..28].try_into().ok()?);
        let cookie = u64::from_ne_bytes(value[..8].try_into().ok()?);
        let uid = u32::from_ne_bytes(value[28..32].try_into().ok()?);
        let start = u64::from_ne_bytes(value[8..16].try_into().ok()?);
        let index = u32::from_ne_bytes(value[40..44].try_into().ok()?);
        let bound = u32::from_ne_bytes(value[44..48].try_into().ok()?);
        if cookie != 0 {
            descriptor.application = Some(ApplicationIdentity {
                bundle_id: None,
                signing_id: None,
                pid: (pid != 0).then_some(pid),
                uid: Some(uid),
                executable: (pid != 0).then(|| executable(pid, start)).flatten(),
                ancestors: Vec::new(),
                owner_bundle_id: None,
            });
        }
        let mut name = [0 as libc::c_char; libc::IFNAMSIZ];
        // SAFETY: name has sufficient capacity for if_indextoname output.
        if index == 0 || unsafe { libc::if_indextoname(index, name.as_mut_ptr()) }.is_null() {
            return None;
        }
        // SAFETY: if_indextoname writes a NUL-terminated string on success.
        let name = unsafe { CStr::from_ptr(name.as_ptr()) }
            .to_string_lossy()
            .into_owned();
        let mut cache = self.interfaces.lock().ok()?;
        if cache
            .get(&index)
            .is_none_or(|interface| interface.name != name)
        {
            *cache = interfaces()
                .ok()?
                .into_iter()
                .map(|interface| (interface.index, interface))
                .collect();
        }
        descriptor.network = NetworkContext {
            interface: Some(name),
            interface_type: cache.get(&index).and_then(|interface| interface.kind),
            service: None,
            is_bound: if cookie != 0 { Some(bound != 0) } else { None },
        };
        Some(index)
    }
}

pub(crate) fn age(updated: u64) -> Option<u64> {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: now is a valid output buffer; CLOCK_MONOTONIC matches bpf_ktime_get_ns.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) } != 0 {
        return None;
    }
    let now = now.tv_sec as u64 * 1_000_000_000 + now.tv_nsec as u64;
    now.checked_sub(updated)
}

pub(crate) fn flow_key(source: SocketAddr, destination: SocketAddr, transport: Transport) -> Option<[u8; 44]> {
    if source.is_ipv4() != destination.is_ipv4() {
        return None;
    }
    let mut bytes = [0; 44];
    bytes[..4].copy_from_slice(&(if source.is_ipv4() { 4u32 } else { 6u32 }).to_ne_bytes());
    bytes[4..8].copy_from_slice(
        &(if transport == Transport::Tcp {
            6u32
        } else {
            17u32
        })
        .to_ne_bytes(),
    );
    for (address, ip) in bytes[8..40].chunks_exact_mut(16).zip([source.ip(), destination.ip()]) {
        match ip {
            IpAddr::V4(ip) => address[..4].copy_from_slice(&ip.octets()),
            IpAddr::V6(ip) => address.copy_from_slice(&ip.octets()),
        }
    }
    bytes[40..42].copy_from_slice(&source.port().to_be_bytes());
    bytes[42..].copy_from_slice(&destination.port().to_be_bytes());
    Some(bytes)
}

fn executable(pid: u32, started: u64) -> Option<String> {
    // A mismatched start time means the PID was reused; do not attribute the new process's executable.
    let ticks = process_start_ticks(pid)?;
    // SAFETY: sysconf takes no pointers.
    let frequency = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if frequency <= 0
        || (u128::from(started) * frequency as u128 / 1_000_000_000) != u128::from(ticks)
    {
        return None;
    }
    let path = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?;
    // Re-check start time to guard against PID reuse between stat and read_link.
    if process_start_ticks(pid)? != ticks {
        return None;
    }
    path.into_os_string().into_string().ok()
}

fn process_start_ticks(pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    stat.rsplit_once(") ")?
        .1
        .split_whitespace()
        .nth(19)?
        .parse()
        .ok()
}

pub(crate) fn interface_index(name: &str) -> Result<u32, String> {
    let name = CString::new(name).map_err(|error| error.to_string())?;
    // SAFETY: name is a valid NUL-terminated C string.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if index == 0 {
        Err("interface does not exist".into())
    } else {
        Ok(index)
    }
}
