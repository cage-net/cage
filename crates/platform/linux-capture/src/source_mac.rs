use crate::metadata::{age, flow_key, interface_index};
use flow::{MacAddress, Transport};
use libbpf_rs::{MapCore, MapFlags, MapHandle, ObjectBuilder, libbpf_sys};
use std::{
    collections::HashSet,
    io,
    net::{SocketAddr, UdpSocket},
    os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd},
};

const OBJECT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/source_mac.bpf.o"));

/// Observes LAN ingress only. TCX links are detached when the last reference closes its file descriptors.
pub struct SourceMacCapture {
    _links: Vec<OwnedFd>,
    map: MapHandle,
}

impl SourceMacCapture {
    pub fn attach(interfaces: &[String]) -> Result<Self, String> {
        let socket = UdpSocket::bind("127.0.0.1:0").map_err(|error| error.to_string())?;
        let indices = interfaces
            .iter()
            .map(|name| {
                let index = interface_index(name)?;
                verify_ethernet(&socket, name)?;
                Ok(index)
            })
            .collect::<Result<HashSet<_>, String>>()?;
        let object = ObjectBuilder::default()
            .open_memory(OBJECT)
            .and_then(|open| open.load())
            .map_err(|error| format!("failed to load source MAC capture program: {error}"))?;
        let map = object
            .maps()
            .find(|map| map.name() == "source_macs")
            .ok_or("missing source_macs map")?;
        let map = MapHandle::try_from(&map).map_err(|error| error.to_string())?;
        let program = object
            .progs()
            .find(|program| program.name() == "observe_source_mac")
            .ok_or("missing observe_source_mac program")?;
        let mut links = Vec::with_capacity(indices.len());
        for index in indices {
            // SAFETY: program FD is valid, target is the interface index for TCX ingress, and NULL selects default options.
            let fd = unsafe {
                libbpf_sys::bpf_link_create(
                    program.as_fd().as_raw_fd(),
                    index as i32,
                    libbpf_sys::BPF_TCX_INGRESS,
                    std::ptr::null(),
                )
            };
            if fd < 0 {
                return Err(format!(
                    "failed to enable source MAC capture on interface {index} (requires TCX): {}",
                    io::Error::from_raw_os_error(-fd),
                ));
            }
            // SAFETY: bpf_link_create returns a new exclusively owned file descriptor.
            links.push(unsafe { OwnedFd::from_raw_fd(fd) });
        }
        Ok(Self { _links: links, map })
    }

    pub fn lookup(
        &self,
        source: SocketAddr,
        destination: SocketAddr,
        transport: Transport,
    ) -> Option<MacAddress> {
        let key = flow_key(source, destination, transport)?;
        let record = self.map.lookup(&key, MapFlags::ANY).ok()??;
        let stamp = u64::from_ne_bytes(record.get(..8)?.try_into().ok()?);
        if *record.get(18)? != 0 || age(stamp)? > 30_000_000_000 {
            return None;
        }
        MacAddress::from_source(record.get(12..18)?.try_into().ok()?)
    }
}

fn verify_ethernet(socket: &UdpSocket, name: &str) -> Result<(), String> {
    // SAFETY: all-zeroes is a valid initial state for ifreq.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (slot, byte) in request.ifr_name.iter_mut().zip(name.bytes()) {
        *slot = byte as libc::c_char;
    }
    // SAFETY: request matches the struct expected by SIOCGIFHWADDR; the kernel fills in the hardware type.
    if unsafe { libc::ioctl(socket.as_raw_fd(), libc::SIOCGIFHWADDR, &mut request) } != 0 {
        return Err(format!(
            "failed to query hardware type of interface '{name}': {}",
            io::Error::last_os_error()
        ));
    }
    // SAFETY: the ioctl above succeeded and populated ifru_hwaddr.
    if unsafe { request.ifr_ifru.ifru_hwaddr.sa_family } != libc::ARPHRD_ETHER {
        return Err(format!("source MAC capture requires an Ethernet interface: '{name}'"));
    }
    Ok(())
}
