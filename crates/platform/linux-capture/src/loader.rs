use crate::config::ResolvedConfig;
use libbpf_rs::{
    Link, MapCore, MapFlags, Object, ObjectBuilder, Program, ProgramType, TC_EGRESS, TC_INGRESS,
    TcHook, libbpf_sys::BPF_FUNC_get_netns_cookie,
};
use std::{
    collections::HashSet,
    fs::File,
    net::{IpAddr, UdpSocket},
    os::fd::{AsFd, AsRawFd},
};

const HELPER_OBJECT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/intercept.bpf.o"));
const COMPAT_OBJECT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/intercept-compat.bpf.o"));

fn application_key(name: &str) -> [u8; 256] {
    let mut key = [0u8; 256];
    key[..name.len()].copy_from_slice(name.as_bytes());
    key
}

pub(crate) struct Loader {
    object: Object,
    hooks: Vec<(TcHook, u32, u32, libbpf_rs::TcAttachPoint)>,
    config: ResolvedConfig,
    links: Vec<Link>,
    egress: HashSet<u32>,
    local_addresses: HashSet<[u8; 20]>,
    netns_cookie: u64,
    lo_ifindex: u32,
    enabled: bool,
}

impl Loader {
    pub(crate) fn start(config: &ResolvedConfig) -> Result<Self, String> {
        // Select by actual helper support to cover distro backports; do not treat probe errors as unsupported.
        // Gateway mode does not load local programs and avoids probing or relying on compat socket BTF fields.
        let use_helper = !config.settings.local
            || ProgramType::CgroupSkb
                .is_helper_supported(BPF_FUNC_get_netns_cookie)
                .map_err(|error| format!("failed to probe network capture capabilities: {error}"))?;
        let (bytes, capture_program) = if use_helper {
            (HELPER_OBJECT, "capture_local")
        } else {
            (COMPAT_OBJECT, "capture_compat")
        };
        let mut open = ObjectBuilder::default()
            .open_memory(bytes)
            .map_err(|error| format!("failed to open eBPF object: {error}"))?;
        if !config.settings.local {
            for mut program in open.progs_mut() {
                if program.name().to_string_lossy().starts_with("identity_")
                    || program.name() == capture_program
                    || program.name() == "redirect_local"
                {
                    program.set_autoload(false);
                }
            }
        }
        let object = open
            .load()
            .map_err(|error| format!("failed to load eBPF object: {error}"))?;
        let socket = UdpSocket::bind("127.0.0.1:0").map_err(|error| error.to_string())?;
        let mut netns_cookie = 0u64;
        let mut length = std::mem::size_of::<u64>() as libc::socklen_t;
        // SAFETY: socket is a valid FD, and both output buffer and length match SO_NETNS_COOKIE.
        if unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_NETNS_COOKIE,
                (&mut netns_cookie as *mut u64).cast(),
                &mut length,
            )
        } != 0
        {
            return Err(format!(
                "failed to query network namespace cookie: {}",
                std::io::Error::last_os_error()
            ));
        }
        let mut loader = Self {
            object,
            hooks: Vec::new(),
            config: config.clone(),
            links: Vec::new(),
            egress: HashSet::new(),
            local_addresses: HashSet::new(),
            netns_cookie,
            lo_ifindex: crate::metadata::interface_index("lo")?,
            enabled: false,
        };
        loader.set_enabled(false)?;
        loader.refresh_local_addresses()?;
        let applications = loader
            .object
            .maps()
            .find(|map| map.name() == "applications")
            .ok_or("missing applications filter map")?;
        for name in config.application_filter.names() {
            applications
                .update(&application_key(name), &1u32.to_ne_bytes(), MapFlags::ANY)
                .map_err(|error| format!("failed to update application filter map: {error}"))?;
        }
        let mut interfaces = config.settings.interfaces.clone();
        if config.settings.local {
            interfaces.push("lo".into());
        }
        for interface in interfaces {
            let index = crate::metadata::interface_index(&interface)
                .map_err(|_| format!("capture interface '{interface}' does not exist"))?;
            loader.attach(index, TC_INGRESS, "intercept")?;
        }
        if config.settings.local {
            loader.refresh_egress()?;
            let cgroup = File::open(&config.settings.cgroup_path)
                .map_err(|error| format!("failed to open application capture cgroup: {error}"))?;
            for program in loader.object.progs_mut() {
                if program.name().to_string_lossy().starts_with("identity_")
                    || program.name() == capture_program
                {
                    let link = program
                        .attach_cgroup(cgroup.as_raw_fd())
                        .map_err(|error| format!("failed to attach application capture cgroup hook: {error}"))?;
                    loader.links.push(link);
                }
            }
        }
        Ok(loader)
    }

    fn attach(
        &mut self,
        index: u32,
        point: libbpf_rs::TcAttachPoint,
        name: &str,
    ) -> Result<(), String> {
        let program = self
            .object
            .progs()
            .find(|program| program.name() == name)
            .ok_or("missing eBPF program")?;
        let mut hook = TcHook::new(program.as_fd());
        let id = Program::id_from_fd(program.as_fd()).map_err(|error| error.to_string())?;
        hook.ifindex(index as i32)
            .attach_point(point)
            .priority(self.config.settings.tc_priority)
            .handle(1)
            .replace(false);
        hook.create()
            .map_err(|error| format!("failed to create TC hook: {error}"))?;
        hook.attach()
            .map_err(|error| format!("failed to attach to interface {index}: {error}"))?;
        self.hooks.push((hook, id, index, point));
        crate::recovery::record_tc(
            index,
            self.config.settings.tc_priority,
            point == TC_EGRESS,
            id,
        )?;
        Ok(())
    }

    pub(crate) fn refresh_egress(&mut self) -> Result<(), String> {
        self.refresh_local_addresses()?;
        if !self.config.settings.local {
            return Ok(());
        }
        let interfaces = crate::metadata::interfaces()?;
        let active: HashSet<_> = interfaces.iter().map(|interface| interface.index).collect();
        let ready = self
            .object
            .maps()
            .find(|map| map.name() == "egress_ready")
            .ok_or("missing egress_ready map")?;
        for index in self.egress.difference(&active) {
            ready
                .delete(&index.to_ne_bytes())
                .map_err(|error| error.to_string())?;
        }
        self.egress.retain(|index| active.contains(index));
        // The kernel frees TC filters when an interface is deleted; do not detach on a reused ifindex.
        self.hooks
            .retain(|(_, _, index, point)| *point != TC_EGRESS || active.contains(index));
        for interface in interfaces {
            if interface.index == self.lo_ifindex {
                continue;
            }
            if self.egress.contains(&interface.index) {
                let (hook, id, _, _) = self
                    .hooks
                    .iter_mut()
                    .find(|(_, _, index, point)| *index == interface.index && *point == TC_EGRESS)
                    .ok_or("invalid egress capture state")?;
                match hook.query() {
                    Ok(current) if current == *id => continue,
                    Ok(_) => return Err(format!("egress capture on interface '{}' was replaced", interface.name)),
                    Err(error) if error.kind() == libbpf_rs::ErrorKind::NotFound => {
                        self.object
                            .maps()
                            .find(|map| map.name() == "egress_ready")
                            .ok_or("missing egress_ready map")?
                            .delete(&interface.index.to_ne_bytes())
                            .map_err(|error| error.to_string())?;
                        self.egress.remove(&interface.index);
                        self.hooks.retain(|(_, _, index, point)| {
                            *index != interface.index || *point != TC_EGRESS
                        });
                    }
                    Err(error) => return Err(format!("failed to verify egress capture ownership: {error}")),
                }
            }
            self.attach(interface.index, TC_EGRESS, "redirect_local")?;
            self.object
                .maps()
                .find(|map| map.name() == "egress_ready")
                .ok_or("missing egress_ready map")?
                .update(
                    &interface.index.to_ne_bytes(),
                    &1u32.to_ne_bytes(),
                    MapFlags::ANY,
                )
                .map_err(|error| error.to_string())?;
            self.egress.insert(interface.index);
        }
        Ok(())
    }

    fn refresh_local_addresses(&mut self) -> Result<(), String> {
        let args = ["-j", "address", "show"].map(String::from);
        let json = crate::routing::command("ip", &args, None)?;
        let interfaces: Vec<serde_json::Value> =
            serde_json::from_str(&json).map_err(|error| error.to_string())?;
        let mut active = HashSet::new();
        for interface in interfaces {
            for address in interface["addr_info"]
                .as_array()
                .ok_or("invalid interface address format")?
            {
                let ip: IpAddr = address["local"]
                    .as_str()
                    .ok_or("missing interface address")?
                    .parse()
                    .map_err(|error| format!("invalid interface address: {error}"))?;
                let mut key = [0u8; 20];
                match ip {
                    IpAddr::V4(ip) => {
                        key[..4].copy_from_slice(&4u32.to_ne_bytes());
                        key[4..8].copy_from_slice(&ip.octets());
                    }
                    IpAddr::V6(ip) => {
                        key[..4].copy_from_slice(&6u32.to_ne_bytes());
                        key[4..].copy_from_slice(&ip.octets());
                    }
                }
                active.insert(key);
            }
        }
        let map = self
            .object
            .maps()
            .find(|map| map.name() == "local_addresses")
            .ok_or("missing local_addresses map")?;
        for key in active.difference(&self.local_addresses) {
            map.update(key, &1u32.to_ne_bytes(), MapFlags::ANY)
                .map_err(|error| format!("failed to add local address: {error}"))?;
        }
        for key in self.local_addresses.difference(&active) {
            map.delete(key)
                .map_err(|error| format!("failed to remove local address: {error}"))?;
        }
        self.local_addresses = active;
        Ok(())
    }

    pub(crate) fn metadata_map_id(&self) -> Result<u32, String> {
        self.object
            .maps()
            .find(|map| map.name() == "flows")
            .ok_or("missing flows metadata map")?
            .info()
            .map(|info| info.info.id)
            .map_err(|error| error.to_string())
    }

    /// Replace bypass CIDRs, bypass ports, and application filter; insert new entries first, update config, then delete old entries.
    pub(crate) fn update_scope(&mut self, config: &ResolvedConfig) -> Result<(), String> {
        let previous: HashSet<String> =
            self.config.application_filter.names().iter().cloned().collect();
        let next: HashSet<String> = config.application_filter.names().iter().cloned().collect();
        for name in next.difference(&previous) {
            self.applications()?
                .update(&application_key(name), &1u32.to_ne_bytes(), MapFlags::ANY)
                .map_err(|error| format!("failed to update application filter map: {error}"))?;
        }
        self.config.application_filter = config.application_filter.clone();
        self.config.bypass_cidr = config.bypass_cidr.clone();
        self.config.bypass_ports = config.bypass_ports.clone();
        self.set_enabled(self.enabled)?;
        for name in previous.difference(&next) {
            self.applications()?
                .delete(&application_key(name))
                .map_err(|error| format!("failed to remove application filter entry: {error}"))?;
        }
        Ok(())
    }

    fn applications(&self) -> Result<libbpf_rs::Map<'_>, String> {
        self.object
            .maps()
            .find(|map| map.name() == "applications")
            .ok_or_else(|| "missing applications filter map".into())
    }

    pub(crate) fn set_enabled(&mut self, enabled: bool) -> Result<(), String> {
        self.enabled = enabled;
        self.object
            .maps()
            .find(|map| map.name() == "config")
            .ok_or("missing eBPF config map")?
            .update(
                &0u32.to_ne_bytes(),
                &self
                    .config
                    .kernel_bytes(enabled, self.netns_cookie, self.lo_ifindex),
                MapFlags::ANY,
            )
            .map_err(|error| format!("failed to update eBPF capture state: {error}"))
    }

    pub(crate) fn detach(&mut self) -> Vec<String> {
        let mut errors = Vec::new();
        self.links.clear();
        for (mut hook, id, _, _) in self.hooks.drain(..).rev() {
            match hook.query() {
                Ok(current) if current == id => {
                    if let Err(error) = hook.detach() {
                        errors.push(format!("failed to detach TC capture hook: {error}"));
                    }
                }
                Ok(_) => errors.push("TC capture slot was replaced by another program; keeping current filter".into()),
                Err(error) => errors.push(format!("failed to verify TC capture ownership: {error}")),
            }
        }
        // Keep clsact so filters added by other managers on the same qdisc are not removed.
        errors
    }

    pub(crate) fn counters(&self) -> Result<[u64; 4], String> {
        let map = self
            .object
            .maps()
            .find(|map| map.name() == "stats")
            .ok_or("missing eBPF stats map")?;
        let mut counters = [0; 4];
        for (index, counter) in counters.iter_mut().enumerate() {
            let bytes = map
                .lookup(&(index as u32).to_ne_bytes(), MapFlags::ANY)
                .map_err(|error| error.to_string())?
                .ok_or("missing eBPF stats entry")?;
            *counter = u64::from_ne_bytes(bytes.try_into().map_err(|_| "invalid eBPF stats entry length")?);
        }
        Ok(counters)
    }
}

impl Drop for Loader {
    fn drop(&mut self) {
        if !self.hooks.is_empty()
            && let Err(error) = self.set_enabled(false)
        {
            eprintln!("{error}");
        }
        for error in self.detach() {
            eprintln!("{error}");
        }
    }
}
