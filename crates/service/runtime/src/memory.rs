//! Process total memory is sampled from the OS; breakdown segments are estimated from each core component's retained capacity.
use serde::{Deserialize, Serialize};

pub const SUPPORTED: bool = cfg!(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "linux",
    target_os = "android",
    windows
));

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Accounting {
    PhysicalFootprint,
    Resident,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Kind {
    RoutingRules,
    GeoRules,
    Connections,
    ForwardingBuffers,
    DnsCache,
    Database,
    Unattributed,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Segment {
    pub kind: Kind,
    pub bytes: u64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    pub accounting: Accounting,
    pub total_bytes: u64,
    pub active_connections: usize,
    /// Attributed segments estimate retained capacity and may exceed the OS-reported process total.
    pub segments: Vec<Segment>,
}

impl Snapshot {
    fn new(
        accounting: Accounting,
        total_bytes: u64,
        active_connections: usize,
        mut segments: Vec<Segment>,
    ) -> Self {
        let attributed = segments.iter().map(|segment| segment.bytes).sum::<u64>();
        let remainder = total_bytes.saturating_sub(attributed);
        if remainder > 0 {
            segments.push(Segment {
                kind: Kind::Unattributed,
                bytes: remainder,
            });
        }
        Self {
            accounting,
            total_bytes,
            active_connections,
            segments,
        }
    }
}

pub fn sample(
    engine: Option<&engine::Engine>,
    rule_source_bytes: usize,
    sessions: &session::SessionManager,
) -> Option<Snapshot> {
    let (accounting, total_bytes) = process_total()?;
    let (active_connections, connection_bytes) = sessions.estimated_connection_memory();
    let rules = rule_source_bytes + engine.map_or(0, engine::Engine::rule_memory_bytes);
    let geo =
        geo::database_memory_bytes() + engine.map_or(0, engine::Engine::geo_rule_memory_bytes);
    let dns = engine
        .and_then(engine::Engine::dns)
        .map_or(0, |service| service.estimated_cache_bytes())
        + dns::FakeIp::global().estimated_cache_bytes();
    let segments = [
        (Kind::RoutingRules, rules as u64),
        (Kind::GeoRules, geo as u64),
        (Kind::Connections, connection_bytes as u64),
        (Kind::ForwardingBuffers, outbound::relay::buffer_bytes()),
        (Kind::DnsCache, dns as u64),
        // SAFETY: Process-wide read-only statistic provided by SQLite; does not depend on any connection handle.
        (
            Kind::Database,
            unsafe { rusqlite::ffi::sqlite3_memory_used() }.max(0) as u64,
        ),
    ]
    .into_iter()
    .map(|(kind, bytes)| Segment { kind, bytes })
    .collect();
    Some(Snapshot::new(
        accounting,
        total_bytes,
        active_connections,
        segments,
    ))
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
fn process_total() -> Option<(Accounting, u64)> {
    use std::mem;

    // Mach task_info.h task_vm_info rev1, including fields through phys_footprint.
    #[repr(C)]
    struct TaskVmInfo {
        virtual_size: u64,
        region_count: libc::integer_t,
        page_size: libc::integer_t,
        resident_size: u64,
        resident_size_peak: u64,
        device: u64,
        device_peak: u64,
        internal: u64,
        internal_peak: u64,
        external: u64,
        external_peak: u64,
        reusable: u64,
        reusable_peak: u64,
        purgeable_volatile_pmap: u64,
        purgeable_volatile_resident: u64,
        purgeable_volatile_virtual: u64,
        compressed: u64,
        compressed_peak: u64,
        compressed_lifetime: u64,
        phys_footprint: u64,
    }

    const TASK_VM_INFO: libc::task_flavor_t = 22;
    const COUNT: libc::mach_msg_type_number_t =
        (mem::size_of::<TaskVmInfo>() / mem::size_of::<libc::natural_t>()) as _;
    let mut count = COUNT;
    let mut vm = mem::MaybeUninit::<TaskVmInfo>::uninit();
    // SAFETY: Queries the current task with a buffer matching the specified flavor and word count.
    #[allow(deprecated)]
    let result = unsafe {
        libc::task_info(
            libc::mach_task_self(),
            TASK_VM_INFO,
            vm.as_mut_ptr().cast(),
            &mut count,
        )
    };
    if result != libc::KERN_SUCCESS || count < COUNT {
        return None;
    }
    Some((
        Accounting::PhysicalFootprint,
        unsafe { vm.assume_init() }.phys_footprint,
    ))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn process_total() -> Option<(Accounting, u64)> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let resident = status.lines().find_map(|line| {
        let value = line.strip_prefix("VmRSS:")?.split_whitespace().next()?;
        value.parse::<u64>().ok()?.checked_mul(1024)
    })?;
    Some((Accounting::Resident, resident))
}

#[cfg(windows)]
fn process_total() -> Option<(Accounting, u64)> {
    use std::mem;
    use windows_sys::Win32::System::{
        ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS},
        Threading::GetCurrentProcess,
    };

    // SAFETY: Uses the current-process pseudo-handle and an exclusive output buffer of the matching size.
    unsafe {
        let mut memory: PROCESS_MEMORY_COUNTERS = mem::zeroed();
        memory.cb = mem::size_of_val(&memory) as u32;
        (GetProcessMemoryInfo(GetCurrentProcess(), &mut memory, memory.cb) != 0)
            .then_some((Accounting::Resident, memory.WorkingSetSize as u64))
    }
}

#[cfg(not(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "linux",
    target_os = "android",
    windows
)))]
fn process_total() -> Option<(Accounting, u64)> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        future::{Future, poll_fn},
        task::Poll,
        time::Duration,
    };

    #[test]
    fn only_unassigned_process_memory_is_reported_as_unattributed() {
        let parts = || {
            vec![Segment {
                kind: Kind::ForwardingBuffers,
                bytes: 60,
            }]
        };
        let sample = Snapshot::new(Accounting::PhysicalFootprint, 100, 2, parts());
        assert_eq!(sample.active_connections, 2);
        assert_eq!(sample.segments[1].kind, Kind::Unattributed);
        assert_eq!(sample.segments[1].bytes, 40);

        let sample = Snapshot::new(Accounting::PhysicalFootprint, 50, 2, parts());
        assert_eq!(sample.segments.len(), 1);
        assert_eq!(sample.segments[0].bytes, 60);
    }

    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    #[test]
    fn compiled_rule_set_contributes_to_routing_memory() {
        let rules: Vec<_> = (0..512)
            .map(|index| format!("DOMAIN-SUFFIX,site{index}.example"))
            .collect();
        let config: engine::ProxyConfig = serde_json::from_value(serde_json::json!({
            "ruleSets": [{"name": "domains", "rules": rules}],
            "rules": ["RULE-SET,domains,DIRECT"]
        }))
        .unwrap();
        let engine = engine::Engine::new(&config).unwrap();
        let snapshot = sample(
            Some(&engine),
            config.rule_source_bytes(),
            &session::SessionManager::default(),
        )
        .unwrap();
        let routes = snapshot
            .segments
            .iter()
            .find(|part| part.kind == Kind::RoutingRules)
            .unwrap();
        assert!(routes.bytes > config.rule_source_bytes() as u64 + 512 * 16);
    }

    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    #[tokio::test]
    async fn sample_counts_live_connection_and_owned_tcp_relay_buffers() {
        let sessions = session::SessionManager::default();
        let _active =
            sessions.create_active(flow::Transport::Tcp, Default::default(), "DIRECT", false);
        let (_client, mut inbound) = tokio::io::duplex(64);
        let (_server, mut outbound) = tokio::io::duplex(64);
        let mut relay = std::pin::pin!(outbound::relay::copy_bidirectional_with_timeout(
            &mut inbound,
            &mut outbound,
            4096,
            8192,
            Duration::from_secs(1),
        ));
        poll_fn(|cx| {
            assert!(relay.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;

        let snapshot = sample(None, 0, &sessions).unwrap();
        assert_eq!(snapshot.active_connections, 1);
        assert!(
            snapshot
                .segments
                .iter()
                .any(|part| part.kind == Kind::ForwardingBuffers && part.bytes >= 4096 + 8192)
        );
    }
}
