//! Bypass local replies sent to background UDP egress sockets natively so a second relay does not alter the reply source.
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    ptr,
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    NetworkManagement::IpHelper::{
        FreeMibTable, GetExtendedUdpTable, GetUnicastIpAddressTable, MIB_UDP6TABLE_OWNER_PID,
        MIB_UDPTABLE_OWNER_PID, UDP_TABLE_OWNER_PID,
    },
    Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC},
};

/// Populate ownership for local UDP endpoints only; leave unknown if the port is shared or the query fails.
pub(super) fn process_id(local: SocketAddr) -> Option<u32> {
    let ip = local.ip().to_canonical();
    if !ip.is_unspecified() && !is_local_ip(ip) {
        return None;
    }
    let mut owners = Vec::new();
    for family in [AF_INET, AF_INET6] {
        let mut size = 0;
        unsafe {
            GetExtendedUdpTable(
                ptr::null_mut(),
                &mut size,
                0,
                family as u32,
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        let mut complete = false;
        for _ in 0..3 {
            if size == 0 || size > 16 * 1024 * 1024 {
                return None;
            }
            let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
            // SAFETY: buffer is aligned and sized for the native table; pointers are not retained.
            let status = unsafe {
                GetExtendedUdpTable(
                    buffer.as_mut_ptr().cast(),
                    &mut size,
                    0,
                    family as u32,
                    UDP_TABLE_OWNER_PID,
                    0,
                )
            };
            if status == 122 {
                continue;
            }
            if status != 0 {
                return None;
            }
            // SAFETY: a successful query returns the row count and table in the allocated buffer.
            unsafe {
                if family == AF_INET {
                    let table = buffer.as_ptr().cast::<MIB_UDPTABLE_OWNER_PID>();
                    for row in std::slice::from_raw_parts(
                        (*table).table.as_ptr(),
                        (*table).dwNumEntries as usize,
                    ) {
                        let address = IpAddr::V4(Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()));
                        if u16::from_be(row.dwLocalPort as u16) == local.port()
                            && ip.is_ipv4()
                            && (address.is_unspecified() || address == ip)
                        {
                            owners.push(row.dwOwningPid);
                        }
                    }
                } else {
                    let table = buffer.as_ptr().cast::<MIB_UDP6TABLE_OWNER_PID>();
                    for row in std::slice::from_raw_parts(
                        (*table).table.as_ptr(),
                        (*table).dwNumEntries as usize,
                    ) {
                        let address = IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr)).to_canonical();
                        // Dual-stack sockets may only be registered on :: while the driver reports an IPv4 source.
                        if u16::from_be(row.dwLocalPort as u16) == local.port()
                            && (address.is_unspecified() || address == ip)
                            && (row.dwLocalScopeId == 0
                                || matches!(local, SocketAddr::V6(v6) if v6.scope_id() == row.dwLocalScopeId))
                        {
                            owners.push(row.dwOwningPid);
                        }
                    }
                }
            }
            complete = true;
            break;
        }
        if !complete {
            return None;
        }
    }
    unique_owner(&owners)
}

fn unique_owner(owners: &[u32]) -> Option<u32> {
    let first = *owners.first()?;
    (first != 0 && owners.iter().all(|pid| *pid == first)).then_some(first)
}

pub(super) fn is_current_process_target(target: SocketAddr) -> bool {
    let ip = target.ip().to_canonical();
    if !is_local_ip(ip) {
        return false;
    }
    let family = if ip.is_ipv4() { AF_INET } else { AF_INET6 };
    let mut size = 0;
    // SAFETY: null buffer requests the required size; the API does not retain pointers.
    unsafe {
        GetExtendedUdpTable(
            ptr::null_mut(),
            &mut size,
            0,
            family as u32,
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    for _ in 0..3 {
        if size == 0 || size > 16 * 1024 * 1024 {
            return false;
        }
        // u64 provides sufficient alignment for both native table layouts.
        let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
        let status = unsafe {
            GetExtendedUdpTable(
                buffer.as_mut_ptr().cast(),
                &mut size,
                0,
                family as u32,
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        if status == 122 {
            continue;
        } // ERROR_INSUFFICIENT_BUFFER: table changed.
        if status != 0 {
            return false;
        }
        let pid = std::process::id();
        // SAFETY: successful API call fills the native table, including its row count.
        let own = unsafe {
            if family == AF_INET {
                let table = buffer.as_ptr().cast::<MIB_UDPTABLE_OWNER_PID>();
                std::slice::from_raw_parts((*table).table.as_ptr(), (*table).dwNumEntries as usize)
                    .iter()
                    .any(|row| {
                        row.dwOwningPid == pid
                            && u16::from_be(row.dwLocalPort as u16) == target.port()
                            && (row.dwLocalAddr == 0
                                || IpAddr::V4(Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes())) == ip)
                    })
            } else {
                let table = buffer.as_ptr().cast::<MIB_UDP6TABLE_OWNER_PID>();
                std::slice::from_raw_parts((*table).table.as_ptr(), (*table).dwNumEntries as usize)
                    .iter()
                    .any(|row| {
                        row.dwOwningPid == pid
                            && u16::from_be(row.dwLocalPort as u16) == target.port()
                            && (row.ucLocalAddr == [0; 16]
                                || (IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr)) == ip
                                    && row.dwLocalScopeId
                                        == match target {
                                            SocketAddr::V6(v6) => v6.scope_id(),
                                            _ => 0,
                                        }))
                    })
            }
        };
        if !own {
            return false;
        }
        return true;
    }
    false
}

fn is_local_ip(ip: IpAddr) -> bool {
    if ip.is_loopback() {
        return true;
    }
    // The common remote-host path only checks this small cached address list.
    static LOCAL: OnceLock<Mutex<(Instant, Vec<IpAddr>)>> = OnceLock::new();
    let cache =
        LOCAL.get_or_init(|| Mutex::new((Instant::now() - Duration::from_secs(2), Vec::new())));
    let mut cache = cache.lock().unwrap();
    if cache.0.elapsed() >= Duration::from_secs(1) {
        let mut table = ptr::null_mut();
        // SAFETY: API allocates rows; the allocation is released after reading them.
        if unsafe { GetUnicastIpAddressTable(AF_UNSPEC, &mut table) } != 0 {
            return false;
        }
        let mut ips = Vec::new();
        unsafe {
            for row in
                std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize)
            {
                match row.Address.si_family {
                    AF_INET => ips.push(IpAddr::V4(Ipv4Addr::from(
                        row.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes(),
                    ))),
                    AF_INET6 => ips.push(IpAddr::V6(Ipv6Addr::from(
                        row.Address.Ipv6.sin6_addr.u.Byte,
                    ))),
                    _ => {}
                }
            }
            FreeMibTable(table.cast());
        }
        *cache = (Instant::now(), ips);
    }
    cache.1.contains(&ip)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn udp_owner_requires_unambiguous_process() {
        assert_eq!(unique_owner(&[]), None);
        assert_eq!(unique_owner(&[0]), None);
        assert_eq!(unique_owner(&[12, 12]), Some(12));
        assert_eq!(unique_owner(&[12, 13]), None);
    }

    #[test]
    fn udp_owner_resolves_bound_and_dual_stack_wildcard_endpoints() {
        for ip in [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        ] {
            let socket = std::net::UdpSocket::bind((ip, 0)).unwrap();
            let local = socket.local_addr().unwrap();
            assert_eq!(process_id(local), Some(std::process::id()));
            if ip.is_ipv6() {
                assert_eq!(
                    process_id(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), local.port())),
                    Some(std::process::id())
                );
            }
            drop(socket);
            assert_eq!(process_id(local), None);
        }
        assert_eq!(process_id("192.0.2.1:63156".parse().unwrap()), None);
    }

    #[test]
    fn wildcard_owned_port_does_not_bypass_remote_hosts() {
        for ip in [
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        ] {
            let socket = std::net::UdpSocket::bind((ip, 0)).unwrap();
            let port = socket.local_addr().unwrap().port();
            let local = if ip.is_ipv4() {
                IpAddr::V4(Ipv4Addr::LOCALHOST)
            } else {
                IpAddr::V6(Ipv6Addr::LOCALHOST)
            };
            let remote: IpAddr = if ip.is_ipv4() {
                "192.0.2.1"
            } else {
                "2001:db8::1"
            }
            .parse()
            .unwrap();
            assert!(is_current_process_target(SocketAddr::new(local, port)));
            assert!(!is_current_process_target(SocketAddr::new(remote, port)));
            drop(socket);
            assert!(!is_current_process_target(SocketAddr::new(local, port)));
        }
    }
}
