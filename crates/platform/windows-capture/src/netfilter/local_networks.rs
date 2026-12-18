//! Directly connected subnets for active network interfaces, used to scope LAN protocol bypass rules.
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ptr,
};
use windows_sys::Win32::{
    NetworkManagement::IpHelper::{FreeMibTable, GetUnicastIpAddressTable},
    Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, IpDadStateDeprecated, IpDadStatePreferred,
    },
};

pub(super) fn read() -> Result<Vec<engine::IpNet>, String> {
    let mut table = ptr::null_mut();
    // SAFETY: the API allocates the table, which is freed after reading its rows.
    let status = unsafe { GetUnicastIpAddressTable(AF_UNSPEC, &mut table) };
    if status != 0 {
        return Err(format!("Failed to query network interface addresses: {status}"));
    }
    let mut networks = Vec::new();
    unsafe {
        for row in std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize)
        {
            if row.DadState != IpDadStatePreferred && row.DadState != IpDadStateDeprecated {
                continue;
            }
            let ip = match row.Address.si_family {
                AF_INET => IpAddr::V4(Ipv4Addr::from(
                    row.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes(),
                )),
                AF_INET6 => IpAddr::V6(Ipv6Addr::from(row.Address.Ipv6.sin6_addr.u.Byte)),
                _ => continue,
            };
            if ip.is_loopback() || ip.is_unspecified() || row.OnLinkPrefixLength == 0 {
                continue;
            }
            if let Ok(net) = engine::IpNet::new(ip, row.OnLinkPrefixLength) {
                networks.push(net.trunc());
            }
        }
        FreeMibTable(table.cast());
    }
    Ok(engine::IpNet::aggregate(&networks))
}
