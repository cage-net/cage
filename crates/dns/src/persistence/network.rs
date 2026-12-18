//! Reads network context only on the persistence thread; disables restore when it cannot be read reliably.
#[cfg(target_os = "macos")]
pub(super) fn read() -> Option<Vec<u8>> {
    use core_foundation::{
        array::{CFArray, CFArrayRef},
        base::{CFType, CFTypeRef, TCFType},
        boolean::CFBoolean,
        data::CFData,
        dictionary::{CFDictionary, CFDictionaryRef},
        number::CFNumber,
        string::{CFString, CFStringRef},
    };
    use std::{collections::BTreeMap, ffi::c_void, ptr};
    #[link(name = "SystemConfiguration", kind = "framework")]
    unsafe extern "C" {
        fn SCDynamicStoreCreate(
            allocator: *const c_void,
            name: CFStringRef,
            callback: *const c_void,
            context: *mut c_void,
        ) -> CFTypeRef;
        fn SCDynamicStoreCopyMultiple(
            store: CFTypeRef,
            keys: CFArrayRef,
            patterns: CFArrayRef,
        ) -> CFDictionaryRef;
    }
    fn value(object: CFType) -> Option<serde_json::Value> {
        if let Some(string) = object.downcast::<CFString>() {
            return Some(string.to_string().into());
        }
        if let Some(number) = object.downcast::<CFNumber>() {
            return Some(number.to_i64()?.into());
        }
        if let Some(boolean) = object.downcast::<CFBoolean>() {
            return Some(bool::from(boolean).into());
        }
        if let Some(data) = object.downcast::<CFData>() {
            return Some(serde_json::json!(data.bytes()));
        }
        if let Some(array) = object.downcast::<CFArray>() {
            let mut result = Vec::new();
            for entry in array.iter() {
                // SAFETY: Array elements from SCDynamicStore are CF objects kept alive by `array`.
                result.push(value(unsafe { CFType::wrap_under_get_rule(*entry) })?);
            }
            return Some(result.into());
        }
        if let Some(dictionary) = object.downcast::<CFDictionary>() {
            let (keys, values) = dictionary.get_keys_and_values();
            let wireless = keys.iter().any(|key| {
                // SAFETY: SystemConfiguration dictionary keys are CFString instances.
                (unsafe { CFString::wrap_under_get_rule((*key).cast()) }) == "SSID_STR"
            });
            let mut result = BTreeMap::new();
            for (key, entry) in keys.into_iter().zip(values) {
                // SAFETY: SystemConfiguration dictionaries hold CFString keys and CF values kept alive by `dictionary`.
                let key = unsafe { CFType::wrap_under_get_rule(key) }
                    .downcast::<CFString>()?
                    .to_string();
                // For AirPort, include only network identity fields, excluding signal, rate, and timestamps.
                if wireless
                    && !matches!(
                        key.as_str(),
                        "SSID_STR" | "SSID" | "BSSID" | "NetworkID" | "PowerStatus"
                    )
                {
                    continue;
                }
                result.insert(key, value(unsafe { CFType::wrap_under_get_rule(entry) })?);
            }
            return serde_json::to_value(result).ok();
        }
        None
    }
    let name = CFString::from_static_string("Cage DNS cache");
    // SAFETY: Synchronous copy with no callbacks; follows Core Foundation Create/Copy ownership rules.
    let store = unsafe {
        SCDynamicStoreCreate(
            ptr::null(),
            name.as_concrete_TypeRef(),
            ptr::null(),
            ptr::null_mut(),
        )
    };
    if store.is_null() {
        return None;
    }
    let store = unsafe { CFType::wrap_under_create_rule(store) };
    let patterns = CFArray::from_CFTypes(&[
        CFString::from_static_string("State:/Network/Global/(IPv4|IPv6|DNS)"),
        CFString::from_static_string("State:/Network/Service/[^/]+/(IPv4|IPv6|DNS)"),
        CFString::from_static_string("State:/Network/Interface/[^/]+/(IPv4|IPv6|Link|AirPort)"),
    ]);
    let result = unsafe {
        SCDynamicStoreCopyMultiple(
            store.as_CFTypeRef(),
            ptr::null(),
            patterns.as_concrete_TypeRef(),
        )
    };
    if result.is_null() {
        return None;
    }
    let result: CFDictionary = unsafe { CFDictionary::wrap_under_create_rule(result) };
    if result.is_empty() {
        return None;
    }
    serde_json::to_vec(&value(result.as_CFType())?).ok()
}

#[cfg(target_os = "linux")]
pub(super) fn read() -> Option<Vec<u8>> {
    use std::{ffi::CStr, io::Read, ptr};
    let mut entries = Vec::new();
    let mut head = ptr::null_mut();
    // SAFETY: `getifaddrs` allocates a linked list freed after traversal; each sockaddr is cast only according to its address family.
    unsafe {
        if libc::getifaddrs(&mut head) != 0 {
            return None;
        }
        let mut next = head;
        while let Some(entry) = next.as_ref() {
            next = entry.ifa_next;
            if entry.ifa_addr.is_null() || entry.ifa_flags & libc::IFF_UP as u32 == 0 {
                continue;
            }
            let address = match (*entry.ifa_addr).sa_family as i32 {
                libc::AF_INET => (*entry.ifa_addr.cast::<libc::sockaddr_in>())
                    .sin_addr
                    .s_addr
                    .to_ne_bytes()
                    .to_vec(),
                libc::AF_INET6 => (*entry.ifa_addr.cast::<libc::sockaddr_in6>())
                    .sin6_addr
                    .s6_addr
                    .to_vec(),
                _ => continue,
            };
            entries.push((CStr::from_ptr(entry.ifa_name).to_bytes().to_vec(), address));
        }
        libc::freeifaddrs(head);
    }
    entries.sort();
    if entries.is_empty() {
        return None;
    }
    let mut result = serde_json::to_vec(&entries).ok()?;
    for path in [
        "/proc/net/route",
        "/proc/net/ipv6_route",
        "/etc/resolv.conf",
    ] {
        let mut data = Vec::new();
        std::fs::File::open(path)
            .ok()?
            .take(256 * 1024)
            .read_to_end(&mut data)
            .ok()?;
        if data.len() >= 256 * 1024 {
            return None;
        }
        let text = std::str::from_utf8(&data).ok()?;
        let mut lines: Vec<String> = if path == "/proc/net/route" {
            text.lines()
                .skip(1)
                .filter_map(|line| {
                    let fields: Vec<_> = line.split_whitespace().collect();
                    (fields.len() >= 8).then(|| {
                        [
                            fields[0], fields[1], fields[2], fields[3], fields[6], fields[7],
                        ]
                        .join(" ")
                    })
                })
                .collect()
        } else if path == "/proc/net/ipv6_route" {
            text.lines()
                .filter_map(|line| {
                    let fields: Vec<_> = line.split_whitespace().collect();
                    (fields.len() >= 10).then(|| {
                        [
                            fields[0], fields[1], fields[2], fields[3], fields[4], fields[5],
                            fields[8], fields[9],
                        ]
                        .join(" ")
                    })
                })
                .collect()
        } else {
            text.lines().map(str::to_owned).collect()
        };
        lines.sort();
        let data = serde_json::to_vec(&lines).ok()?;
        result.extend_from_slice(&(data.len() as u64).to_le_bytes());
        result.extend(data);
    }
    Some(result)
}

#[cfg(target_os = "windows")]
pub(super) fn read() -> Option<Vec<u8>> {
    use std::ptr;
    use windows_sys::Win32::{NetworkManagement::IpHelper::*, Networking::WinSock::*};
    // API requires an 8-byte-aligned buffer up to 256 KiB covering gateways, DNS servers, and unicast addresses.
    let mut size = 16 * 1024_u32;
    for _ in 0..3 {
        let mut buffer = vec![0_u64; (size as usize).div_ceil(8)];
        let head = buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        // SAFETY: Buffer is allocated and aligned for `size`, and returned linked lists are read only while `buffer` lives.
        let status = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                GAA_FLAG_INCLUDE_GATEWAYS,
                ptr::null(),
                head,
                &mut size,
            )
        };
        if status == 111 && size <= 256 * 1024 {
            continue;
        }
        if status != 0 {
            return None;
        }
        unsafe fn socket(address: &SOCKET_ADDRESS) -> Option<Vec<u8>> {
            if address.lpSockaddr.is_null() {
                return None;
            }
            // SAFETY: `GetAdaptersAddresses` returns valid socket addresses matching their `sa_family`.
            unsafe {
                match (*address.lpSockaddr).sa_family {
                    AF_INET => Some(
                        (*address.lpSockaddr.cast::<SOCKADDR_IN>())
                            .sin_addr
                            .S_un
                            .S_addr
                            .to_ne_bytes()
                            .to_vec(),
                    ),
                    AF_INET6 => {
                        let address = &*address.lpSockaddr.cast::<SOCKADDR_IN6>();
                        let mut bytes = address.sin6_addr.u.Byte.to_vec();
                        bytes.extend_from_slice(&address.Anonymous.sin6_scope_id.to_le_bytes());
                        Some(bytes)
                    }
                    _ => None,
                }
            }
        }
        let mut entries = Vec::new();
        // SAFETY: Linked lists inside `buffer` are populated by the OS and traversed strictly within `buffer`'s lifetime.
        unsafe {
            let mut next = head;
            while let Some(adapter) = next.as_ref() {
                next = adapter.Next;
                if adapter.OperStatus != 1 {
                    continue;
                }
                let mut addresses = Vec::new();
                let mut unicast = adapter.FirstUnicastAddress;
                while let Some(address) = unicast.as_ref() {
                    if let Some(bytes) = socket(&address.Address) {
                        addresses.push((0, bytes));
                    }
                    unicast = address.Next;
                }
                let mut dns = adapter.FirstDnsServerAddress;
                while let Some(address) = dns.as_ref() {
                    if let Some(bytes) = socket(&address.Address) {
                        addresses.push((1, bytes));
                    }
                    dns = address.Next;
                }
                let mut gateway = adapter.FirstGatewayAddress;
                while let Some(address) = gateway.as_ref() {
                    if let Some(bytes) = socket(&address.Address) {
                        addresses.push((2, bytes));
                    }
                    gateway = address.Next;
                }
                addresses.sort();
                let suffix = if adapter.DnsSuffix.is_null() {
                    Vec::new()
                } else {
                    let mut length = 0;
                    while length < 1024 && *adapter.DnsSuffix.add(length) != 0 {
                        length += 1;
                    }
                    std::slice::from_raw_parts(adapter.DnsSuffix, length).to_vec()
                };
                entries.push((
                    adapter.Luid.Value,
                    adapter.Ipv4Metric,
                    adapter.Ipv6Metric,
                    suffix,
                    addresses,
                ));
            }
        }
        entries.sort();
        return (!entries.is_empty())
            .then(|| serde_json::to_vec(&entries).ok())
            .flatten();
    }
    None
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
pub(super) fn read() -> Option<Vec<u8>> {
    None
}
