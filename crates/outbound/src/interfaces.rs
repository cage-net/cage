//! Network interface name resolution: besides device names (such as `en0`), macOS also accepts network service names from System Settings (such as `Wi-Fi`).
//!
//! The mapping between service names and device names changes as interfaces are added or removed, so it is resolved on demand with a 2-second cache.

use std::net::IpAddr;

/// Network service from System Settings and its current device name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkService {
    pub name: String,
    pub device: String,
}

/// Active network interface device and its associated network service (macOS).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceBinding {
    pub device: String,
    pub service: Option<String>,
}

/// Enabled local network services backed by an interface, sorted by name. Empty on non-macOS platforms.
pub fn network_services() -> Vec<NetworkService> {
    services().to_vec()
}

/// Looks up an interface index by network service name or device name, trying service names first; returns `None` if not found.
pub fn interface_index(name: &str) -> Option<u32> {
    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::NetworkManagement::{
            IpHelper::{
                ConvertInterfaceAliasToLuid, ConvertInterfaceLuidToIndex,
                ConvertInterfaceNameToLuidW,
            },
            Ndis::NET_LUID_LH,
        };
        let name: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
        let mut luid: NET_LUID_LH = unsafe { std::mem::zeroed() };
        let mut index = 0;
        let mut status = unsafe { ConvertInterfaceAliasToLuid(name.as_ptr(), &mut luid) };
        if status != 0 {
            status = unsafe { ConvertInterfaceNameToLuidW(name.as_ptr(), &mut luid) };
        }
        if status != 0
            || unsafe { ConvertInterfaceLuidToIndex(&luid, &mut index) } != 0
            || index == 0
        {
            None
        } else {
            Some(index)
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let services = services();
        let device = services
            .iter()
            .find(|service| service.name.eq_ignore_ascii_case(name))
            .map_or(name, |service| service.device.as_str());
        let device = std::ffi::CString::new(device).ok()?;
        // SAFETY: `device` is a valid NUL-terminated C string.
        let index = unsafe { libc::if_nametoindex(device.as_ptr()) };
        (index != 0).then_some(index)
    }
}

/// Returns the network service name associated with a device name.
pub fn service_of(device: &str) -> Option<String> {
    services()
        .iter()
        .find(|service| service.device == device)
        .map(|service| service.name.clone())
}

/// Looks up the device name and network service name for an interface index.
pub fn interface_of_index(index: u32) -> Option<InterfaceBinding> {
    if index == 0 {
        return None;
    }
    #[cfg(unix)]
    {
        let mut name = [0 as libc::c_char; libc::IF_NAMESIZE];
        // SAFETY: `name` has length `IF_NAMESIZE` as required by `if_indextoname`, which writes a NUL-terminated name on success.
        if unsafe { libc::if_indextoname(index, name.as_mut_ptr()) }.is_null() {
            return None;
        }
        // SAFETY: `if_indextoname` succeeded and wrote a valid NUL-terminated C string.
        let device = unsafe { std::ffi::CStr::from_ptr(name.as_ptr()) }
            .to_str()
            .ok()?
            .to_owned();
        Some(InterfaceBinding {
            service: service_of(&device),
            device,
        })
    }
    #[cfg(target_os = "windows")]
    {
        windows::find_interface(|adapter| {
            // SAFETY: `adapter` was populated by `GetAdaptersAddresses` and remains valid for the duration of the callback.
            unsafe {
                adapter.Anonymous1.Anonymous.IfIndex == index || adapter.Ipv6IfIndex == index
            }
        })
    }
    #[cfg(not(any(unix, target_os = "windows")))]
    {
        let _ = index;
        None
    }
}

/// Looks up the device name and network service name owning a local unicast IP address.
pub fn interface_for_ip(ip: IpAddr) -> Option<InterfaceBinding> {
    #[cfg(unix)]
    {
        struct IfAddrs(*mut libc::ifaddrs);
        impl Drop for IfAddrs {
            fn drop(&mut self) {
                if !self.0.is_null() {
                    // SAFETY: `self.0` was allocated by `getifaddrs`.
                    unsafe { libc::freeifaddrs(self.0) };
                }
            }
        }
        let mut head = std::ptr::null_mut();
        // SAFETY: `getifaddrs` allocates the linked list and writes it into `head`.
        if unsafe { libc::getifaddrs(&mut head) } != 0 {
            return None;
        }
        let _guard = IfAddrs(head);
        let mut current = head;
        // SAFETY: Traverses the linked list returned by `getifaddrs` until a null pointer.
        while let Some(entry) = unsafe { current.as_ref() } {
            current = entry.ifa_next;
            if entry.ifa_addr.is_null()
                || entry.ifa_name.is_null()
                || entry.ifa_flags & (libc::IFF_UP as u32) == 0
            {
                continue;
            }
            let matches = unsafe {
                match ((*entry.ifa_addr).sa_family as i32, ip) {
                    (libc::AF_INET, IpAddr::V4(v4)) => {
                        (*entry.ifa_addr.cast::<libc::sockaddr_in>())
                            .sin_addr
                            .s_addr
                            .to_ne_bytes()
                            == v4.octets()
                    }
                    (libc::AF_INET6, IpAddr::V6(v6)) => {
                        (*entry.ifa_addr.cast::<libc::sockaddr_in6>())
                            .sin6_addr
                            .s6_addr
                            == v6.octets()
                    }
                    _ => false,
                }
            };
            if matches {
                // SAFETY: `ifa_name` is a NUL-terminated interface name.
                let device = unsafe { std::ffi::CStr::from_ptr(entry.ifa_name) }
                    .to_str()
                    .ok()?
                    .to_owned();
                return Some(InterfaceBinding {
                    service: service_of(&device),
                    device,
                });
            }
        }
        None
    }
    #[cfg(target_os = "windows")]
    {
        windows::find_interface(|adapter| windows::adapter_has_ip(adapter, ip))
    }
    #[cfg(not(any(unix, target_os = "windows")))]
    {
        let _ = ip;
        None
    }
}

#[cfg(target_os = "windows")]
mod windows {
    use super::InterfaceBinding;
    use std::{net::{IpAddr, Ipv4Addr, Ipv6Addr}, ptr};
    use windows_sys::Win32::{
        NetworkManagement::IpHelper::{GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH},
        Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6},
    };

    pub(super) fn adapter_has_ip(adapter: &IP_ADAPTER_ADDRESSES_LH, ip: IpAddr) -> bool {
        let mut unicast = adapter.FirstUnicastAddress;
        // SAFETY: The `unicast` list remains valid while the `GetAdaptersAddresses` buffer is alive.
        while let Some(entry) = unsafe { unicast.as_ref() } {
            unicast = entry.Next;
            let addr = entry.Address.lpSockaddr;
            if addr.is_null() {
                continue;
            }
            let matched = unsafe {
                match ((*addr).sa_family, ip) {
                    (AF_INET, IpAddr::V4(v4)) => {
                        Ipv4Addr::from(
                            (*addr.cast::<SOCKADDR_IN>()).sin_addr.S_un.S_addr.to_ne_bytes(),
                        ) == v4
                    }
                    (AF_INET6, IpAddr::V6(v6)) => {
                        Ipv6Addr::from((*addr.cast::<SOCKADDR_IN6>()).sin6_addr.u.Byte) == v6
                    }
                    _ => false,
                }
            };
            if matched {
                return true;
            }
        }
        false
    }

    pub(super) fn find_interface(
        predicate: impl Fn(&IP_ADAPTER_ADDRESSES_LH) -> bool,
    ) -> Option<InterfaceBinding> {
        let mut size = 16 * 1024_u32;
        for _ in 0..3 {
            let mut buffer = vec![0_u64; (size as usize).div_ceil(8)];
            let head = buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
            // SAFETY: Buffer is allocated for at least `size` bytes and 8-byte aligned.
            let status = unsafe { GetAdaptersAddresses(AF_UNSPEC as u32, 0, ptr::null(), head, &mut size) };
            if status == 111 && size <= 512 * 1024 {
                continue;
            }
            if status != 0 {
                return None;
            }
            let mut current = head;
            // SAFETY: The `head` list resides inside `buffer` and remains valid until the function returns.
            while let Some(adapter) = unsafe { current.as_ref() } {
                current = adapter.Next;
                if adapter.OperStatus != 1 || !predicate(adapter) {
                    continue;
                }
                let device = if !adapter.FriendlyName.is_null() {
                    let mut len = 0;
                    unsafe {
                        while len < 512 && *adapter.FriendlyName.add(len) != 0 {
                            len += 1;
                        }
                        String::from_utf16_lossy(std::slice::from_raw_parts(adapter.FriendlyName, len))
                    }
                } else if !adapter.AdapterName.is_null() {
                    unsafe { std::ffi::CStr::from_ptr(adapter.AdapterName.cast()) }
                        .to_string_lossy()
                        .into_owned()
                } else {
                    continue;
                };
                return Some(InterfaceBinding {
                    device,
                    service: None,
                });
            }
            return None;
        }
        None
    }
}

#[cfg(target_os = "macos")]
fn services() -> std::sync::Arc<Vec<NetworkService>> {
    use std::sync::{Arc, Mutex, PoisonError};
    use std::time::{Duration, Instant};

    type Cache = Option<(Instant, Arc<Vec<NetworkService>>)>;
    static CACHE: Mutex<Cache> = Mutex::new(None);
    const TTL: Duration = Duration::from_secs(2);

    let mut cache = CACHE.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some((loaded, services)) = cache.as_ref()
        && loaded.elapsed() < TTL
    {
        return services.clone();
    }
    let services = Arc::new(macos::load());
    *cache = Some((Instant::now(), services.clone()));
    services
}

#[cfg(not(target_os = "macos"))]
fn services() -> std::sync::Arc<Vec<NetworkService>> {
    std::sync::Arc::default()
}

#[cfg(target_os = "macos")]
mod macos {
    use super::NetworkService;
    use core_foundation::array::{CFArray, CFArrayRef};
    use core_foundation::base::{CFType, CFTypeRef, TCFType};
    use core_foundation::dictionary::{CFDictionary, CFDictionaryRef};
    use core_foundation::string::{CFString, CFStringRef};
    use std::collections::HashMap;
    use std::ffi::c_void;

    #[link(name = "SystemConfiguration", kind = "framework")]
    unsafe extern "C" {
        fn SCDynamicStoreCreate(
            allocator: *const c_void,
            name: CFStringRef,
            callout: *const c_void,
            context: *mut c_void,
        ) -> CFTypeRef;
        fn SCDynamicStoreCopyMultiple(
            store: CFTypeRef,
            keys: CFArrayRef,
            patterns: CFArrayRef,
        ) -> CFDictionaryRef;
    }

    const PREFIX: &str = "Setup:/Network/Service/";

    /// Reads service settings for the active network location: service names live under `Setup:/Network/Service/<ID>` and device names under its `Interface` subkey.
    pub(super) fn load() -> Vec<NetworkService> {
        let name = CFString::from_static_string("Cage");
        // SAFETY: All arguments are valid CF objects or null pointers; the returned reference follows the Create Rule.
        let store = unsafe {
            SCDynamicStoreCreate(
                std::ptr::null(),
                name.as_concrete_TypeRef(),
                std::ptr::null(),
                std::ptr::null_mut(),
            )
        };
        if store.is_null() {
            return Vec::new();
        }
        // SAFETY: `store` is non-null and owned under the Create Rule.
        let store = unsafe { CFType::wrap_under_create_rule(store) };
        let patterns = CFArray::from_CFTypes(&[
            CFString::new(&format!("{PREFIX}[^/]+$")),
            CFString::new(&format!("{PREFIX}[^/]+/Interface$")),
        ]);
        // SAFETY: `store` and `patterns` are valid; the returned reference follows the Copy Rule.
        let values = unsafe {
            SCDynamicStoreCopyMultiple(
                store.as_CFTypeRef(),
                std::ptr::null(),
                patterns.as_concrete_TypeRef(),
            )
        };
        if values.is_null() {
            return Vec::new();
        }
        // SAFETY: `values` is non-null and owned under the Copy Rule.
        let values: CFDictionary = unsafe { CFDictionary::wrap_under_create_rule(values) };

        let mut names = HashMap::new();
        let mut devices = HashMap::new();
        let (keys, entries) = values.get_keys_and_values();
        for (key, entry) in keys.into_iter().zip(entries) {
            // SAFETY: Dynamic store keys are strings and values are dictionaries; `values` stays alive during the borrow.
            let key = unsafe { CFString::wrap_under_get_rule(key.cast()) }.to_string();
            let Some(entry) =
                unsafe { CFType::wrap_under_get_rule(entry) }.downcast::<CFDictionary>()
            else {
                continue;
            };
            let Some(id) = key.strip_prefix(PREFIX) else {
                continue;
            };
            match id.strip_suffix("/Interface") {
                // Serial modems (PPP) are not network interfaces; hidden configurations do not appear in System Settings.
                Some(id)
                    if string(&entry, "Type").as_deref() != Some("PPP")
                        && !contains(&entry, "HiddenConfiguration") =>
                {
                    if let Some(device) = string(&entry, "DeviceName") {
                        devices.insert(id.to_owned(), device);
                    }
                }
                Some(_) => {}
                // Inactive services carry the `__INACTIVE__` key.
                None if !contains(&entry, "__INACTIVE__") => {
                    if let Some(name) = string(&entry, "UserDefinedName") {
                        names.insert(id.to_owned(), name);
                    }
                }
                None => {}
            }
        }
        let mut services: Vec<_> = names
            .into_iter()
            .filter_map(|(id, name)| {
                devices
                    .remove(&id)
                    .map(|device| NetworkService { name, device })
            })
            .collect();
        services.sort_by(|a, b| a.name.cmp(&b.name));
        services
    }

    fn contains(entry: &CFDictionary, key: &'static str) -> bool {
        entry
            .find(
                CFString::from_static_string(key)
                    .as_concrete_TypeRef()
                    .cast(),
            )
            .is_some()
    }

    fn string(entry: &CFDictionary, key: &'static str) -> Option<String> {
        let value = entry.find(
            CFString::from_static_string(key)
                .as_concrete_TypeRef()
                .cast(),
        )?;
        // SAFETY: The value is owned by the dictionary and remains valid during the borrow.
        unsafe { CFType::wrap_under_get_rule(*value) }
            .downcast::<CFString>()
            .map(|value| value.to_string())
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    #[test]
    fn services_resolve_to_their_current_devices() {
        let services = network_services();
        for service in &services {
            assert_eq!(
                service_of(&service.device).as_deref(),
                Some(service.name.as_str())
            );
            assert_eq!(
                interface_index(&service.name),
                interface_index(&service.device),
                "{service:?}"
            );
        }
        assert_eq!(interface_index("lo0"), Some(1));
        assert_eq!(interface_index("pxmissing0"), None);
        assert_eq!(
            interface_of_index(1).map(|b| b.device),
            Some("lo0".to_owned())
        );
        assert_eq!(
            interface_for_ip(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)).map(|b| b.device),
            Some("lo0".to_owned())
        );
    }
}
