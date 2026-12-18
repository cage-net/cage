use super::*;
use hickory_proto::op::ResponseCode;
use std::{
    ffi::{CStr, CString, c_char, c_void},
    os::fd::{AsRawFd, RawFd},
};
use tokio::io::unix::AsyncFd;

type ServiceRef = *mut c_void;
type Callback = unsafe extern "C" fn(
    ServiceRef,
    u32,
    u32,
    i32,
    *const c_char,
    u16,
    u16,
    u16,
    *const c_void,
    u32,
    *mut c_void,
);
// macOS DNS-SD symbols are exported by libSystem.
#[link(name = "System")]
unsafe extern "C" {
    fn DNSServiceQueryRecord(
        service: *mut ServiceRef,
        flags: u32,
        interface: u32,
        name: *const c_char,
        kind: u16,
        class: u16,
        callback: Callback,
        context: *mut c_void,
    ) -> i32;
    fn DNSServiceRefSockFD(service: ServiceRef) -> i32;
    fn DNSServiceProcessResult(service: ServiceRef) -> i32;
    fn DNSServiceRefDeallocate(service: ServiceRef);
}

struct State {
    reply: Message,
    done: bool,
    error: Option<io::Error>,
}
struct Query {
    service: ServiceRef,
    // Box keeps the address stable after registering the callback; deallocate the native query before dropping state.
    state: Box<State>,
}
// DNSServiceRef is accessed serially within this future, and callbacks run synchronously during ProcessResult.
unsafe impl Send for Query {}
unsafe impl Sync for Query {}
impl AsRawFd for Query {
    fn as_raw_fd(&self) -> RawFd {
        unsafe { DNSServiceRefSockFD(self.service) }
    }
}
impl Drop for Query {
    fn drop(&mut self) {
        unsafe {
            DNSServiceRefDeallocate(self.service);
        }
    }
}

unsafe extern "C" fn callback(
    _: ServiceRef,
    flags: u32,
    _: u32,
    error: i32,
    name: *const c_char,
    kind: u16,
    class: u16,
    length: u16,
    data: *const c_void,
    ttl: u32,
    context: *mut c_void,
) {
    let state = unsafe { &mut *context.cast::<State>() };
    if state.error.is_some() {
        return;
    }
    if error == -65554 {
        // NoSuchRecord does not distinguish NXDOMAIN from NODATA; conservatively return an empty NOERROR answer.
        state.done = true;
        return;
    }
    if error != 0 {
        state.error = Some(io::Error::other(format!("system DNS query failed: {error}")));
        state.done = true;
        return;
    }
    if flags & 2 != 0 {
        // Add flag; remove events do not constitute a query result.
        let result = (|| {
            if name.is_null() || (length != 0 && data.is_null()) {
                return Err(io::Error::other("invalid system DNS record"));
            }
            let name = unsafe { CStr::from_ptr(name) }
                .to_str()
                .map_err(io::Error::other)?;
            let name = Name::from_utf8(name).map_err(io::Error::other)?;
            let bytes = if length == 0 {
                &[][..]
            } else {
                unsafe { std::slice::from_raw_parts(data.cast::<u8>(), length as usize) }
            };
            super::record(name, kind, class, ttl, bytes)
        })();
        match result {
            Ok(record) => {
                if !state.reply.answers.contains(&record) {
                    state.reply.add_answer(record);
                }
                // Keep record count and memory bounded; oversized results fall back to another upstream.
                if state.reply.answers.len() > 4096 {
                    state.error = Some(io::Error::other("system DNS response too large"));
                }
            }
            Err(error) => state.error = Some(error),
        }
        state.done = flags & 1 == 0
            && state.reply.answers.iter().any(|record| {
                let requested = state.reply.queries[0].query_type();
                requested == RecordType::ANY || record.record_type() == requested
            }); // Intermediate CNAME results must continue waiting for the target record.
    }
}

fn start(query: &Message) -> io::Result<AsyncFd<Query>> {
    let question = &query.queries[0];
    let name = CString::new(question.name().to_ascii()).map_err(io::Error::other)?;
    let mut state = Box::new(State {
        reply: wire::reply(query, ResponseCode::NoError),
        done: false,
        error: None,
    });
    let mut service = std::ptr::null_mut();
    // ReturnIntermediates delivers negative results and CNAMEs; Timeout prevents native queries from hanging indefinitely.
    let status = unsafe {
        DNSServiceQueryRecord(
            &mut service,
            0x1000 | 0x10000,
            0,
            name.as_ptr(),
            question.query_type().into(),
            1,
            callback,
            (&mut *state as *mut State).cast(),
        )
    };
    if status != 0 {
        return Err(io::Error::other(format!("system DNS query failed: {status}")));
    }
    AsyncFd::new(Query { service, state })
}

pub(super) async fn exchange(query: &Message) -> io::Result<Vec<u8>> {
    let mut socket = start(query)?;
    loop {
        let mut ready = socket.readable_mut().await?;
        let query = ready.get_inner_mut();
        let status = unsafe { DNSServiceProcessResult(query.service) };
        if status != 0 {
            return Err(io::Error::other(format!("system DNS query failed: {status}")));
        }
        if let Some(error) = query.state.error.take() {
            return Err(error);
        }
        if query.state.done {
            return wire::encode(&query.state.reply);
        }
        ready.clear_ready();
    }
}

pub(super) fn servers() -> Vec<IpAddr> {
    servers_for_interface(None)
}

pub(super) fn servers_for_interface(interface_index: Option<u32>) -> Vec<IpAddr> {
    use core_foundation::{
        array::CFArray,
        base::{CFType, CFTypeRef, TCFType},
        dictionary::CFDictionary,
        string::{CFString, CFStringRef},
    };
    use std::ptr;

    #[link(name = "SystemConfiguration", kind = "framework")]
    unsafe extern "C" {
        fn SCDynamicStoreCreate(
            allocator: CFTypeRef,
            name: CFStringRef,
            callout: *const c_void,
            context: *mut c_void,
        ) -> CFTypeRef;
        fn SCDynamicStoreCopyKeyList(store: CFTypeRef, pattern: CFStringRef) -> CFTypeRef;
        fn SCDynamicStoreCopyValue(store: CFTypeRef, key: CFStringRef) -> CFTypeRef;
    }

    fn read_dict(store: CFTypeRef, key: &str) -> Option<CFDictionary> {
        let key = CFString::new(key);
        let value = unsafe { SCDynamicStoreCopyValue(store, key.as_concrete_TypeRef()) };
        if value.is_null() {
            return None;
        }
        unsafe { CFType::wrap_under_create_rule(value) }.downcast::<CFDictionary>()
    }

    fn dict_string(dict: &CFDictionary, field: &str) -> Option<String> {
        let key = CFString::new(field);
        let value = dict.find(key.as_CFTypeRef())?;
        unsafe { CFType::wrap_under_get_rule(*value) }
            .downcast::<CFString>()
            .map(|value| value.to_string())
    }

    fn dns_addresses(store: CFTypeRef, key: &str) -> Vec<IpAddr> {
        let Some(dictionary) = read_dict(store, key) else {
            return Vec::new();
        };
        let field = CFString::from_static_string("ServerAddresses");
        let Some(addresses) = dictionary.find(field.as_CFTypeRef()) else {
            return Vec::new();
        };
        let Some(addresses) =
            (unsafe { CFType::wrap_under_get_rule(*addresses) }).downcast::<CFArray>()
        else {
            return Vec::new();
        };
        addresses
            .iter()
            .filter_map(|address| {
                let address =
                    unsafe { CFType::wrap_under_get_rule(*address) }.downcast::<CFString>()?;
                address.to_string().parse().ok()
            })
            .collect()
    }

    fn service_dns(store: CFTypeRef, service_id: &str) -> Vec<IpAddr> {
        let mut servers = dns_addresses(store, &format!("Setup:/Network/Service/{service_id}/DNS"));
        servers.extend(dns_addresses(
            store,
            &format!("State:/Network/Service/{service_id}/DNS"),
        ));
        servers
    }

    fn is_virtual_interface(name: &str) -> bool {
        name.starts_with("utun")
            || name.starts_with("lo")
            || name.starts_with("awdl")
            || name.starts_with("llw")
            || name.starts_with("ipsec")
            || name.starts_with("ppp")
    }

    fn copy_service_keys(store: CFTypeRef) -> Vec<String> {
        let pattern = CFString::from_static_string("State:/Network/Service/[^/]+/(IPv4|IPv6)");
        let raw = unsafe { SCDynamicStoreCopyKeyList(store, pattern.as_concrete_TypeRef()) };
        if raw.is_null() {
            return Vec::new();
        }
        let Some(array) = (unsafe { CFType::wrap_under_create_rule(raw) }).downcast::<CFArray>()
        else {
            return Vec::new();
        };
        array
            .iter()
            .filter_map(|item| {
                unsafe { CFType::wrap_under_get_rule(*item) }
                    .downcast::<CFString>()
                    .map(|value| value.to_string())
            })
            .collect()
    }

    let store_name = CFString::from_static_string("cage-dns");
    let raw_store = unsafe {
        SCDynamicStoreCreate(
            ptr::null(),
            store_name.as_concrete_TypeRef(),
            ptr::null(),
            ptr::null_mut(),
        )
    };
    let _owned_store = if raw_store.is_null() {
        None
    } else {
        Some(unsafe { CFType::wrap_under_create_rule(raw_store) })
    };
    let store = raw_store;

    if let Some(device) =
        interface_index.and_then(|idx| outbound::interfaces::interface_of_index(idx).map(|b| b.device))
    {
        let mut matched = Vec::new();
        for key in copy_service_keys(store) {
            let Some(dict) = read_dict(store, &key) else {
                continue;
            };
            if dict_string(&dict, "InterfaceName").as_deref() != Some(device.as_str()) {
                continue;
            }
            if let Some(service_id) = key
                .strip_prefix("State:/Network/Service/")
                .and_then(|rest| rest.split('/').next())
            {
                matched.extend(service_dns(store, service_id));
            }
        }
        if !matched.is_empty() {
            return matched;
        }
    }

    // Prefer DNS from the non-virtual primary service so VPN overrides on Global/DNS do not loop back to a virtual address.
    let mut primary = Vec::new();
    for global_key in ["State:/Network/Global/IPv4", "State:/Network/Global/IPv6"] {
        let Some(dict) = read_dict(store, global_key) else {
            continue;
        };
        if dict_string(&dict, "PrimaryInterface")
            .as_deref()
            .is_some_and(is_virtual_interface)
        {
            continue;
        }
        if let Some(service_id) = dict_string(&dict, "PrimaryService") {
            primary.extend(service_dns(store, &service_id));
        }
    }
    if !primary.is_empty() {
        return primary;
    }

    let mut physical = Vec::new();
    for key in copy_service_keys(store) {
        let Some(dict) = read_dict(store, &key) else {
            continue;
        };
        if dict_string(&dict, "InterfaceName")
            .as_deref()
            .is_none_or(is_virtual_interface)
        {
            continue;
        }
        if let Some(service_id) = key
            .strip_prefix("State:/Network/Service/")
            .and_then(|rest| rest.split('/').next())
        {
            physical.extend(service_dns(store, service_id));
        }
    }
    if !physical.is_empty() {
        return physical;
    }

    dns_addresses(store, "State:/Network/Global/DNS")
}
