use super::*;
use hickory_proto::{
    op::ResponseCode,
    serialize::binary::{BinEncodable, BinEncoder},
};
use std::{cell::UnsafeCell, ffi::c_void, sync::Mutex};
use tokio::sync::{OwnedSemaphorePermit, oneshot};
use windows_sys::Win32::{
    Foundation::{DNS_INFO_NO_RECORDS, DNS_REQUEST_PENDING},
    NetworkManagement::Dns::*,
};

struct State {
    query: Message,
    name: Vec<u16>,
    request: UnsafeCell<DNS_QUERY_REQUEST>,
    result: UnsafeCell<DNS_QUERY_RESULT>,
    cancel: UnsafeCell<DNS_QUERY_CANCEL>,
    sender: Mutex<Option<oneshot::Sender<io::Result<Vec<u8>>>>>,
    // Callback holds State; after cancellation, permits are released only when the native query actually finishes.
    _permits: (OwnedSemaphorePermit, OwnedSemaphorePermit),
}
// `result` is written only by the DNS API and read by the callback on completion; cancellation is serialized with completion via the lock.
unsafe impl Send for State {}
unsafe impl Sync for State {}
struct Query(Arc<State>);
impl Drop for Query {
    fn drop(&mut self) {
        let sender = self.0.sender.lock().unwrap();
        if sender.is_some() {
            unsafe {
                DnsCancelQuery(self.0.cancel.get());
            }
        }
    }
}

unsafe extern "system" fn callback(context: *const c_void, result: *mut DNS_QUERY_RESULT) {
    let state = unsafe { Arc::from_raw(context.cast::<State>()) };
    let mut sender = state.sender.lock().unwrap();
    let reply = unsafe { finish(&state.query, &mut *result) };
    if let Some(sender) = sender.take() {
        let _ = sender.send(reply);
    }
}

fn start(
    query: &Message,
    permits: (OwnedSemaphorePermit, OwnedSemaphorePermit),
) -> io::Result<(Query, oneshot::Receiver<io::Result<Vec<u8>>>)> {
    let (sender, receiver) = oneshot::channel();
    let state = Arc::new(State {
        query: query.clone(),
        name: query.queries[0]
            .name()
            .to_ascii()
            .encode_utf16()
            .chain(Some(0))
            .collect(),
        request: UnsafeCell::new(unsafe { std::mem::zeroed() }),
        result: UnsafeCell::new(DNS_QUERY_RESULT {
            Version: DNS_QUERY_RESULTS_VERSION1,
            ..unsafe { std::mem::zeroed() }
        }),
        cancel: UnsafeCell::new(unsafe { std::mem::zeroed() }),
        sender: Mutex::new(Some(sender)),
        _permits: permits,
    });
    let context = Arc::into_raw(state.clone());
    let request = DNS_QUERY_REQUEST {
        Version: DNS_QUERY_REQUEST_VERSION1,
        QueryName: state.name.as_ptr(),
        QueryType: query.queries[0].query_type().into(),
        QueryOptions: DNS_QUERY_STANDARD as u64,
        pQueryCompletionCallback: Some(callback),
        pQueryContext: context.cast_mut().cast(),
        ..unsafe { std::mem::zeroed() }
    };
    // Request, name, result, and cancel handle must live until the completion callback; never pass stack-allocated requests to the async API.
    let status = unsafe {
        state.request.get().write(request);
        DnsQueryEx(state.request.get(), state.result.get(), state.cancel.get())
    };
    if status != DNS_REQUEST_PENDING {
        // Synchronous completion (cache hit, local name, or immediate error) does not invoke the callback.
        if status != 0 {
            unsafe {
                (*state.result.get()).QueryStatus = status;
            }
        }
        unsafe {
            callback(context.cast(), state.result.get());
        }
    }
    Ok((Query(state), receiver))
}

pub(super) async fn exchange(
    query: &Message,
    permits: (OwnedSemaphorePermit, OwnedSemaphorePermit),
) -> io::Result<Vec<u8>> {
    let (_query, receiver) = start(query, permits)?;
    receiver.await.map_err(io::Error::other)?
}

unsafe fn finish(query: &Message, result: &mut DNS_QUERY_RESULT) -> io::Result<Vec<u8>> {
    struct Records(*mut DNS_RECORDA);
    impl Drop for Records {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    DnsFree(self.0.cast(), DnsFreeRecordList);
                }
            }
        }
    }
    let records = Records(result.pQueryRecords);
    result.pQueryRecords = std::ptr::null_mut();
    let code = match result.QueryStatus {
        0 | DNS_INFO_NO_RECORDS => ResponseCode::NoError,
        9001 => ResponseCode::FormErr,
        9002 => ResponseCode::ServFail,
        9003 => ResponseCode::NXDomain,
        9004 => ResponseCode::NotImp,
        9005 => ResponseCode::Refused,
        status => return Err(io::Error::other(format!("system DNS query failed: {status}"))),
    };
    let mut reply = wire::reply(query, code);
    let mut cursor = records.0.cast::<DNS_RECORDW>();
    let mut count = 0;
    while !cursor.is_null() {
        count += 1;
        if count > 4096 {
            return Err(io::Error::other("system DNS response too large"));
        }
        let record = unsafe { &*cursor };
        let section = unsafe { record.Flags.DW } & 3;
        if section != 0 && record.wType != 41 {
            // Do not copy Question or OPT entries as resource records.
            let name = unsafe { wide_name(record.pName)? };
            let bytes = unsafe { rdata(record)? };
            let record = super::record(name, record.wType, 1, record.dwTtl, &bytes)?;
            match section {
                1 => {
                    reply.add_answer(record);
                }
                2 => {
                    reply.authorities.push(record);
                }
                3 => {
                    reply.add_additional(record);
                }
                _ => unreachable!(),
            }
        }
        cursor = record.pNext;
    }
    wire::encode(&reply)
}

unsafe fn wide(pointer: *const u16) -> io::Result<String> {
    if pointer.is_null() {
        return Err(io::Error::other("empty system DNS name"));
    }
    let mut length = 0;
    while length < 65535 && unsafe { *pointer.add(length) } != 0 {
        length += 1;
    }
    if length == 65535 {
        return Err(io::Error::other("system DNS name too long"));
    }
    String::from_utf16(unsafe { std::slice::from_raw_parts(pointer, length) })
        .map_err(io::Error::other)
}
unsafe fn wide_name(pointer: *const u16) -> io::Result<Name> {
    Name::from_utf8(unsafe { wide(pointer)? }).map_err(io::Error::other)
}
unsafe fn emit_name(bytes: &mut Vec<u8>, pointer: *const u16) -> io::Result<()> {
    unsafe { wide_name(pointer)? }
        .emit(&mut BinEncoder::new(bytes))
        .map_err(io::Error::other)
}

/// Converts Windows structured record data back into uncompressed RDATA for validation by the shared parser.
unsafe fn rdata(record: &DNS_RECORDW) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    unsafe {
        match record.wType {
            1 => bytes.extend_from_slice(&record.Data.A.IpAddress.to_ne_bytes()),
            28 => bytes.extend_from_slice(&record.Data.AAAA.Ip6Address.IP6Byte),
            2 | 5 | 12 | 39 => emit_name(&mut bytes, record.Data.PTR.pNameHost)?,
            15 => {
                bytes.extend_from_slice(&record.Data.MX.wPreference.to_be_bytes());
                emit_name(&mut bytes, record.Data.MX.pNameExchange)?;
            }
            6 => {
                let soa = record.Data.SOA;
                emit_name(&mut bytes, soa.pNamePrimaryServer)?;
                emit_name(&mut bytes, soa.pNameAdministrator)?;
                for value in [
                    soa.dwSerialNo,
                    soa.dwRefresh,
                    soa.dwRetry,
                    soa.dwExpire,
                    soa.dwDefaultTtl,
                ] {
                    bytes.extend_from_slice(&value.to_be_bytes());
                }
            }
            33 => {
                let srv = record.Data.SRV;
                for value in [srv.wPriority, srv.wWeight, srv.wPort] {
                    bytes.extend_from_slice(&value.to_be_bytes());
                }
                emit_name(&mut bytes, srv.pNameTarget)?;
            }
            16 => {
                let txt = &record.Data.TXT;
                if txt.dwStringCount > 4096 {
                    return Err(io::Error::other("system DNS TXT record too large"));
                }
                for index in 0..txt.dwStringCount as usize {
                    let text = wide(*txt.pStringArray.as_ptr().add(index))?;
                    bytes.push(u8::try_from(text.len()).map_err(io::Error::other)?);
                    bytes.extend_from_slice(text.as_bytes());
                }
            }
            // v1 queries return unrecognized record types such as SVCB and HTTPS as UNKNOWN.
            64 | 65 => {
                let unknown = &record.Data.UNKNOWN;
                if unknown.dwByteCount > 65535 {
                    return Err(io::Error::other("system DNS record too large"));
                }
                bytes.extend_from_slice(std::slice::from_raw_parts(
                    unknown.bData.as_ptr(),
                    unknown.dwByteCount as usize,
                ));
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("unsupported system DNS record type: {}", record.wType),
                ));
            }
        }
    }
    Ok(bytes)
}

pub(super) fn servers() -> Vec<IpAddr> {
    servers_for_interface(None)
}

pub(super) fn servers_for_interface(interface_index: Option<u32>) -> Vec<IpAddr> {
    use std::ptr;
    use windows_sys::Win32::{
        Foundation::ERROR_BUFFER_OVERFLOW,
        NetworkManagement::IpHelper::{
            GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST, GAA_FLAG_SKIP_UNICAST,
            GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
        },
        Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6},
    };

    const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
    const IF_TYPE_TUNNEL: u32 = 131;

    fn is_windows_placeholder_ipv6(address: IpAddr) -> bool {
        matches!(address, IpAddr::V6(v6) if v6.segments()[0..4] == [0xfec0, 0, 0, 0xffff])
    }

    let mut size = 16 * 1024_u32;
    for _ in 0..3 {
        let mut buffer = vec![0_u64; (size as usize).div_ceil(8)];
        let head = buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        let status = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_UNICAST,
                ptr::null(),
                head,
                &mut size,
            )
        };
        if status == ERROR_BUFFER_OVERFLOW && size <= 256 * 1024 {
            continue;
        }
        if status != 0 {
            return Vec::new();
        }
        let mut bound = Vec::new();
        let mut addresses = Vec::new();
        // Linked lists from GetAdaptersAddresses are read only while the aligned buffer remains alive.
        unsafe {
            let mut next = head;
            while let Some(adapter) = next.as_ref() {
                next = adapter.Next;
                if adapter.OperStatus != 1 {
                    continue;
                }
                let if_index = adapter.Anonymous1.Anonymous.IfIndex;
                let matches_bound = interface_index
                    .is_some_and(|index| if_index == index || adapter.Ipv6IfIndex == index);
                if !matches_bound
                    && (adapter.IfType == IF_TYPE_SOFTWARE_LOOPBACK
                        || adapter.IfType == IF_TYPE_TUNNEL)
                {
                    continue;
                }
                let mut dns = adapter.FirstDnsServerAddress;
                while let Some(server) = dns.as_ref() {
                    dns = server.Next;
                    let socket = server.Address.lpSockaddr;
                    let parsed = match socket.as_ref().map(|addr| addr.sa_family) {
                        Some(AF_INET) => {
                            let address = &*socket.cast::<SOCKADDR_IN>();
                            Some((
                                adapter.Ipv4Metric,
                                IpAddr::from(address.sin_addr.S_un.S_addr.to_ne_bytes()),
                            ))
                        }
                        Some(AF_INET6) => {
                            let address = &*socket.cast::<SOCKADDR_IN6>();
                            Some((
                                adapter.Ipv6Metric,
                                IpAddr::from(address.sin6_addr.u.Byte),
                            ))
                        }
                        _ => None,
                    };
                    if let Some((metric, ip)) = parsed
                        && !is_windows_placeholder_ipv6(ip)
                    {
                        if matches_bound {
                            bound.push((metric, ip));
                        } else {
                            addresses.push((metric, ip));
                        }
                    }
                }
            }
        }
        if !bound.is_empty() {
            bound.sort_by_key(|(metric, _)| *metric);
            return bound.into_iter().map(|(_, address)| address).collect();
        }
        addresses.sort_by_key(|(metric, _)| *metric);
        return addresses.into_iter().map(|(_, address)| address).collect();
    }
    Vec::new()
}
