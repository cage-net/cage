//! Native Windows IP Helper ICMP. Synchronous calls run only inside bounded blocking tasks.
//! Buffers and handles are owned by that task until the syscall returns, so cancellation never frees memory still in use by the kernel.
use crate::{ProbeKey, Received, ReplyKind};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ptr,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
    time::Duration,
};
use tokio::{sync::Semaphore, time::Instant};
use windows_sys::Win32::{
    Foundation::{GetLastError, HANDLE, INVALID_HANDLE_VALUE},
    NetworkManagement::IpHelper::{
        ICMP_ECHO_REPLY, ICMPV6_ECHO_REPLY_LH, IP_BAD_ROUTE, IP_DEST_HOST_UNREACHABLE,
        IP_DEST_NET_UNREACHABLE, IP_DEST_PORT_UNREACHABLE, IP_DEST_PROT_UNREACHABLE, IP_FLAG_DF,
        IP_OPTION_INFORMATION, IP_PACKET_TOO_BIG, IP_PARAM_PROBLEM, IP_REQ_TIMED_OUT, IP_SUCCESS,
        IP_TTL_EXPIRED_TRANSIT, Icmp6CreateFile, Icmp6SendEcho2, IcmpCloseHandle, IcmpCreateFile,
        IcmpSendEcho,
    },
    Networking::WinSock::{AF_INET6, IN6_ADDR, IN6_ADDR_0, SOCKADDR_IN6},
};

static SLOTS: OnceLock<Arc<Semaphore>> = OnceLock::new();
pub(crate) struct IcmpSocket {
    ttl: AtomicU8,
    dont_fragment: AtomicBool,
}
struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            IcmpCloseHandle(self.0);
        }
    }
}
struct Cancel(Arc<AtomicBool>);
impl Drop for Cancel {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}
impl IcmpSocket {
    pub fn open() -> Self {
        Self {
            ttl: AtomicU8::new(1),
            dont_fragment: AtomicBool::new(false),
        }
    }
    pub fn set_hop_limit(&self, _: IpAddr, ttl: u8) -> io::Result<()> {
        self.ttl.store(ttl, Ordering::Relaxed);
        Ok(())
    }
    pub fn set_dont_fragment(&self, _: IpAddr) -> io::Result<()> {
        self.dont_fragment.store(true, Ordering::Relaxed);
        Ok(())
    }
    pub async fn probe(&self, key: &ProbeKey, deadline: Instant) -> io::Result<Option<Received>> {
        let slots = SLOTS.get_or_init(|| Arc::new(Semaphore::new(2))).clone();
        let permit = slots
            .acquire_owned()
            .await
            .map_err(|_| io::Error::other("ICMP worker unavailable"))?;
        let destination = key.destination;
        let nonce = key.nonce;
        let payload_len = key.payload_len.max(nonce.len());
        let ttl = self.ttl.load(Ordering::Relaxed);
        let dont_fragment = self.dont_fragment.load(Ordering::Relaxed);
        let cancelled = Arc::new(AtomicBool::new(false));
        let _cancel = Cancel(cancelled.clone());
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            if cancelled.load(Ordering::Acquire) || Instant::now() >= deadline {
                return Ok(None);
            }
            let timeout = deadline
                .saturating_duration_since(Instant::now())
                .as_millis()
                .clamp(1, 10000) as u32;
            send(
                destination,
                ttl,
                dont_fragment,
                nonce,
                payload_len,
                timeout,
                &cancelled,
            )
        })
        .await
        .map_err(|_| io::Error::other("ICMP worker interrupted"))?
    }
}
fn status_kind(status: u32) -> io::Result<Option<ReplyKind>> {
    Ok(match status {
        IP_SUCCESS => Some(ReplyKind::EchoReply),
        IP_TTL_EXPIRED_TRANSIT => Some(ReplyKind::TimeExceeded),
        IP_REQ_TIMED_OUT => None,
        IP_PACKET_TOO_BIG => Some(ReplyKind::PacketTooBig { mtu: 0 }),
        IP_DEST_NET_UNREACHABLE
        | IP_DEST_HOST_UNREACHABLE
        | IP_DEST_PROT_UNREACHABLE
        | IP_DEST_PORT_UNREACHABLE
        | IP_PARAM_PROBLEM
        | IP_BAD_ROUTE => Some(ReplyKind::NetworkError { status }),
        _ => return Err(io::Error::from_raw_os_error(status as i32)),
    })
}
fn send(
    destination: IpAddr,
    ttl: u8,
    dont_fragment: bool,
    nonce: [u8; 8],
    payload_len: usize,
    timeout: u32,
    cancelled: &AtomicBool,
) -> io::Result<Option<Received>> {
    let request_len = u16::try_from(payload_len)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "ICMP payload too large"))?;
    let mut payload = vec![0u8; payload_len];
    payload[..nonce.len()].copy_from_slice(&nonce);
    // SAFETY: The handle is used only within this blocking call, closed before returning, and never shared across threads.
    let raw = unsafe {
        if destination.is_ipv4() {
            IcmpCreateFile()
        } else {
            Icmp6CreateFile()
        }
    };
    if raw == INVALID_HANDLE_VALUE || raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    let handle = Handle(raw);
    let options = IP_OPTION_INFORMATION {
        Ttl: ttl,
        Tos: 0,
        Flags: if dont_fragment { IP_FLAG_DF as u8 } else { 0 },
        OptionsSize: 0,
        OptionsData: ptr::null_mut(),
    };
    // A `usize` buffer guarantees alignment for C reply structs, with capacity for the reply header, full echo payload, and extra error data.
    let header_bytes =
        std::mem::size_of::<ICMP_ECHO_REPLY>().max(std::mem::size_of::<ICMPV6_ECHO_REPLY_LH>());
    let buffer_bytes = (header_bytes + payload.len() + 256).max(2048);
    let mut buffer = vec![0usize; buffer_bytes.div_ceil(std::mem::size_of::<usize>())];
    let pointer = buffer.as_mut_ptr().cast::<core::ffi::c_void>();
    let size = (buffer.len() * std::mem::size_of::<usize>()) as u32;
    if cancelled.load(Ordering::Acquire) {
        return Ok(None);
    }
    let (count, source, status, rtt) = match destination {
        IpAddr::V4(ip) => {
            // SAFETY: All pointers reference valid structs and buffers that remain alive until the synchronous call returns.
            let count = unsafe {
                IcmpSendEcho(
                    handle.0,
                    u32::from_ne_bytes(ip.octets()),
                    payload.as_ptr().cast(),
                    request_len,
                    &options,
                    pointer,
                    size,
                    timeout,
                )
            };
            if count == 0 {
                return no_reply();
            }
            // SAFETY: A non-zero return indicates at least one `ICMP_ECHO_REPLY` in the buffer, which has sufficient capacity and alignment.
            let reply = unsafe { ptr::read(pointer.cast::<ICMP_ECHO_REPLY>()) };
            if reply.Status == IP_SUCCESS {
                let address = reply.Data as usize;
                let begin = pointer as usize;
                let end = begin + size as usize;
                if reply.DataSize < request_len
                    || address < begin
                    || address
                        .checked_add(reply.DataSize as usize)
                        .is_none_or(|last| last > end)
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid ICMP reply payload",
                    ));
                }
                // SAFETY: Verified above that the OS-returned payload pointer lies within the reply buffer with at least `nonce.len()` bytes.
                if unsafe { std::slice::from_raw_parts(reply.Data.cast::<u8>(), nonce.len()) }
                    != nonce
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "ICMP reply payload mismatch",
                    ));
                }
            }
            (
                count,
                IpAddr::V4(Ipv4Addr::from(reply.Address.to_ne_bytes())),
                reply.Status,
                reply.RoundTripTime,
            )
        }
        IpAddr::V6(ip) => {
            // SAFETY: An all-zero `SOCKADDR_IN6` represents the IPv6 unspecified address and port 0 before setting the address family.
            let mut source: SOCKADDR_IN6 = unsafe { std::mem::zeroed() };
            source.sin6_family = AF_INET6;
            let mut target = source;
            target.sin6_addr = IN6_ADDR {
                u: IN6_ADDR_0 { Byte: ip.octets() },
            };
            // With null Event/APC, the call completes synchronously; request and reply buffers stay owned by this blocking task.
            let count = unsafe {
                Icmp6SendEcho2(
                    handle.0,
                    ptr::null_mut(),
                    None,
                    ptr::null(),
                    &source,
                    &target,
                    payload.as_ptr().cast(),
                    request_len,
                    &options,
                    pointer,
                    size,
                    timeout,
                )
            };
            if count == 0 {
                return no_reply();
            }
            // SAFETY: After a successful synchronous call, the buffer begins with an `ICMPV6_ECHO_REPLY_LH`.
            let reply = unsafe { ptr::read(pointer.cast::<ICMPV6_ECHO_REPLY_LH>()) };
            let words = reply.Address.sin6_addr; // Copy packed field by value to avoid creating an unaligned reference.
            let mut octets = [0; 16];
            for (index, word) in words.into_iter().enumerate() {
                octets[index * 2..index * 2 + 2].copy_from_slice(&word.to_ne_bytes());
            }
            (
                count,
                IpAddr::V6(Ipv6Addr::from(octets)),
                reply.Status,
                reply.RoundTripTime,
            )
        }
    };
    let _ = count;
    let Some(kind) = status_kind(status)? else {
        return Ok(None);
    };
    let local = matches!(kind, ReplyKind::PacketTooBig { .. }) && source.is_unspecified();
    let address = (!source.is_unspecified()).then_some(source);
    if (!local && address.is_none()) || (kind == ReplyKind::EchoReply && address != Some(destination))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ICMP source mismatch",
        ));
    }
    Ok(Some(Received {
        address,
        kind,
        rtt: Duration::from_millis(rtt as u64),
        local,
    }))
}
fn no_reply() -> io::Result<Option<Received>> {
    // SAFETY: Read the thread-local error immediately after the failed native call without yielding across async tasks.
    let error = unsafe { GetLastError() };
    if error == IP_REQ_TIMED_OUT {
        Ok(None)
    } else if error == IP_PACKET_TOO_BIG {
        Ok(Some(Received {
            address: None,
            kind: ReplyKind::PacketTooBig { mtu: 0 },
            rtt: Duration::ZERO,
            local: true,
        }))
    } else {
        Err(io::Error::from_raw_os_error(error as i32))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn windows_ip_status_is_not_confused_with_a_successful_echo_reply() {
        assert_eq!(status_kind(IP_SUCCESS).unwrap(), Some(ReplyKind::EchoReply));
        assert_eq!(
            status_kind(IP_TTL_EXPIRED_TRANSIT).unwrap(),
            Some(ReplyKind::TimeExceeded)
        );
        assert_eq!(status_kind(IP_REQ_TIMED_OUT).unwrap(), None);
        assert_eq!(
            status_kind(IP_PACKET_TOO_BIG).unwrap(),
            Some(ReplyKind::PacketTooBig { mtu: 0 })
        );
        assert_eq!(
            status_kind(IP_DEST_HOST_UNREACHABLE).unwrap(),
            Some(ReplyKind::NetworkError {
                status: IP_DEST_HOST_UNREACHABLE
            })
        );
        assert_eq!(status_kind(11050).unwrap_err().raw_os_error(), Some(11050));
    }
}
