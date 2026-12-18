use crate::{ProbeKey, Received, ReplyKind, packet};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::{
    io,
    mem::MaybeUninit,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::fd::AsRawFd,
    time::Duration,
};
use tokio::io::unix::AsyncFd;

pub(crate) struct IcmpSocket {
    socket: AsyncFd<Socket>,
}
impl IcmpSocket {
    pub fn open(
        target: IpAddr,
        configure: impl FnOnce(&Socket) -> io::Result<()>,
    ) -> io::Result<Self> {
        let protocol = if target.is_ipv4() {
            Protocol::ICMPV4
        } else {
            Protocol::ICMPV6
        };
        // Darwin's ICMP datagram sockets allow sending Echo requests and receiving errors without raw socket privileges.
        #[cfg(target_vendor = "apple")]
        let kind = Type::DGRAM;
        #[cfg(not(target_vendor = "apple"))]
        let kind = Type::RAW;
        let socket = Socket::new(
            Domain::for_address(SocketAddr::new(target, 0)),
            kind,
            Some(protocol),
        )?;
        let any = if target.is_ipv4() {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        };
        socket.bind(&SocketAddr::new(any, 0).into())?;
        configure(&socket)?;
        socket.set_nonblocking(true)?;
        Ok(Self {
            socket: AsyncFd::new(socket)?,
        })
    }
    pub fn set_hop_limit(&self, target: IpAddr, ttl: u8) -> io::Result<()> {
        if target.is_ipv4() {
            self.socket.get_ref().set_ttl_v4(ttl as u32)
        } else {
            self.socket.get_ref().set_unicast_hops_v6(ttl as u32)
        }
    }
    pub fn set_dont_fragment(&self, target: IpAddr) -> io::Result<()> {
        configure_dont_fragment(self.socket.get_ref(), target)
    }
    pub async fn probe(
        &self,
        key: &ProbeKey,
        _deadline: tokio::time::Instant,
    ) -> io::Result<Option<Received>> {
        let bytes = packet::echo_request(key);
        let started = tokio::time::Instant::now();
        if let Err(error) = self.send(key.destination, &bytes).await {
            if error.raw_os_error() == Some(libc::EMSGSIZE) {
                return Ok(Some(Received {
                    address: None,
                    kind: ReplyKind::PacketTooBig { mtu: 0 },
                    rtt: Duration::ZERO,
                    local: true,
                }));
            }
            return Err(error);
        }
        let mut buffer = Box::<[u8]>::new_uninit_slice(65_536);
        let mut count = 0;
        loop {
            let (length, source) = self.receive(&mut buffer).await?;
            // SAFETY: `recv_from` initialized the first `length` bytes of the buffer.
            let bytes = unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), length) };
            if let Some(kind) = packet::parse_reply(bytes, source, key) {
                return Ok(Some(Received {
                    address: Some(source),
                    kind,
                    rtt: started.elapsed(),
                    local: false,
                }));
            }
            count += 1;
            if count % 32 == 0 {
                tokio::task::yield_now().await;
            }
        }
    }
    pub async fn send(&self, target: IpAddr, bytes: &[u8]) -> io::Result<()> {
        let destination = SockAddr::from(SocketAddr::new(target, 0));
        loop {
            let mut ready = self.socket.writable().await?;
            match ready.try_io(|io| io.get_ref().send_to(bytes, &destination)) {
                Ok(Ok(length)) if length == bytes.len() => return Ok(()),
                Ok(Ok(_)) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "partial ICMP datagram",
                    ));
                }
                Ok(Err(error)) if error.kind() == io::ErrorKind::Interrupted => continue,
                Ok(Err(error)) => return Err(error),
                Err(_) => {}
            }
        }
    }
    async fn receive(&self, buffer: &mut [MaybeUninit<u8>]) -> io::Result<(usize, IpAddr)> {
        loop {
            let mut ready = self.socket.readable().await?;
            match ready.try_io(|io| io.get_ref().recv_from(buffer)) {
                Ok(Ok((length, source))) => {
                    let source = source
                        .as_socket()
                        .ok_or_else(|| io::Error::other("invalid ICMP source address"))?
                        .ip();
                    return Ok((length, source));
                }
                Ok(Err(error)) if error.kind() == io::ErrorKind::Interrupted => continue,
                Ok(Err(error)) => return Err(error),
                Err(_) => {}
            }
        }
    }
}

fn configure_dont_fragment(socket: &Socket, target: IpAddr) -> io::Result<()> {
    let fd = socket.as_raw_fd();
    let set = |level: libc::c_int, name: libc::c_int, value: libc::c_int| -> io::Result<()> {
        // SAFETY: `fd` refers to a live socket and `value` is a valid buffer of the specified length.
        let rc = unsafe {
            libc::setsockopt(
                fd,
                level,
                name,
                (&value as *const libc::c_int).cast(),
                std::mem::size_of_val(&value) as libc::socklen_t,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    };
    if target.is_ipv4() {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            // `IP_PMTUDISC_PROBE` sets DF while ignoring potentially stale kernel path MTU cache entries,
            // and still returns `EMSGSIZE` when exceeding the local egress interface MTU.
            match set(
                libc::IPPROTO_IP,
                libc::IP_MTU_DISCOVER,
                libc::IP_PMTUDISC_PROBE,
            ) {
                Ok(()) => Ok(()),
                Err(_) => set(
                    libc::IPPROTO_IP,
                    libc::IP_MTU_DISCOVER,
                    libc::IP_PMTUDISC_DO,
                ),
            }
        }
        #[cfg(any(target_vendor = "apple", target_os = "freebsd"))]
        {
            set(libc::IPPROTO_IP, libc::IP_DONTFRAG, 1)
        }
        #[cfg(not(any(
            target_os = "linux",
            target_os = "android",
            target_vendor = "apple",
            target_os = "freebsd"
        )))]
        {
            let _ = set;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "IPv4 don't-fragment is unsupported on this platform",
            ))
        }
    } else {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            // Linux IPv6 requires both `IPV6_PMTUDISC_PROBE` (bypass cache) and `IPV6_DONTFRAG` (disable local fragmentation).
            match set(
                libc::IPPROTO_IPV6,
                libc::IPV6_MTU_DISCOVER,
                libc::IPV6_PMTUDISC_PROBE,
            ) {
                Ok(()) => {}
                Err(_) => set(
                    libc::IPPROTO_IPV6,
                    libc::IPV6_MTU_DISCOVER,
                    libc::IPV6_PMTUDISC_DO,
                )?,
            }
            set(libc::IPPROTO_IPV6, libc::IPV6_DONTFRAG, 1)
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            #[cfg(any(target_os = "openbsd", target_os = "netbsd"))]
            const IPV6_DONTFRAG: libc::c_int = 62;
            #[cfg(not(any(target_os = "openbsd", target_os = "netbsd")))]
            const IPV6_DONTFRAG: libc::c_int = libc::IPV6_DONTFRAG;
            set(libc::IPPROTO_IPV6, IPV6_DONTFRAG, 1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configures_dont_fragment_for_ipv4_and_ipv6_sockets() {
        for (domain, target) in [
            (Domain::IPV4, IpAddr::V4(Ipv4Addr::LOCALHOST)),
            (Domain::IPV6, IpAddr::V6(Ipv6Addr::LOCALHOST)),
        ] {
            let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP)).unwrap();
            configure_dont_fragment(&socket, target).unwrap();
        }
    }
}
