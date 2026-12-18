use crate::{
    BoxStream, Connecting, ConnectingWithInfo, Datagrams, Exit, Outbound, Target, UdpConnecting,
};
use socket2::SockRef;
use std::{io, sync::Arc};

/// Sets DSCP on the outermost outbound socket while preserving existing exit options and connection properties.
pub struct Marked {
    inner: Arc<dyn Outbound>,
    defaults: Exit,
    physical_only: bool,
}

impl Marked {
    pub fn new(inner: Arc<dyn Outbound>, dscp: u8) -> io::Result<Self> {
        validate(dscp)?;
        Ok(Self {
            inner,
            defaults: Exit {
                dscp: (dscp != 0).then_some(dscp),
                ..Exit::default()
            },
            physical_only: false,
        })
    }

    pub fn with_exit(inner: Arc<dyn Outbound>, defaults: Exit) -> io::Result<Self> {
        if let Some(dscp) = defaults.dscp {
            validate(dscp)?;
        }
        Ok(Self {
            inner,
            defaults,
            physical_only: false,
        })
    }

    /// A proxy or tunnel has already selected its target address family. Its
    /// transport must not inherit the address-family filter of a direct target.
    pub fn with_physical_exit(inner: Arc<dyn Outbound>, defaults: Exit) -> io::Result<Self> {
        let mut marked = Self::with_exit(inner, defaults)?;
        marked.physical_only = true;
        Ok(marked)
    }

    fn exit(&self, exit: Exit) -> Exit {
        let mut exit = exit.with_defaults(self.defaults);
        if self.physical_only {
            exit.target_family = None;
        }
        exit
    }
}

impl Outbound for Marked {
    fn connect_tcp<'a>(&'a self, target: &'a Target, exit: Exit) -> Connecting<'a> {
        self.inner.connect_tcp(target, self.exit(exit))
    }

    fn connect_tcp_with_info<'a>(
        &'a self,
        target: &'a Target,
        exit: Exit,
    ) -> ConnectingWithInfo<'a, BoxStream> {
        self.inner.connect_tcp_with_info(target, self.exit(exit))
    }

    fn connect_tcp_with_initial<'a>(
        &'a self,
        target: &'a Target,
        exit: Exit,
        initial: &'a [u8],
    ) -> ConnectingWithInfo<'a, BoxStream> {
        self.inner
            .connect_tcp_with_initial(target, self.exit(exit), initial)
    }

    fn connect_udp_target<'a>(
        &'a self,
        target: &'a Target,
        exit: Exit,
    ) -> ConnectingWithInfo<'a, Box<dyn Datagrams>> {
        self.inner.connect_udp_target(target, self.exit(exit))
    }

    fn udp_session<'a>(&'a self, exit: Exit) -> UdpConnecting<'a> {
        self.inner.udp_session(self.exit(exit))
    }

    fn udp_session_with_info<'a>(
        &'a self,
        exit: Exit,
    ) -> ConnectingWithInfo<'a, Box<dyn Datagrams>> {
        self.inner.udp_session_with_info(self.exit(exit))
    }
}

fn validate(dscp: u8) -> io::Result<()> {
    if dscp > 63 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "bypass mark must be an integer between 0 and 63",
        ));
    }
    Ok(())
}

/// Preserves ECN; QUIC senders may provide the actual ECN value for the datagram.
pub fn set_dscp(socket: &SockRef<'_>, dscp: u8, ecn: Option<u8>) -> io::Result<()> {
    validate(dscp)?;
    let ipv4 = is_ipv4(socket)?;
    // Windows rejects non-zero ECN bits via TOS/TCLASS (WSAEINVAL), so write DSCP only.
    let ecn = if cfg!(windows) {
        0
    } else {
        match ecn {
            Some(value) => u32::from(value),
            None if ipv4 => socket.tos_v4()?,
            None => tclass_v6(socket)?,
        }
    };
    let value = (u32::from(dscp) << 2) | (ecn & 3);
    if ipv4 {
        #[cfg(windows)]
        {
            // Windows returns WSAENOPROTOOPT (10042) when setting TOS via setsockopt(IPPROTO_IP, IP_TOS).
            match socket.set_tos_v4(value) {
                Ok(()) => Ok(()),
                Err(e) if e.raw_os_error() == Some(10042) => Ok(()),
                Err(e) => Err(e),
            }
        }
        #[cfg(not(windows))]
        socket.set_tos_v4(value)
    } else {
        set_tclass_v6(socket, value)
    }
}

#[cfg(unix)]
fn is_ipv4(socket: &SockRef<'_>) -> io::Result<bool> {
    Ok(socket.local_addr()?.is_ipv4())
}

/// Exit marks are applied before binding and connecting; Windows returns WSAEINVAL when querying
/// the local address of an unbound socket, so determine the address family from protocol info.
#[cfg(windows)]
fn is_ipv4(socket: &SockRef<'_>) -> io::Result<bool> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, SO_PROTOCOL_INFOW, SOL_SOCKET, WSAGetLastError, WSAPROTOCOL_INFOW, getsockopt,
    };
    // SAFETY: WSAPROTOCOL_INFOW is a plain data struct and all-zeroes is a valid bit pattern.
    let mut info: WSAPROTOCOL_INFOW = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of_val(&info) as i32;
    // SAFETY: Buffer and length are valid, and the socket remains open for the duration of the call.
    if unsafe {
        getsockopt(
            socket.as_raw_socket() as usize,
            SOL_SOCKET,
            SO_PROTOCOL_INFOW,
            (&mut info as *mut WSAPROTOCOL_INFOW).cast(),
            &mut length,
        )
    } != 0
    {
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    Ok(info.iAddressFamily == i32::from(AF_INET))
}

#[cfg(all(unix, not(target_os = "ios")))]
fn tclass_v6(socket: &SockRef<'_>) -> io::Result<u32> {
    socket.tclass_v6()
}

#[cfg(all(unix, not(target_os = "ios")))]
fn set_tclass_v6(socket: &SockRef<'_>, value: u32) -> io::Result<()> {
    socket.set_tclass_v6(value)
}

#[cfg(target_os = "ios")]
fn tclass_v6(socket: &SockRef<'_>) -> io::Result<u32> {
    use std::os::fd::AsRawFd;

    let mut value: libc::c_int = 0;
    let mut length = std::mem::size_of_val(&value) as libc::socklen_t;
    // SAFETY: The socket remains open and the option buffer is writable.
    let result = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_IPV6,
            libc::IPV6_TCLASS,
            (&mut value as *mut libc::c_int).cast(),
            &mut length,
        )
    };
    if result == 0 {
        Ok(value as u32)
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(target_os = "ios")]
fn set_tclass_v6(socket: &SockRef<'_>, value: u32) -> io::Result<()> {
    use std::os::fd::AsRawFd;

    let value = value as libc::c_int;
    // SAFETY: The socket remains open and the option buffer is readable.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_IPV6,
            libc::IPV6_TCLASS,
            (&value as *const libc::c_int).cast(),
            std::mem::size_of_val(&value) as libc::socklen_t,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(windows)]
fn tclass_v6(socket: &SockRef<'_>) -> io::Result<u32> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        IPPROTO_IPV6, IPV6_TCLASS, WSAGetLastError, getsockopt,
    };
    let mut value: i32 = 0;
    let mut length = std::mem::size_of_val(&value) as i32;
    // SAFETY: Buffer and length are valid, and the socket remains open for the duration of the call.
    if unsafe {
        getsockopt(
            socket.as_raw_socket() as usize,
            IPPROTO_IPV6,
            IPV6_TCLASS,
            (&mut value as *mut i32).cast(),
            &mut length,
        )
    } != 0
    {
        let error = unsafe { WSAGetLastError() };
        if error == 10042 {
            Ok(0)
        } else {
            Err(io::Error::from_raw_os_error(error))
        }
    } else {
        Ok(value as u32)
    }
}

#[cfg(windows)]
fn set_tclass_v6(socket: &SockRef<'_>, value: u32) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        IPPROTO_IPV6, IPV6_TCLASS, WSAGetLastError, setsockopt,
    };
    let value = value as i32;
    // SAFETY: Value buffer and length are valid, and the socket remains open for the duration of the call.
    if unsafe {
        setsockopt(
            socket.as_raw_socket() as usize,
            IPPROTO_IPV6,
            IPV6_TCLASS,
            (&value as *const i32).cast(),
            std::mem::size_of_val(&value) as i32,
        )
    } != 0
    {
        let error = unsafe { WSAGetLastError() };
        if error == 10042 {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(error))
        }
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use socket2::{Domain, Protocol, Socket, Type};

    #[test]
    fn physical_proxy_transport_does_not_inherit_a_direct_target_filter() {
        let defaults = Exit {
            dscp: Some(8),
            source_ipv4: Some(std::net::Ipv4Addr::LOCALHOST),
            ..Exit::default()
        };
        let incoming = Exit {
            target_family: Some(config_model::TargetFamily::Ipv4),
            ..Exit::default()
        };
        let direct = Marked::with_exit(Arc::new(crate::Direct), defaults).unwrap();
        let proxy = Marked::with_physical_exit(Arc::new(crate::Direct), defaults).unwrap();
        assert_eq!(direct.exit(incoming).target_family, incoming.target_family);
        assert_eq!(proxy.exit(incoming).target_family, None);
        assert_eq!(proxy.exit(incoming).source_ipv4, defaults.source_ipv4);
        assert_eq!(proxy.exit(incoming).dscp, defaults.dscp);
    }

    #[test]
    fn dscp_preserves_ecn_for_both_ip_families() {
        for ipv4 in [true, false] {
            let socket = Socket::new(
                if ipv4 { Domain::IPV4 } else { Domain::IPV6 },
                Type::DGRAM,
                Some(Protocol::UDP),
            )
            .unwrap();
            for ecn in 0..=3 {
                for dscp in [0, 7, 63] {
                    let socket = SockRef::from(&socket);
                    set_dscp(&socket, 0, Some(ecn)).unwrap();
                    set_dscp(&socket, dscp, None).unwrap();
                    #[cfg(windows)]
                    continue;
                    #[cfg(not(windows))]
                    {
                        let value = if ipv4 {
                            socket.tos_v4().unwrap()
                        } else {
                            tclass_v6(&socket).unwrap()
                        };
                        assert_eq!(value, (u32::from(dscp) << 2) | u32::from(ecn));
                    }
                }
            }
            assert!(set_dscp(&SockRef::from(&socket), 64, None).is_err());
        }
    }
}
