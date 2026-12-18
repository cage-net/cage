//! DSCP marking on the native send path: every datagram, including each GSO or batched segment,
//! must carry `(dscp << 2) | ecn` and its exact payload.
#![cfg(any(unix, windows))]

#[cfg(unix)]
use std::os::fd::AsRawFd;
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6, UdpSocket},
    time::Duration,
};

use quinn_udp::{EcnCodepoint, SendStats, Transmit, UdpSocketState};
use socket2::{Domain, Protocol, Socket, Type};

const SEGMENT: usize = 1200;
/// Windows rejects sending CE (WSAEINVAL) regardless of DSCP; QUIC senders only use ECT codepoints
#[cfg(unix)]
const ECNS: &[Option<EcnCodepoint>] = &[
    None,
    Some(EcnCodepoint::Ect0),
    Some(EcnCodepoint::Ect1),
    Some(EcnCodepoint::Ce),
];
#[cfg(windows)]
const ECNS: &[Option<EcnCodepoint>] = &[None, Some(EcnCodepoint::Ect0), Some(EcnCodepoint::Ect1)];
#[cfg(unix)]
const EMSGSIZE: i32 = libc::EMSGSIZE;
#[cfg(windows)]
const EMSGSIZE: i32 = windows_sys::Win32::Networking::WinSock::WSAEMSGSIZE;

fn receiver(ip: IpAddr) -> UdpSocket {
    let socket = UdpSocket::bind((ip, 0)).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    #[cfg(unix)]
    if ip.is_ipv4() {
        socket2::SockRef::from(&socket)
            .set_recv_tos_v4(true)
            .unwrap();
    } else {
        socket2::SockRef::from(&socket)
            .set_recv_tclass_v6(true)
            .unwrap();
    }
    #[cfg(windows)]
    windows_recv::enable(&socket, ip.is_ipv4());
    socket
}

#[cfg(windows)]
use windows_recv::recv_class;

/// Receives one datagram and the traffic class it arrived with
#[cfg(unix)]
fn recv_class(socket: &UdpSocket) -> (Vec<u8>, u8) {
    let mut payload = vec![0u8; u16::MAX as usize];
    let mut iov = libc::iovec {
        iov_base: payload.as_mut_ptr().cast(),
        iov_len: payload.len(),
    };
    // A cmsghdr array keeps the control buffer aligned
    let mut control: [libc::cmsghdr; 8] = unsafe { std::mem::zeroed() };
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = &mut iov;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = std::mem::size_of_val(&control) as _;
    let count = unsafe { libc::recvmsg(socket.as_raw_fd(), &mut message, 0) };
    assert!(count >= 0, "recvmsg: {}", io::Error::last_os_error());
    payload.truncate(count as usize);
    unsafe {
        let mut header = libc::CMSG_FIRSTHDR(&message);
        while !header.is_null() {
            let h = &*header;
            if (h.cmsg_level == libc::IPPROTO_IP
                && (h.cmsg_type == libc::IP_TOS || h.cmsg_type == libc::IP_RECVTOS))
                || (h.cmsg_level == libc::IPPROTO_IPV6 && h.cmsg_type == libc::IPV6_TCLASS)
            {
                let data = libc::CMSG_DATA(header);
                let length = h.cmsg_len as usize - libc::CMSG_LEN(0) as usize;
                let class = if length >= 4 {
                    std::ptr::read_unaligned(data.cast::<libc::c_int>()) as u8
                } else {
                    *data
                };
                return (payload, class);
            }
            header = libc::CMSG_NXTHDR(&message, header);
        }
    }
    panic!("no TOS/TCLASS control message received");
}

#[cfg(windows)]
mod windows_recv {
    use std::{mem, net::UdpSocket, os::windows::io::AsRawSocket, ptr};

    use windows_sys::Win32::Networking::WinSock::{
        CMSGHDR, IP_RECVTOS, IP_TOS, IPPROTO_IP, IPPROTO_IPV6, IPV6_RECVTCLASS, IPV6_TCLASS,
        LPFN_WSARECVMSG, SIO_GET_EXTENSION_FUNCTION_POINTER, SOCKADDR_INET, WSABUF,
        WSAID_WSARECVMSG, WSAIoctl, WSAMSG, setsockopt,
    };

    pub(super) fn enable(socket: &UdpSocket, ipv4: bool) {
        let (level, name) = if ipv4 {
            (IPPROTO_IP, IP_RECVTOS)
        } else {
            (IPPROTO_IPV6, IPV6_RECVTCLASS)
        };
        let on: u32 = 1;
        let rc = unsafe {
            setsockopt(
                socket.as_raw_socket() as usize,
                level,
                name,
                (&on as *const u32).cast(),
                4,
            )
        };
        assert_eq!(rc, 0, "{}", std::io::Error::last_os_error());
    }

    /// Receives one datagram and the traffic class it arrived with
    pub(super) fn recv_class(socket: &UdpSocket) -> (Vec<u8>, u8) {
        let raw = socket.as_raw_socket() as usize;
        let mut recvmsg: LPFN_WSARECVMSG = None;
        let mut len = 0;
        let rc = unsafe {
            WSAIoctl(
                raw,
                SIO_GET_EXTENSION_FUNCTION_POINTER,
                (&WSAID_WSARECVMSG as *const windows_sys::core::GUID).cast(),
                mem::size_of_val(&WSAID_WSARECVMSG) as u32,
                (&mut recvmsg as *mut LPFN_WSARECVMSG).cast(),
                mem::size_of::<LPFN_WSARECVMSG>() as u32,
                &mut len,
                ptr::null_mut(),
                None,
            )
        };
        assert_eq!(rc, 0, "{}", std::io::Error::last_os_error());
        let mut payload = vec![0u8; u16::MAX as usize];
        // u64 elements keep the control buffer aligned for CMSGHDR
        let mut control = [0u64; 32];
        let mut source: SOCKADDR_INET = unsafe { mem::zeroed() };
        let mut data = WSABUF {
            len: payload.len() as u32,
            buf: payload.as_mut_ptr(),
        };
        let mut message = WSAMSG {
            name: (&mut source as *mut SOCKADDR_INET).cast(),
            namelen: mem::size_of_val(&source) as i32,
            lpBuffers: &mut data,
            dwBufferCount: 1,
            Control: WSABUF {
                len: mem::size_of_val(&control) as u32,
                buf: control.as_mut_ptr().cast(),
            },
            dwFlags: 0,
        };
        let mut count = 0;
        let rc = unsafe { recvmsg.unwrap()(raw, &mut message, &mut count, ptr::null_mut(), None) };
        assert_eq!(rc, 0, "WSARecvMsg: {}", std::io::Error::last_os_error());
        payload.truncate(count as usize);
        // WSA_CMSG_FIRSTHDR / WSA_CMSG_NXTHDR / WSA_CMSG_DATA with 8-byte alignment
        let align = |n: usize| (n + 7) & !7;
        let base = control.as_ptr().cast::<u8>();
        let total = message.Control.len as usize;
        let mut offset = 0;
        while offset + mem::size_of::<CMSGHDR>() <= total {
            let header = unsafe { ptr::read_unaligned(base.add(offset).cast::<CMSGHDR>()) };
            if header.cmsg_len == 0 {
                break;
            }
            if (header.cmsg_level == IPPROTO_IP && header.cmsg_type == IP_TOS)
                || (header.cmsg_level == IPPROTO_IPV6 && header.cmsg_type == IPV6_TCLASS)
            {
                let data = offset + align(mem::size_of::<CMSGHDR>());
                let class = unsafe { ptr::read_unaligned(base.add(data).cast::<i32>()) } as u8;
                return (payload, class);
            }
            offset += align(header.cmsg_len);
        }
        panic!("no TOS/TCLASS control message received");
    }
}

/// Datagrams of `count` segments, the last one `tail` bytes, each filled with a distinct byte
fn contents(count: usize, tail: usize) -> Vec<u8> {
    (0..count)
        .flat_map(|i| {
            let len = if i + 1 == count { tail } else { SEGMENT };
            std::iter::repeat_n(i as u8 + 1, len)
        })
        .collect()
}

fn class(dscp: u8, ecn: Option<EcnCodepoint>) -> u8 {
    (dscp << 2) | ecn.map_or(0, |ecn| ecn as u8)
}

/// Sends `transmit` and checks every resulting datagram on `receiver`
fn send_and_verify(
    state: &UdpSocketState,
    sender: &Socket,
    receiver: &UdpSocket,
    transmit: &Transmit<'_>,
    dscp: u8,
) {
    let before = state.send_stats();
    assert_eq!(
        state.try_send(sender.into(), transmit).unwrap(),
        transmit.contents.len()
    );
    let segment = transmit.segment_size.unwrap_or(transmit.contents.len());
    let chunks = transmit.contents.chunks(segment).collect::<Vec<_>>();
    assert_eq!(
        state.send_stats(),
        SendStats {
            calls: before.calls + 1,
            datagrams: before.datagrams + chunks.len() as u64,
            partial: before.partial,
            ..before
        },
        "one system call carries all {} datagrams",
        chunks.len()
    );
    for chunk in chunks {
        let (payload, received) = recv_class(receiver);
        assert_eq!(payload, chunk, "payload, {transmit:?}");
        assert_eq!(
            received,
            class(dscp, transmit.ecn),
            "traffic class, {transmit:?}"
        );
    }
}

fn marked(local: SocketAddr, dscp: u8) -> (Socket, UdpSocketState) {
    let socket = Socket::from(UdpSocket::bind(local).unwrap());
    let state = UdpSocketState::new((&socket).into()).unwrap();
    state.set_dscp((&socket).into(), dscp).unwrap();
    (socket, state)
}

#[test]
fn dscp_and_ecn_on_every_segment() {
    for ip in [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ] {
        let receiver = receiver(ip);
        let destination = receiver.local_addr().unwrap();
        for dscp in [0, 7, 46, 63] {
            let (sender, state) = marked((ip, 0).into(), dscp);
            let segments = state.max_gso_segments().min(10);
            let mut shapes = vec![(1, SEGMENT), (1, 17)];
            if segments > 1 {
                // Full segments, and a short final segment as QUIC produces
                shapes.extend([(segments, SEGMENT), (segments, 17), (2, 1)]);
            }
            for &ecn in ECNS {
                for &(count, tail) in &shapes {
                    let contents = contents(count, tail);
                    send_and_verify(
                        &state,
                        &sender,
                        &receiver,
                        &Transmit {
                            destination,
                            ecn,
                            contents: &contents,
                            segment_size: (count > 1).then_some(SEGMENT),
                            src_ip: None,
                        },
                        dscp,
                    );
                }
            }
        }
    }
}

#[test]
fn dscp_with_source_address() {
    for ip in [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ] {
        let receiver = receiver(ip);
        let (sender, state) = marked((ip, 0).into(), 46);
        let count = state.max_gso_segments().min(4);
        let contents = contents(count, 300);
        send_and_verify(
            &state,
            &sender,
            &receiver,
            &Transmit {
                destination: receiver.local_addr().unwrap(),
                ecn: Some(EcnCodepoint::Ect0),
                contents: &contents,
                segment_size: (count > 1).then_some(SEGMENT),
                src_ip: Some(ip),
            },
            46,
        );
    }
}

#[test]
fn dscp_to_ipv4_mapped_destination() {
    let sender = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)).unwrap();
    sender.set_only_v6(false).unwrap();
    sender
        .bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)).into())
        .unwrap();
    let state = UdpSocketState::new((&sender).into()).unwrap();
    state.set_dscp((&sender).into(), 63).unwrap();
    let receiver = receiver(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let destination = SocketAddr::V6(SocketAddrV6::new(
        Ipv4Addr::LOCALHOST.to_ipv6_mapped(),
        receiver.local_addr().unwrap().port(),
        0,
        0,
    ));
    for &ecn in ECNS {
        send_and_verify(
            &state,
            &sender,
            &receiver,
            &Transmit {
                destination,
                ecn,
                contents: b"mapped",
                segment_size: None,
                src_ip: None,
            },
            63,
        );
    }
}

#[test]
fn oversized_datagram_is_dropped_without_breaking_marking() {
    for ip in [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ] {
        let receiver = receiver(ip);
        let destination = receiver.local_addr().unwrap();
        let (sender, state) = marked((ip, 0).into(), 7);
        let oversized = Transmit {
            destination,
            ecn: Some(EcnCodepoint::Ect0),
            contents: &[0; 65_536],
            segment_size: None,
            src_ip: None,
        };
        let error = state.try_send((&sender).into(), &oversized).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(EMSGSIZE));
        // Like an MTU probe exceeding the path: dropped, not fatal
        state.send((&sender).into(), &oversized).unwrap();
        assert_eq!(
            state.send_stats(),
            SendStats {
                // Unix records the failed try_send and send; Windows currently
                // records the error only in its suppressing send path.
                emsgsize: if cfg!(unix) { 2 } else { 1 },
                ..SendStats::default()
            }
        );
        send_and_verify(
            &state,
            &sender,
            &receiver,
            &Transmit {
                destination,
                ecn: Some(EcnCodepoint::Ect1),
                contents: b"after",
                segment_size: None,
                src_ip: None,
            },
            7,
        );
    }
}

#[test]
fn invalid_dscp_is_rejected() {
    let (sender, state) = marked((Ipv4Addr::LOCALHOST, 0).into(), 0);
    let error = state.set_dscp((&sender).into(), 64).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
}

/// Re-runs this test in a user and network namespace whose loopback is throttled by `tbf`, so
/// queued datagrams stay charged to the tiny send buffer and `sendmsg` returns `EAGAIN`.
#[test]
#[cfg(target_os = "linux")]
fn would_block_then_resume_marked() {
    use std::process::Command;
    const MARKER: &str = "QUINN_UDP_THROTTLED_LOOPBACK";
    if std::env::var_os(MARKER).is_none() {
        let path = format!(
            "/usr/sbin:/sbin:{}",
            std::env::var("PATH").unwrap_or_default()
        );
        let probe = Command::new("unshare")
            .args(["-rn", "sh", "-c", "command -v tc >/dev/null"])
            .env("PATH", &path)
            .status();
        if !probe.is_ok_and(|status| status.success()) {
            eprintln!("skipped: needs unprivileged `unshare -rn` and `tc`");
            return;
        }
        let script = "ip link set lo up && tc qdisc add dev lo root tbf rate 1mbit burst 1600 limit 100000 && exec \"$0\" --exact would_block_then_resume_marked --test-threads=1";
        let status = Command::new("unshare")
            .args(["-rn", "sh", "-c", script])
            .arg(std::env::current_exe().unwrap())
            .env("PATH", &path)
            .env(MARKER, "1")
            .status()
            .unwrap();
        assert!(status.success(), "throttled run failed: {status}");
        return;
    }

    let receiver = receiver(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let destination = receiver.local_addr().unwrap();
    let (sender, state) = marked((Ipv4Addr::LOCALHOST, 0).into(), 46);
    sender.set_send_buffer_size(1).unwrap();
    let datagram = contents(1, 1000);
    let mut sent = 0;
    let error = loop {
        match state.try_send(
            (&sender).into(),
            &Transmit {
                destination,
                ecn: Some(EcnCodepoint::Ect0),
                contents: &datagram,
                segment_size: None,
                src_ip: None,
            },
        ) {
            Ok(_) => sent += 1,
            Err(error) => break error,
        }
        assert!(sent < 100, "send buffer never filled");
    };
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    // `send` passes WouldBlock through so the caller waits for writability
    let blocked = state.send(
        (&sender).into(),
        &Transmit {
            destination,
            ecn: None,
            contents: &datagram,
            segment_size: None,
            src_ip: None,
        },
    );
    assert_eq!(blocked.unwrap_err().kind(), io::ErrorKind::WouldBlock);
    assert_eq!(state.send_stats().calls, sent);

    for _ in 0..sent {
        let (payload, received) = recv_class(&receiver);
        assert_eq!(payload, datagram);
        assert_eq!(received, class(46, Some(EcnCodepoint::Ect0)));
    }
    let mut poll = libc::pollfd {
        fd: sender.as_raw_fd(),
        events: libc::POLLOUT,
        revents: 0,
    };
    assert_eq!(unsafe { libc::poll(&mut poll, 1, 5_000) }, 1);

    let count = state.max_gso_segments().min(3);
    let resumed = contents(count, 200);
    send_and_verify(
        &state,
        &sender,
        &receiver,
        &Transmit {
            destination,
            ecn: Some(EcnCodepoint::Ce),
            contents: &resumed,
            segment_size: (count > 1).then_some(SEGMENT),
            src_ip: None,
        },
        46,
    );
}
