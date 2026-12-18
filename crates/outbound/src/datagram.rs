use std::{cell::RefCell, io, net::SocketAddr};
use tokio::net::UdpSocket;

pub(crate) const MAX_DATAGRAM: usize = 64 * 1024;
pub const MAX_SEND_BATCH: usize = 8;

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn segment_count(payloads: &[&[u8]]) -> usize {
    let size = payloads.first().map_or(0, |payload| payload.len());
    if size == 0 {
        return usize::from(!payloads.is_empty());
    }
    // Conservatively use the IPv4 UDP total payload limit; apply the same limit to IPv6.
    let limit = (65_507 / size).clamp(1, MAX_SEND_BATCH);
    payloads.iter().take(limit).take_while(|payload| payload.len() == size).count()
}

/// Passes the segment size per call so the socket can still send regular datagrams concurrently. Uses scatter-gather I/O to avoid concatenating copies.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) async fn send_segmented(
    socket: &UdpSocket,
    peer: SocketAddr,
    payloads: &[&[u8]],
) -> io::Result<usize> {
    use socket2::{MsgHdr, SockAddr, SockRef};
    use std::{io::IoSlice, mem::size_of};
    use tokio::io::Interest;

    const SEGMENT: libc::c_int = 103; // UDP_SEGMENT, same ABI on Linux and Android.
    const SIZE: usize = size_of::<u16>();
    const CONTROL_SIZE: usize = unsafe { libc::CMSG_SPACE(SIZE as _) } as usize;
    let peer = SockAddr::from(peer);
    let mut slices = [IoSlice::new(&[]); MAX_SEND_BATCH];
    for (slice, payload) in slices.iter_mut().zip(payloads) {
        *slice = IoSlice::new(payload);
    }
    let segment = payloads[0].len() as u16;
    socket.async_io(Interest::WRITABLE, || {
        let mut control = [0u8; CONTROL_SIZE];
        // SAFETY: Storage fits one cmsghdr plus a u16; use unaligned writes to construct the native ABI control message.
        unsafe {
            let header = control.as_mut_ptr().cast::<libc::cmsghdr>();
            (&raw mut (*header).cmsg_len).write_unaligned(libc::CMSG_LEN(SIZE as _) as _);
            (&raw mut (*header).cmsg_level).write_unaligned(libc::IPPROTO_UDP);
            (&raw mut (*header).cmsg_type).write_unaligned(SEGMENT);
            libc::CMSG_DATA(header).cast::<u16>().write_unaligned(segment);
        }
        let message = MsgHdr::new()
            .with_addr(&peer)
            .with_buffers(&slices[..payloads.len()])
            .with_control(&control);
        SockRef::from(socket).sendmsg(&message, 0)
    }).await
}

thread_local! {
    /// One full-size datagram buffer per thread, allocated on first receive. Borrowed only during
    /// synchronous non-blocking reads without yielding, so receives on the same thread never overlap.
    static BUFFER: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// Receives into the current thread's full-size datagram buffer and returns an exact-sized payload.
/// Does not hold the buffer while awaiting, and cancellation does not consume a datagram.
pub async fn recv_udp(socket: &UdpSocket) -> io::Result<(Vec<u8>, SocketAddr)> {
    loop {
        socket.readable().await?;
        let result = BUFFER.with_borrow_mut(|buffer| {
            buffer.resize(MAX_DATAGRAM, 0);
            socket
                .try_recv_from(buffer)
                .map(|(count, peer)| (buffer[..count].to_vec(), peer))
        });
        match result {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
            result => return result,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        future::Future,
        task::{Context, Waker},
        time::Duration,
    };

    #[tokio::test]
    async fn cancelled_receive_preserves_the_datagram() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut receive = Box::pin(recv_udp(&socket));
        assert!(
            receive
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        sender
            .send_to(b"preserved", socket.local_addr().unwrap())
            .await
            .unwrap();
        socket.readable().await.unwrap();
        drop(receive);
        let (payload, peer) = recv_udp(&socket).await.unwrap();
        assert_eq!(payload, b"preserved");
        assert_eq!(peer, sender.local_addr().unwrap());
    }

    #[tokio::test]
    async fn ipv4_and_ipv6_preserve_datagrams_and_return_exact_capacity() {
        for host in ["127.0.0.1:0", "[::1]:0"] {
            let receiver = UdpSocket::bind(host).await.unwrap();
            let sender = UdpSocket::bind(host).await.unwrap();
            let sizes = if cfg!(target_os = "linux") {
                [0, 37, 65_507]
            } else {
                [0, 37, 8192]
            };
            for size in sizes {
                let payload = vec![0x5a; size];
                sender
                    .send_to(&payload, receiver.local_addr().unwrap())
                    .await
                    .unwrap();
                let (received, peer) =
                    tokio::time::timeout(Duration::from_secs(2), recv_udp(&receiver))
                        .await
                        .unwrap()
                        .unwrap();
                assert_eq!(received, payload);
                assert_eq!(received.capacity(), size);
                assert_eq!(peer, sender.local_addr().unwrap());
            }
        }
    }

    #[tokio::test]
    async fn concurrent_receivers_do_not_mix_payloads() {
        let mut tasks = tokio::task::JoinSet::new();
        for index in 0..32 {
            let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            sender
                .send_to(&[index as u8; 97], receiver.local_addr().unwrap())
                .await
                .unwrap();
            tasks.spawn(async move {
                let (payload, peer) = recv_udp(&receiver).await.unwrap();
                assert_eq!(payload, [index as u8; 97]);
                assert_eq!(peer, sender.local_addr().unwrap());
            });
        }
        tokio::time::timeout(Duration::from_secs(2), async {
            while let Some(result) = tasks.join_next().await {
                result.unwrap();
            }
        })
        .await
        .unwrap();
    }
}
