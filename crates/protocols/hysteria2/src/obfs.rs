use blake2::{Blake2b, Digest, digest::consts::U32};
use outbound::{Datagrams, Io, Target};
use std::io;

pub(crate) fn wrap(inner: Box<dyn Datagrams>, password: Option<String>) -> Box<dyn Datagrams> {
    match password {
        Some(password) => Box::new(Salamander { inner, password }),
        None => inner,
    }
}
struct Salamander {
    inner: Box<dyn Datagrams>,
    password: String,
}
fn mask(password: &str, salt: &[u8], payload: &mut [u8]) {
    let mut hash = Blake2b::<U32>::new();
    hash.update(password.as_bytes());
    hash.update(salt);
    let key = hash.finalize();
    for (i, byte) in payload.iter_mut().enumerate() {
        *byte ^= key[i % 32];
    }
}
impl Datagrams for Salamander {
    fn send_to<'a>(&'a self, target: &'a Target, payload: &'a [u8]) -> Io<'a, ()> {
        Box::pin(async move {
            let mut salt = [0; 8];
            getrandom::fill(&mut salt).map_err(|error| io::Error::other(error.to_string()))?;
            let mut packet = Vec::with_capacity(8 + payload.len());
            packet.extend_from_slice(&salt);
            packet.extend_from_slice(payload);
            mask(&self.password, &salt, &mut packet[8..]);
            self.inner.send_to(target, &packet).await
        })
    }
    fn recv_from(&self) -> Io<'_, (Target, Vec<u8>)> {
        Box::pin(async move {
            loop {
                let (source, packet) = self.inner.recv_from().await?;
                if packet.len() <= 8 {
                    continue;
                }
                let mut payload = packet[8..].to_vec();
                mask(&self.password, &packet[..8], &mut payload);
                return Ok((source, payload));
            }
        })
    }
    fn mtu(&self) -> Option<usize> {
        self.inner.mtu().map(|mtu| mtu.saturating_sub(8))
    }
}

/// Preserves real peer addresses on the server while applying Salamander obfuscation at the Quinn socket boundary.
struct ServerSocket {
    inner: std::sync::Arc<dyn quinn::AsyncUdpSocket>,
    password: String,
}
impl std::fmt::Debug for ServerSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SalamanderSocket")
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}
pub(crate) fn server_socket(
    socket: std::net::UdpSocket,
    password: String,
) -> io::Result<std::sync::Arc<dyn quinn::AsyncUdpSocket>> {
    use quinn::Runtime;
    Ok(std::sync::Arc::new(ServerSocket {
        inner: quinn::TokioRuntime.wrap_udp_socket(socket)?,
        password,
    }))
}
impl quinn::AsyncUdpSocket for ServerSocket {
    fn create_io_poller(self: std::sync::Arc<Self>) -> std::pin::Pin<Box<dyn quinn::UdpPoller>> {
        self.inner.clone().create_io_poller()
    }
    fn local_addr(&self) -> io::Result<std::net::SocketAddr> {
        self.inner.local_addr()
    }
    fn try_send(&self, transmit: &quinn::udp::Transmit<'_>) -> io::Result<usize> {
        let mut salt = [0; 8];
        getrandom::fill(&mut salt).map_err(|e| io::Error::other(e.to_string()))?;
        let mut packet = salt.to_vec();
        packet.extend_from_slice(transmit.contents);
        mask(&self.password, &salt, &mut packet[8..]);
        self.inner
            .try_send(&quinn::udp::Transmit {
                contents: &packet,
                segment_size: None,
                ..transmit.clone()
            })
            .map(|_| transmit.contents.len())
    }
    fn poll_recv(
        &self,
        cx: &mut std::task::Context<'_>,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> std::task::Poll<io::Result<usize>> {
        let count = std::task::ready!(self.inner.poll_recv(cx, bufs, meta))?;
        for (buf, meta) in bufs.iter_mut().zip(meta.iter_mut()).take(count) {
            let stride = meta.stride;
            let mut written = 0;
            if stride > 8 {
                for start in (0..meta.len).step_by(stride) {
                    let end = (start + stride).min(meta.len);
                    if end - start <= 8 {
                        continue;
                    }
                    let salt: [u8; 8] = buf[start..start + 8].try_into().unwrap();
                    mask(&self.password, &salt, &mut buf[start + 8..end]);
                    buf.copy_within(start + 8..end, written);
                    written += end - start - 8;
                }
            }
            meta.len = written;
            meta.stride = stride.saturating_sub(8).max(1);
        }
        std::task::Poll::Ready(Ok(count))
    }
    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }
    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}
