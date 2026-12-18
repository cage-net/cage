use std::{
    future::Future,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
    time::Instant,
};

use tokio::{
    io::Interest,
    time::{Sleep, sleep_until},
};

use super::{AsyncTimer, AsyncUdpSocket, Runtime, UdpPollHelper};

#[cfg(all(target_os = "linux", feature = "kernel-pacing"))]
mod fq;

/// A Quinn runtime for Tokio
#[derive(Debug)]
pub struct TokioRuntime;

impl Runtime for TokioRuntime {
    fn new_timer(&self, t: Instant) -> Pin<Box<dyn AsyncTimer>> {
        Box::pin(sleep_until(t.into()))
    }

    fn spawn(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) {
        tokio::spawn(future);
    }

    fn wrap_udp_socket(&self, sock: std::net::UdpSocket) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        Ok(Arc::new(UdpSocket {
            #[cfg(all(target_os = "linux", feature = "kernel-pacing"))]
            pacing_port: None,
            inner: udp::UdpSocketState::new((&sock).into())?,
            io: tokio::net::UdpSocket::from_std(sock)?,
        }))
    }

    fn now(&self) -> Instant {
        tokio::time::Instant::now().into_std()
    }
}

impl TokioRuntime {
    /// Override Apple UDP batching for a newly created socket.
    #[cfg(target_vendor = "apple")]
    pub fn wrap_udp_socket_with_apple_batch(
        &self,
        sock: std::net::UdpSocket,
        enabled: bool,
    ) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        Ok(Arc::new(UdpSocket {
            inner: udp::UdpSocketState::new_with_apple_batch((&sock).into(), Some(enabled))?,
            io: tokio::net::UdpSocket::from_std(sock)?,
        }))
    }

    /// Wrap a native UDP listener with optional Linux departure timestamps.
    /// A failed socket option or an unverified egress uses normal userspace pacing.
    #[cfg(all(target_os = "linux", feature = "kernel-pacing"))]
    pub fn wrap_udp_socket_with_kernel_pacing(
        &self,
        sock: std::net::UdpSocket,
    ) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        let port = sock.local_addr()?.port();
        let pacing_port = match udp::UdpSocketState::enable_tx_time((&sock).into()) {
            Ok(()) => Some(port),
            Err(error) => {
                tracing::debug!(%error, "SO_TXTIME unavailable");
                None
            }
        };
        Ok(Arc::new(UdpSocket {
            pacing_port,
            inner: udp::UdpSocketState::new((&sock).into())?,
            io: tokio::net::UdpSocket::from_std(sock)?,
        }))
    }

    /// Like [`Runtime::wrap_udp_socket`], additionally marking every sent datagram with `dscp`
    ///
    /// The DSCP is combined with each transmit's ECN bits, keeping segmentation offload and
    /// batching available.
    #[cfg(any(unix, windows))]
    pub fn wrap_udp_socket_with_dscp(
        &self,
        sock: std::net::UdpSocket,
        dscp: u8,
    ) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        let inner = udp::UdpSocketState::new((&sock).into())?;
        inner.set_dscp((&sock).into(), dscp)?;
        Ok(Arc::new(UdpSocket {
            #[cfg(all(target_os = "linux", feature = "kernel-pacing"))]
            pacing_port: None,
            inner,
            io: tokio::net::UdpSocket::from_std(sock)?,
        }))
    }
}

impl AsyncTimer for Sleep {
    fn reset(self: Pin<&mut Self>, t: Instant) {
        Self::reset(self, t.into())
    }
    fn poll(self: Pin<&mut Self>, cx: &mut Context) -> Poll<()> {
        Future::poll(self, cx)
    }
}

#[derive(Debug)]
struct UdpSocket {
    #[cfg(all(target_os = "linux", feature = "kernel-pacing"))]
    pacing_port: Option<u16>,
    io: tokio::net::UdpSocket,
    inner: udp::UdpSocketState,
}

impl AsyncUdpSocket for UdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn super::UdpPoller>> {
        Box::pin(UdpPollHelper::new(move || {
            let socket = self.clone();
            async move { socket.io.writable().await }
        }))
    }

    fn try_send(&self, transmit: &udp::Transmit) -> io::Result<usize> {
        self.io.try_io(Interest::WRITABLE, || {
            self.inner.send((&self.io).into(), transmit)
        })
    }

    #[cfg(all(target_os = "linux", feature = "kernel-pacing"))]
    fn kernel_pacing_probe(
        &self,
        local: Option<std::net::IpAddr>,
        peer: std::net::SocketAddr,
    ) -> Option<Pin<Box<dyn Future<Output = bool> + Send>>> {
        let port = self.pacing_port?;
        Some(Box::pin(fq::probe(local, port, peer)))
    }

    #[cfg(all(target_os = "linux", feature = "kernel-pacing"))]
    fn try_send_at(&self, transmit: &udp::Transmit, at: Instant) -> io::Result<usize> {
        self.io.try_io(Interest::WRITABLE, || {
            self.inner.send_at((&self.io).into(), transmit, at)
        })
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            ready!(self.io.poll_recv_ready(cx))?;
            if let Ok(res) = self.io.try_io(Interest::READABLE, || {
                self.inner.recv((&self.io).into(), bufs, meta)
            }) {
                return Poll::Ready(Ok(res));
            }
        }
    }

    fn local_addr(&self) -> io::Result<std::net::SocketAddr> {
        self.io.local_addr()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_gso_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.gro_segments()
    }

    #[cfg(any(unix, windows))]
    fn send_stats(&self) -> Option<udp::SendStats> {
        Some(self.inner.send_stats())
    }

    fn drain_ptb_hints(&self, out: &mut Vec<udp::PtbHint>) {
        self.inner.drain_ptb_hints(out);
    }
}
