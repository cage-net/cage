//! Real endpoint regression: UDP readiness and sends must not hold connection state.
use super::*;
use crate::{Endpoint, EndpointConfig, Runtime, TokioRuntime};
use std::{
    io::IoSliceMut,
    sync::{atomic::AtomicBool, OnceLock, Weak},
};

#[derive(Debug)]
struct ObservedSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    connection: Arc<OnceLock<Weak<ConnectionInner>>>,
    blocked: Arc<AtomicBool>,
    attempts: AtomicUsize,
    blocks: AtomicUsize,
}
impl ObservedSocket {
    fn check_lock(&self) {
        if let Some(connection) = self.connection.get().and_then(Weak::upgrade) {
            assert!(
                connection.state.try_lock().is_some(),
                "UDP I/O holds connection state"
            );
        }
    }
}
impl AsyncUdpSocket for ObservedSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(ObservedPoller {
            inner: self.inner.clone().create_io_poller(),
            socket: self,
        })
    }
    fn try_send(&self, transmit: &udp::Transmit<'_>) -> io::Result<usize> {
        self.check_lock();
        let attempt = self.attempts.fetch_add(1, Ordering::Relaxed);
        // Exercise both the handshake and a full pending data batch.
        if attempt == 0 || attempt == 30 {
            self.blocks.fetch_add(1, Ordering::Relaxed);
            self.blocked.store(true, Ordering::Relaxed);
            return Err(io::ErrorKind::WouldBlock.into());
        }
        self.inner.try_send(transmit)
    }
    fn poll_recv(
        &self,
        cx: &mut Context,
        buffers: &mut [IoSliceMut<'_>],
        meta: &mut [udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.inner.poll_recv(cx, buffers, meta)
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }
    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}
#[derive(Debug)]
struct ObservedPoller {
    inner: Pin<Box<dyn UdpPoller>>,
    socket: Arc<ObservedSocket>,
}
impl UdpPoller for ObservedPoller {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        self.socket.check_lock();
        if self.socket.blocked.swap(false, Ordering::Relaxed) {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        self.inner.as_mut().poll_writable(cx)
    }
}

#[tokio::test]
async fn udp_io_releases_state_and_retries_blocked_batch() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert = rustls::pki_types::CertificateDer::from(certificate.cert);
        let key =
            rustls::pki_types::PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der());
        let server = Endpoint::server(
            crate::ServerConfig::with_single_cert(vec![cert.clone()], key.into()).unwrap(),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        udp.set_nonblocking(true).unwrap();
        let observer = Arc::new(OnceLock::new());
        let socket = Arc::new(ObservedSocket {
            inner: TokioRuntime.wrap_udp_socket(udp).unwrap(),
            connection: observer.clone(),
            blocked: Arc::new(AtomicBool::new(false)),
            attempts: AtomicUsize::new(0),
            blocks: AtomicUsize::new(0),
        });
        let mut client = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            None,
            socket.clone(),
            Arc::new(TokioRuntime),
        )
        .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert).unwrap();
        client.set_default_client_config(
            crate::ClientConfig::with_root_certificates(Arc::new(roots)).unwrap(),
        );
        let connecting = client
            .connect(server.local_addr().unwrap(), "localhost")
            .unwrap();
        observer
            .set(Arc::downgrade(&connecting.conn.as_ref().unwrap().0))
            .unwrap();
        let (client_connection, server_connection) =
            tokio::join!(connecting, async { server.accept().await.unwrap().await });
        let client_connection = client_connection.unwrap();
        let server_connection = server_connection.unwrap();
        let payload = vec![73; 128 * 1024];
        let expected = payload.clone();
        let receive = async {
            let (mut send, mut recv) = server_connection.accept_bi().await.unwrap();
            assert_eq!(recv.read_to_end(128 * 1024).await.unwrap(), expected);
            send.write_all(b"ok").await.unwrap();
            send.finish().unwrap();
        };
        let transmit = async {
            let (mut send, mut recv) = client_connection.open_bi().await.unwrap();
            send.write_all(&payload).await.unwrap();
            send.finish().unwrap();
            assert_eq!(recv.read_to_end(2).await.unwrap(), b"ok");
        };
        tokio::join!(receive, transmit);
        assert_eq!(socket.blocks.load(Ordering::Relaxed), 2);
        assert!(socket.attempts.load(Ordering::Relaxed) > 30);
        client.close(0u32.into(), b"done");
        server.close(0u32.into(), b"done");
        tokio::join!(client.wait_idle(), server.wait_idle());
    })
    .await
    .unwrap();
}

#[derive(Debug)]
struct ControlledSocket {
    blocked: bool,
    live_pollers: Arc<AtomicUsize>,
    polls: Arc<AtomicUsize>,
}
#[derive(Debug)]
struct ControlledPoller {
    blocked: bool,
    live: Arc<AtomicUsize>,
    polls: Arc<AtomicUsize>,
}
impl Drop for ControlledPoller {
    fn drop(&mut self) {
        self.live.fetch_sub(1, Ordering::Relaxed);
    }
}
impl UdpPoller for ControlledPoller {
    fn poll_writable(self: Pin<&mut Self>, _: &mut Context) -> Poll<io::Result<()>> {
        self.polls.fetch_add(1, Ordering::Relaxed);
        if self.blocked {
            Poll::Pending
        } else {
            Poll::Ready(Ok(()))
        }
    }
}
impl AsyncUdpSocket for ControlledSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.live_pollers.fetch_add(1, Ordering::Relaxed);
        Box::pin(ControlledPoller {
            blocked: self.blocked,
            live: self.live_pollers.clone(),
            polls: self.polls.clone(),
        })
    }
    fn try_send(&self, _: &udp::Transmit<'_>) -> io::Result<usize> {
        Err(io::ErrorKind::ConnectionReset.into())
    }
    fn poll_recv(
        &self,
        _: &mut Context,
        _: &mut [IoSliceMut<'_>],
        _: &mut [udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        Poll::Pending
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok("127.0.0.1:0".parse().unwrap())
    }
}
fn pending_packet(destination: SocketAddr) -> PendingTransmit {
    let data = b"rebound".to_vec();
    PendingTransmit {
        offset: 0,
        transmit: proto::Transmit::new(destination, data.len()),
        data,
    }
}

#[tokio::test]
async fn rebind_preserves_blocked_packet_and_releases_old_poller() {
    let live = Arc::new(AtomicUsize::new(0));
    let socket = Arc::new(ControlledSocket {
        blocked: true,
        live_pollers: live.clone(),
        polls: Arc::new(AtomicUsize::new(0)),
    });
    let mut queue = SendQueue::new(socket);
    let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    queue
        .pending
        .push_back(pending_packet(receiver.local_addr().unwrap()));
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    assert!(!queue.flush(&mut cx).unwrap());
    assert_eq!(queue.pending.len(), 1);
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.set_nonblocking(true).unwrap();
    queue.rebind(TokioRuntime.wrap_udp_socket(udp).unwrap());
    assert_eq!(live.load(Ordering::Relaxed), 0);
    std::future::poll_fn(|cx| match queue.flush(cx) {
        Ok(true) => Poll::Ready(()),
        Ok(false) => Poll::Pending,
        Err(error) => panic!("{error}"),
    })
    .await;
    let mut bytes = [0; 32];
    let (size, _) = tokio::time::timeout(Duration::from_secs(2), receiver.recv_from(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&bytes[..size], b"rebound");
    assert!(queue.pending.is_empty());
}

#[test]
fn fatal_send_error_propagates_and_drop_releases_blocked_poller() {
    let live = Arc::new(AtomicUsize::new(0));
    let make = |blocked| {
        Arc::new(ControlledSocket {
            blocked,
            live_pollers: live.clone(),
            polls: Arc::new(AtomicUsize::new(0)),
        })
    };
    let mut queue = SendQueue::new(make(false));
    queue
        .pending
        .push_back(pending_packet("127.0.0.1:1".parse().unwrap()));
    let mut cx = Context::from_waker(Waker::noop());
    assert_eq!(
        queue.flush(&mut cx).unwrap_err().kind(),
        io::ErrorKind::ConnectionReset
    );
    drop(queue);
    assert_eq!(live.load(Ordering::Relaxed), 0);
    let mut queue = SendQueue::new(make(true));
    queue
        .pending
        .push_back(pending_packet("127.0.0.1:1".parse().unwrap()));
    assert!(!queue.flush(&mut cx).unwrap());
    drop(queue);
    assert_eq!(live.load(Ordering::Relaxed), 0);
}
