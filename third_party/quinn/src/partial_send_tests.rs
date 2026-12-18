use super::*;
use std::{collections::VecDeque, io::IoSliceMut, sync::Mutex};

#[derive(Debug)]
struct PrefixSocket {
    results: Mutex<VecDeque<io::Result<usize>>>,
    accepted: Mutex<Vec<u8>>,
}
impl AsyncUdpSocket for PrefixSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        unreachable!("progress tests do not poll readiness")
    }
    fn try_send(&self, transmit: &udp::Transmit<'_>) -> io::Result<usize> {
        assert_eq!(transmit.destination, "127.0.0.1:443".parse().unwrap());
        assert_eq!(transmit.segment_size, Some(3));
        assert_eq!(transmit.ecn, Some(udp::EcnCodepoint::Ect0));
        assert_eq!(transmit.src_ip, Some("127.0.0.2".parse().unwrap()));
        let sent = self.results.lock().unwrap().pop_front().unwrap()?;
        if sent <= transmit.contents.len() {
            self.accepted
                .lock()
                .unwrap()
                .extend_from_slice(&transmit.contents[..sent]);
        }
        Ok(sent)
    }
    fn poll_recv(
        &self,
        _: &mut Context,
        _: &mut [IoSliceMut<'_>],
        _: &mut [udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        unreachable!()
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok("127.0.0.1:0".parse().unwrap())
    }
}
fn transmit(size: usize) -> proto::Transmit {
    proto::Transmit {
        ecn: Some(proto::EcnCodepoint::Ect0),
        segment_size: Some(3),
        src_ip: Some("127.0.0.2".parse().unwrap()),
        ..proto::Transmit::new("127.0.0.1:443".parse().unwrap(), size)
    }
}
fn socket(results: impl IntoIterator<Item = io::Result<usize>>) -> PrefixSocket {
    PrefixSocket {
        results: Mutex::new(results.into_iter().collect()),
        accepted: Mutex::new(Vec::new()),
    }
}

#[test]
fn partial_send_resumes_after_would_block_without_duplicates() {
    let socket = socket([Ok(3), Err(io::ErrorKind::WouldBlock.into()), Ok(3), Ok(2)]);
    let data = b"abcdefgh"; // Two full datagrams and a short final datagram.
    let mut offset = 0;
    let tx = transmit(data.len());
    assert!(!try_send_transmit(&socket, &tx, data, &mut offset).unwrap());
    assert_eq!(offset, 3);
    assert_eq!(
        try_send_transmit(&socket, &tx, data, &mut offset)
            .unwrap_err()
            .kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(offset, 3);
    assert!(!try_send_transmit(&socket, &tx, data, &mut offset).unwrap());
    assert!(try_send_transmit(&socket, &tx, data, &mut offset).unwrap());
    assert_eq!(offset, data.len());
    assert_eq!(*socket.accepted.lock().unwrap(), data);
}

#[test]
fn shared_socket_keeps_each_transmits_progress_separate() {
    let socket = socket([
        Ok(3),
        Ok(3),
        Err(io::ErrorKind::WouldBlock.into()),
        Ok(2),
        Ok(2),
    ]);
    let (a, b) = (b"abcde", b"12345");
    let (mut a_offset, mut b_offset) = (0, 0);
    let tx = transmit(a.len());
    assert!(!try_send_transmit(&socket, &tx, a, &mut a_offset).unwrap());
    assert!(!try_send_transmit(&socket, &tx, b, &mut b_offset).unwrap());
    assert!(try_send_transmit(&socket, &tx, a, &mut a_offset).is_err());
    assert!(try_send_transmit(&socket, &tx, b, &mut b_offset).unwrap());
    assert!(try_send_transmit(&socket, &tx, a, &mut a_offset).unwrap());
    assert_eq!(*socket.accepted.lock().unwrap(), b"abc12345de");
}

#[test]
fn partial_send_rejects_invalid_progress_and_handles_zero() {
    for result in [Ok(1), Ok(100)] {
        let socket = socket([result]);
        let mut offset = 0;
        assert_eq!(
            try_send_transmit(&socket, &transmit(5), b"abcde", &mut offset)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(offset, 0);
    }
    let socket = socket([Ok(0)]);
    let mut offset = 0;
    assert_eq!(
        try_send_transmit(&socket, &transmit(5), b"abcde", &mut offset)
            .unwrap_err()
            .kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(offset, 0);
}

#[cfg(all(
    feature = "runtime-tokio",
    any(feature = "rustls-ring", feature = "rustls-aws-lc-rs")
))]
#[tokio::test]
async fn partial_send_real_quic_transfer_retries_only_unsent_suffix() {
    use crate::{Endpoint, EndpointConfig, Runtime, TokioRuntime};

    #[derive(Debug, Default)]
    struct Progress {
        suffix: Option<Vec<u8>>,
        block: bool,
        partials: usize,
        blocks: usize,
    }
    #[derive(Debug)]
    struct SplitSocket {
        inner: Arc<dyn AsyncUdpSocket>,
        progress: Mutex<Progress>,
    }
    impl AsyncUdpSocket for SplitSocket {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
            self.inner.clone().create_io_poller()
        }
        fn try_send(&self, transmit: &udp::Transmit<'_>) -> io::Result<usize> {
            let mut progress = self.progress.lock().unwrap();
            if progress.block {
                progress.block = false;
                progress.blocks += 1;
                return Err(io::ErrorKind::WouldBlock.into());
            }
            if let Some(suffix) = &progress.suffix {
                assert_eq!(
                    transmit.contents, suffix,
                    "retry included an already sent datagram"
                );
            }
            let first = transmit.segment_size.unwrap_or(transmit.contents.len());
            let prefix = udp::Transmit {
                contents: &transmit.contents[..first.min(transmit.contents.len())],
                segment_size: None,
                ..transmit.clone()
            };
            let sent = self.inner.try_send(&prefix)?;
            progress.suffix = None;
            if sent < transmit.contents.len() {
                progress.suffix = Some(transmit.contents[sent..].to_vec());
                progress.block = true;
                progress.partials += 1;
            }
            Ok(sent)
        }
        fn poll_recv(
            &self,
            cx: &mut Context,
            bufs: &mut [IoSliceMut<'_>],
            meta: &mut [udp::RecvMeta],
        ) -> Poll<io::Result<usize>> {
            self.inner.poll_recv(cx, bufs, meta)
        }
        fn local_addr(&self) -> io::Result<SocketAddr> {
            self.inner.local_addr()
        }
        fn max_transmit_segments(&self) -> usize {
            8
        }
        fn max_receive_segments(&self) -> usize {
            self.inner.max_receive_segments()
        }
    }

    tokio::time::timeout(Duration::from_secs(10), async {
        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert = rustls::pki_types::CertificateDer::from(certificate.cert);
        let key =
            rustls::pki_types::PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der());
        let server = Endpoint::server(
            crate::ServerConfig::with_single_cert(vec![cert.clone()], key.into()).unwrap(),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let socket = Arc::new(SplitSocket {
            inner: TokioRuntime
                .wrap_udp_socket(std::net::UdpSocket::bind("127.0.0.1:0").unwrap())
                .unwrap(),
            progress: Mutex::default(),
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
        let (client_connection, server_connection) =
            tokio::join!(connecting, async { server.accept().await.unwrap().await });
        let client_connection = client_connection.unwrap();
        let server_connection = server_connection.unwrap();
        let payload: Vec<u8> = (0..256 * 1024).map(|i| (i % 251) as u8).collect();
        let expected = payload.clone();
        let receive = async {
            let (mut send, mut recv) = server_connection.accept_bi().await.unwrap();
            assert_eq!(recv.read_to_end(expected.len()).await.unwrap(), expected);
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
        {
            let progress = socket.progress.lock().unwrap();
            assert!(progress.partials > 0);
            assert_eq!(progress.partials, progress.blocks);
            assert!(progress.suffix.is_none());
        }
        client.close(0u32.into(), b"done");
        server.close(0u32.into(), b"done");
        tokio::join!(client.wait_idle(), server.wait_idle());
    })
    .await
    .unwrap();
}
