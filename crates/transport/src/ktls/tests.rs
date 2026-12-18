use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn pair(
    suite: rustls::SupportedCipherSuite,
    extract: bool,
) -> (client::TlsStream<BoxStream>, server::TlsStream<BoxStream>) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut provider = rustls::crypto::ring::default_provider();
    provider.cipher_suites = vec![suite];
    let provider = std::sync::Arc::new(provider);
    let mut server = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
        )
        .unwrap();
    server.enable_secret_extraction = extract;
    let server = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(server));
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let mut client = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.enable_secret_extraction = extract;
    let client = tokio_rustls::TlsConnector::from(std::sync::Arc::new(client));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (client, server) = tokio::join!(
        async {
            let tcp = Box::new(TcpStream::connect(addr).await.unwrap()) as BoxStream;
            client
                .connect("localhost".try_into().unwrap(), tcp)
                .await
                .unwrap()
        },
        async {
            let tcp = Box::new(listener.accept().await.unwrap().0) as BoxStream;
            server.accept(tcp).await.unwrap()
        },
    );
    (client, server)
}

fn offloaded(stream: &dyn outbound::Stream) -> Option<&Stream> {
    (stream as &dyn Any).downcast_ref()
}

#[tokio::test]
async fn tcp_lowat_survives_kernel_tls_handoff() {
    let (client, _server) = pair(rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256, true).await;
    let tcp = tcp_ref(&**client.get_ref().0).unwrap();
    outbound::set_tcp_not_sent_lowat(tcp, 262144).unwrap();
    let mut client: BoxStream = Box::new(client);
    offload_with_tcp_lowat(&mut client, 256 * 1024, Some(262144)).await.unwrap();
    let tcp = if let Some(stream) = offloaded(&*client) {
        stream.tcp()
    } else {
        let tls = (&*client as &dyn Any).downcast_ref::<super::Client>().unwrap();
        tcp_ref(&**tls.get_ref().0).unwrap()
    };
    let mut value = 0u32;
    let mut len = std::mem::size_of::<u32>() as libc::socklen_t;
    assert_eq!(unsafe {
        libc::getsockopt(tcp.as_raw_fd(), libc::IPPROTO_TCP, 25, (&mut value as *mut u32).cast(), &mut len)
    }, 0);
    assert_eq!(value, 262144);
}

#[tokio::test]
async fn preserves_buffered_plaintext_and_tls_half_close_for_supported_ciphers() {
    use rustls::crypto::ring::cipher_suite::*;
    for suite in [
        TLS13_AES_128_GCM_SHA256,
        TLS13_AES_256_GCM_SHA384,
        TLS13_CHACHA20_POLY1305_SHA256,
    ] {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let (mut client, mut server) = pair(suite, true).await;
            client.write_all(b"request-prefix").await.unwrap();
            client.flush().await.unwrap();
            server.read_exact(&mut [0; 8]).await.unwrap();
            server.write_all(b"reply-pending").await.unwrap();
            server.flush().await.unwrap();
            client.read_exact(&mut [0; 6]).await.unwrap();
            let mut server: BoxStream = Box::new(server);
            let mut client: BoxStream = Box::new(client);
            offload(&mut server, 256 * 1024).await.unwrap();
            offload(&mut client, 256 * 1024).await.unwrap();
            if std::env::var_os("CAGE_REQUIRE_KTLS").is_some() {
                assert!(
                    offloaded(&*server).is_some(),
                    "server must use kTLS for {suite:?}"
                );
                assert!(
                    offloaded(&*client).is_some(),
                    "client must use kTLS for {suite:?}"
                );
            }
            assert_eq!(offloaded(&*client).is_some(), offloaded(&*server).is_some());
            let mut prefix = [0; 6];
            server.read_exact(&mut prefix).await.unwrap();
            assert_eq!(&prefix, b"prefix");
            let mut pending = [0; 7];
            client.read_exact(&mut pending).await.unwrap();
            assert_eq!(&pending, b"pending");
            client.write_all(b"upload").await.unwrap();
            client.shutdown().await.unwrap();
            let mut upload = Vec::new();
            server.read_to_end(&mut upload).await.unwrap();
            assert_eq!(upload, b"upload");
            server.write_all(b"download").await.unwrap();
            server.shutdown().await.unwrap();
            let mut download = Vec::new();
            client.read_to_end(&mut download).await.unwrap();
            assert_eq!(download, b"download");
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn switches_to_userspace_when_secret_extraction_is_disabled() {
    let (mut client, server) = pair(
        rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256,
        false,
    )
    .await;
    let mut server: BoxStream = Box::new(server);
    offload(&mut server, 256 * 1024).await.unwrap();
    assert!((&*server as &dyn Any).is::<Server>());
    client.write_all(b"ok").await.unwrap();
    client.shutdown().await.unwrap();
    let mut result = Vec::new();
    server.read_to_end(&mut result).await.unwrap();
    assert_eq!(result, b"ok");
}

#[tokio::test]
async fn splice_resumes_after_fragmented_ticket_and_propagates_close_notify() {
    use std::os::fd::{FromRawFd, OwnedFd};
    let (client, server) = pair(
        rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256,
        true,
    )
    .await;
    let (mut client, mut server): (BoxStream, BoxStream) = (Box::new(client), Box::new(server));
    offload(&mut client, 256 * 1024).await.unwrap();
    offload(&mut server, 256 * 1024).await.unwrap();
    let Some(client_tls) = offloaded(&*client) else {
        assert!(std::env::var_os("CAGE_REQUIRE_KTLS").is_none());
        return;
    };
    if std::env::var_os("CAGE_REQUIRE_KTLS_SPLICE").is_some() {
        assert_ne!(client_tls.capabilities.splice_rx, RxSplice::Unavailable);
    }
    let server_tls = offloaded(&*server).unwrap();
    // Valid TLS 1.3 NewSessionTicket with a one-byte ticket, split across two records.
    let ticket = [4, 0, 0, 14, 0, 0, 0, 60, 0, 0, 0, 0, 0, 0, 1, 0xaa, 0, 0];
    for part in [&ticket[..2], &ticket[2..]] {
        server_tls
            .tcp()
            .async_io(Interest::WRITABLE, || {
                socket::send_control(server_tls.tcp(), HANDSHAKE, part)
            })
            .await
            .unwrap();
    }

    let mut fds = [0; 2];
    // SAFETY: pipe2 writes into the live two-element array.
    assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
    // SAFETY: the descriptors were just created and each is owned once.
    let (read, write) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    // SAFETY: F_GETPIPE_SZ queries the capacity of this open pipe.
    let capacity = unsafe { libc::fcntl(write.as_raw_fd(), libc::F_GETPIPE_SZ) };
    assert!(capacity > 0);
    let count = (capacity as usize).min(4 * MAX_RECORD);
    let mut read = std::fs::File::from(read);
    let mut buffer = Vec::new();
    let expected: Vec<_> = (0..3 * MAX_RECORD + 19)
        .map(|offset| (offset % 251) as u8)
        .collect();
    let send = async {
        server.write_all(&expected).await.unwrap();
        server.shutdown().await.unwrap();
    };
    let receive = async {
        let mut data = Vec::new();
        loop {
            let received = std::future::poll_fn(|cx| {
                client_tls.poll_splice_read(cx, write.as_raw_fd(), count, &mut buffer)
            })
            .await
            .unwrap();
            match received {
                Spliced::Buffered(0) => break,
                Spliced::Pipe(count)
                    if client_tls.capabilities.splice_rx != RxSplice::Unavailable =>
                {
                    let offset = data.len();
                    data.resize(offset + count, 0);
                    read.read_exact(&mut data[offset..]).unwrap();
                }
                Spliced::Buffered(count)
                    if client_tls.capabilities.splice_rx == RxSplice::Unavailable =>
                {
                    data.extend_from_slice(&buffer[..count]);
                }
                _ => panic!("TLS payload did not follow the probed receive path"),
            }
        }
        assert_eq!(data, expected);
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        tokio::join!(send, receive)
    })
    .await
    .unwrap();
    client.write_all(b"reverse direction").await.unwrap();
    client.shutdown().await.unwrap();
    let mut reply = Vec::new();
    server.read_to_end(&mut reply).await.unwrap();
    assert_eq!(reply, b"reverse direction");
}

#[tokio::test]
async fn rustls_key_update_is_applied_or_closed_cleanly() {
    let (mut client, server) = pair(
        rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256,
        true,
    )
    .await;
    let mut server: BoxStream = Box::new(server);
    offload(&mut server, 256 * 1024).await.unwrap();
    let Some(server_tls) = offloaded(&*server) else {
        assert!(std::env::var_os("CAGE_REQUIRE_KTLS").is_none());
        return;
    };
    let rekey = server_tls.capabilities.rekey;
    if std::env::var_os("CAGE_REQUIRE_KTLS_REKEY").is_some() {
        assert!(rekey, "test kernel must support TLS rekeying");
    }
    let (received, reply) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        tokio::join!(
            async {
                client.get_mut().1.refresh_traffic_keys().unwrap();
                client.write_all(b"after update").await.unwrap();
                client.flush().await.unwrap();
                let mut reply = Vec::new();
                client.read_to_end(&mut reply).await.unwrap();
                reply
            },
            async {
                let mut data = [0; 12];
                let bytes = if rekey {
                    server.read_exact(&mut data).await.unwrap();
                    server.write_all(b"new keys").await.unwrap();
                    server.shutdown().await.unwrap();
                    data.len()
                } else {
                    server.read(&mut data).await.unwrap()
                };
                data[..bytes].to_vec()
            }
        )
    })
    .await
    .map(|(reply, received)| (received, reply))
    .unwrap();
    if rekey {
        assert_eq!(received, b"after update");
        assert_eq!(reply, b"new keys");
    } else {
        assert!(received.is_empty() && reply.is_empty());
    }
}

#[tokio::test]
async fn preserves_a_partially_buffered_record_across_a_handoff_attempt() {
    use std::io::Write as _;
    let (mut client, mut server) = pair(
        rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256,
        true,
    )
    .await;
    let mut record = Vec::new();
    let client_tls = client.get_mut().1;
    client_tls.writer().write_all(b"held").unwrap();
    client_tls.write_tls(&mut record).unwrap();

    let split = 7;
    let server_tls = server.get_mut().1;
    server_tls.read_tls(&mut &record[..split]).unwrap();
    server_tls.process_new_packets().unwrap();
    assert!(server_tls.buffered_tls_record_remaining().is_some());
    let mut server: BoxStream = Box::new(server);
    offload(&mut server, 256 * 1024).await.unwrap();
    assert!((&*server as &dyn Any).is::<Server>());

    client
        .get_mut()
        .0
        .write_all(&record[split..])
        .await
        .unwrap();
    let inner = (&*server as &dyn Any).downcast_ref::<Server>().unwrap();
    tcp_ref(&**inner.get_ref().0)
        .unwrap()
        .readable()
        .await
        .unwrap();
    offload(&mut server, 256 * 1024).await.unwrap();
    if std::env::var_os("CAGE_REQUIRE_KTLS").is_some() {
        assert!(offloaded(&*server).is_some());
    }

    client.write_all(b"next").await.unwrap();
    client.flush().await.unwrap();
    let mut received = [0; 8];
    server.read_exact(&mut received).await.unwrap();
    assert_eq!(&received, b"heldnext");
}

#[tokio::test]
async fn strict_eof_rejects_tcp_close_after_complete_record() {
    let (mut client, server) = pair(
        rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256,
        true,
    )
    .await;
    let mut server: BoxStream = Box::new(server);
    offload(&mut server, 256 * 1024).await.unwrap();
    if std::env::var_os("CAGE_REQUIRE_KTLS").is_some() {
        assert!(offloaded(&*server).is_some());
    }
    client.write_all(b"request").await.unwrap();
    client.flush().await.unwrap();
    server.read_exact(&mut [0; 7]).await.unwrap();
    client.get_mut().0.shutdown().await.unwrap();
    assert_eq!(
        server.read(&mut [0]).await.unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
}
