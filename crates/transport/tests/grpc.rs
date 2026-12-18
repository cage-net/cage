use bytes::Bytes;
use outbound::{Exit, Target};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::mpsc,
};
use transport::{
    Client, Tls, Transport,
    server::{Accepted, Listener},
};
#[path = "../../protocols/socks5/tests/support/mod.rs"]
mod dialer;

#[tokio::test(flavor = "current_thread")]
async fn logs_one_ja4_for_a_shared_tls_connection() {
    #[derive(Clone, Default)]
    struct Logs(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Logs {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            std::io::Write::write(&mut *self.0.lock().unwrap(), bytes)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let logs = Logs::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    tokio::time::timeout(Duration::from_secs(5), async {
        use tokio_rustls::rustls;
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
        let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert.der().clone()], key.into())
        .unwrap();
        let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let grpc = Transport::Grpc {
            service_name: "test".into(),
        };
        let listener = Listener::new(socket, Some(Arc::new(tls)), grpc.clone()).unwrap();
        let (tx, mut rx) = mpsc::channel::<Accepted>(1);
        let task = tokio::spawn(async move { listener.serve(tx).await.unwrap() });
        let versioned = transport::tls_fingerprint_profiles();
        let aliases = versioned
            .iter()
            .filter(|name| name.contains('_'))
            .map(|name| (Some(name.as_str()), None));
        let profiles = [(None, None)]
            .into_iter()
            .chain(
                cfg!(feature = "tls-fingerprint")
                    .then_some(
                        [
                            ("chrome", "t13d1515h2_8daaf6152771_0a20fe35d3a5"),
                            ("firefox", "t13d1717h2_5b57614c22b0_3cbfd9057e0d"),
                            ("safari", "t13d1813h2_e8a523a41297_7f0f34a4126d"),
                            ("okhttp", "t13d1512h2_8daaf6152771_40271e0a5736"),
                        ]
                        .map(|(profile, ja4)| (Some(profile), Some(ja4))),
                    )
                    .into_iter()
                    .flatten(),
            )
            .chain(aliases);
        for (profile, expected) in profiles {
            let client = Client::new(
                Target {
                    host: addr.ip().to_string(),
                    port: addr.port(),
                },
                Some(Tls {
                    server_name: Some("localhost".into()),
                    skip_cert_verify: true,
                    client_fingerprint: profile.map(str::to_owned),
                    ..Tls::default()
                }),
                grpc.clone(),
                None,
            )
            .unwrap_or_else(|error| panic!("{profile:?}: {error}"));
            let first = client
                .connect(Exit::default())
                .await
                .unwrap_or_else(|error| panic!("{profile:?}: {error}"));
            let first_server = rx.recv().await.unwrap();
            let second = client.connect(Exit::default()).await.unwrap();
            let second_server = rx.recv().await.unwrap();
            assert_eq!(first_server.peer, second_server.peer);
            let output = String::from_utf8(std::mem::take(&mut *logs.0.lock().unwrap())).unwrap();
            let entries: Vec<_> = output
                .lines()
                .filter(|line| line.contains("cage::tls_fingerprint"))
                .collect();
            assert_eq!(entries.len(), 1);
            assert!(entries[0].contains(&format!("peer={}", first_server.peer)));
            let (_, logged) = entries[0].split_once("ja4=\"").unwrap();
            let (ja4, _) = logged.split_once('"').unwrap();
            if let Some(expected) = expected {
                assert_eq!(ja4, expected, "{profile:?}");
            } else {
                assert!(ja4.starts_with("t13d"));
                assert!(ja4.contains("h2_"));
            }
            drop((first, second, first_server, second_server));
        }
        drop(rx);
        task.await.unwrap();
    })
    .await
    .unwrap();
}

async fn raw_peer(
    response: Vec<u8>,
    grpc_status: &'static str,
    lazy: bool,
) -> (Client, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut connection = h2::server::handshake(tcp).await.unwrap();
        let (request, mut respond) = connection.accept().await.unwrap().unwrap();
        assert_eq!(request.uri().path(), "/test/Tun");
        assert_eq!(request.method(), "POST");
        assert_eq!(request.headers()["te"], "trailers");
        let body = request.into_body();
        let work = tokio::spawn(async move {
            let mut body = body;
            if lazy {
                let mut wire = Vec::new();
                while let Some(chunk) = body.data().await {
                    let chunk = chunk.unwrap();
                    wire.extend_from_slice(&chunk);
                    body.flow_control().release_capacity(chunk.len()).unwrap();
                }
                assert_eq!(wire, b"\x00\x00\x00\x00\x07\x0a\x05hello");
            }
            let mut send = respond
                .send_response(
                    http::Response::builder()
                        .header("content-type", "application/grpc")
                        .body(())
                        .unwrap(),
                    false,
                )
                .unwrap();
            // Split gRPC message headers, protobuf fields, and payload across arbitrary chunk boundaries.
            for chunk in response.chunks(2) {
                send.send_data(Bytes::copy_from_slice(chunk), false)
                    .unwrap();
            }
            let mut trailers = http::HeaderMap::new();
            trailers.insert("grpc-status", http::HeaderValue::from_static(grpc_status));
            send.send_trailers(trailers).unwrap();
            // Drain the request body so an unread request does not reset the stream and mask response parsing.
            if !lazy {
                while let Some(chunk) = body.data().await {
                    let chunk = chunk.unwrap();
                    body.flow_control().release_capacity(chunk.len()).unwrap();
                }
            }
        });
        while let Some(request) = connection.accept().await {
            request.unwrap();
        }
        work.await.unwrap();
    });
    (
        Client::new(
            Target {
                host: "127.0.0.1".into(),
                port,
            },
            None,
            Transport::Grpc {
                service_name: "test".into(),
            },
            None,
        )
        .unwrap(),
        task,
    )
}

#[tokio::test]
async fn standard_wire_encoding_and_delayed_headers_preserve_half_close() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (client, task) =
            raw_peer(b"\x00\x00\x00\x00\x07\x0a\x05reply".to_vec(), "0", true).await;
        let mut stream = client.connect(Exit::default()).await.unwrap();
        stream.write_all(b"hello").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"reply");
        drop(stream);
        drop(client);
        task.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn rejects_compression_lengths_protobuf_truncation_and_error_trailers() {
    tokio::time::timeout(Duration::from_secs(5), async {
        for (wire, status, kind) in [
            (vec![1, 0, 0, 0, 0], "0", std::io::ErrorKind::InvalidData),
            (vec![0, 0, 0x40, 0, 1], "0", std::io::ErrorKind::InvalidData),
            (
                vec![0, 0, 0, 0, 2, 0x0a, 0x7f],
                "0",
                std::io::ErrorKind::InvalidData,
            ),
            (
                vec![0, 0, 0, 0, 2, 0x0a],
                "0",
                std::io::ErrorKind::UnexpectedEof,
            ),
            (vec![], "7", std::io::ErrorKind::InvalidData),
        ] {
            let (client, task) = raw_peer(wire, status, false).await;
            let mut stream = client.connect(Exit::default()).await.unwrap();
            stream.shutdown().await.unwrap();
            assert_eq!(
                stream
                    .read_to_end(&mut Vec::new())
                    .await
                    .unwrap_err()
                    .kind(),
                kind
            );
            drop(stream);
            drop(client);
            task.await.unwrap();
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn upstream_dialer_reuses_connections_only_for_the_same_exit() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = Target {
            host: "127.0.0.1".into(),
            port: socket.local_addr().unwrap().port(),
        };
        let listener = Listener::new(
            socket,
            None,
            Transport::Grpc {
                service_name: "test".into(),
            },
        )
        .unwrap();
        let (tx, mut rx) = mpsc::channel::<Accepted>(1);
        let task = tokio::spawn(async move { listener.serve(tx).await.unwrap() });
        let (upstream, seen) = dialer::proxy().await;
        let client = Client::new(
            target.clone(),
            None,
            Transport::Grpc {
                service_name: "test".into(),
            },
            Some(Arc::new(socks5::Client::new(upstream))),
        )
        .unwrap();
        let first = client.connect(Exit::default()).await.unwrap();
        let first_server = rx.recv().await.unwrap();
        let second = client.connect(Exit::default()).await.unwrap();
        let second_server = rx.recv().await.unwrap();
        assert_eq!(first_server.peer, second_server.peer);
        let third = client
            .connect(Exit {
                dscp: Some(0),
                ..Exit::default()
            })
            .await
            .unwrap();
        let third_server = rx.recv().await.unwrap();
        assert_ne!(first_server.peer, third_server.peer);
        assert_eq!(*seen.lock().unwrap(), vec![target.clone(), target]);
        drop((
            first,
            second,
            third,
            first_server,
            second_server,
            third_server,
            client,
        ));
        drop(rx);
        task.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn mismatched_service_is_rejected_without_reaching_protocol_handler() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = Target {
            host: "127.0.0.1".into(),
            port: socket.local_addr().unwrap().port(),
        };
        let listener = Listener::new(
            socket,
            None,
            Transport::Grpc {
                service_name: "expected".into(),
            },
        )
        .unwrap();
        let (tx, mut rx) = mpsc::channel::<Accepted>(1);
        let task = tokio::spawn(async move { listener.serve(tx).await.unwrap() });
        let client = Client::new(
            target,
            None,
            Transport::Grpc {
                service_name: "wrong".into(),
            },
            None,
        )
        .unwrap();
        let mut stream = client.connect(Exit::default()).await.unwrap();
        assert_eq!(
            stream.read_u8().await.unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
        assert!(rx.try_recv().is_err());
        drop(stream);
        drop(client);
        drop(rx);
        task.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn stopping_listener_closes_active_http2_streams() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = Target {
            host: "127.0.0.1".into(),
            port: socket.local_addr().unwrap().port(),
        };
        let listener = Listener::new(
            socket,
            None,
            Transport::Grpc {
                service_name: "test".into(),
            },
        )
        .unwrap();
        let (tx, mut rx) = mpsc::channel::<Accepted>(1);
        let task = tokio::spawn(async move { listener.serve(tx).await.unwrap() });
        let client = Client::new(
            target,
            None,
            Transport::Grpc {
                service_name: "test".into(),
            },
            None,
        )
        .unwrap();
        let mut stream = client.connect(Exit::default()).await.unwrap();
        let server = rx.recv().await.unwrap();
        drop(rx);
        task.await.unwrap();
        let mut byte = [0];
        match stream.read(&mut byte).await {
            Ok(count) => assert_eq!(count, 0),
            Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset),
        }
        drop(server);
    })
    .await
    .unwrap();
}
