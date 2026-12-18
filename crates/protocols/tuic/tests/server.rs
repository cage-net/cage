//! Interop tests between the inbound listener and the real TUIC client using the shared request contract.
use inbound::{DatagramContext, Kind, Listener as _, Outcome};
use outbound::{Exit, Outbound, Target};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::mpsc,
    task::JoinHandle,
};
use tuic::{Config, Tuic, UdpMode};
const UUID: [u8; 16] = [7; 16];
struct Server {
    address: std::net::SocketAddr,
    task: JoinHandle<()>,
    received: mpsc::Receiver<inbound::Accepted>,
}
impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}
fn server() -> Server {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert.cert.der().clone()], key.into())
    .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
    let endpoint = quinn::Endpoint::server(
        quinn::ServerConfig::with_crypto(Arc::new(quic)),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let listener = tuic::server::Listener::new(
        endpoint,
        vec![tuic::server::User {
            uuid: UUID,
            password: "secret".into(),
        }],
    )
    .unwrap();
    let address = listener.local_addr().unwrap();
    let (tx, received) = mpsc::channel(64);
    let task = tokio::spawn(async move { listener.serve(tx).await.unwrap() });
    Server {
        address,
        task,
        received,
    }
}
fn client(server: &Server, mode: UdpMode, password: &str) -> Tuic {
    let mut config = Config::new(
        Target {
            host: "127.0.0.1".into(),
            port: server.address.port(),
        },
        UUID,
        password.into(),
    );
    config.server_name = Some("localhost".into());
    config.skip_cert_verify = true;
    config.udp_mode = mode;
    Tuic::new(config).unwrap()
}
fn target(port: u16) -> Target {
    Target {
        host: "example.com".into(),
        port,
    }
}
#[tokio::test]
async fn tcp_and_half_close() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut server = server();
        let client = client(&server, UdpMode::Native, "secret");
        let mut stream = client
            .connect_tcp(&target(443), Exit::default())
            .await
            .unwrap();
        stream.write_all(b"request").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut accepted = server.received.recv().await.unwrap();
        assert_eq!(accepted.request.target, target(443));
        assert!(matches!(accepted.request.kind, Kind::Tcp { .. }));
        accepted
            .request
            .responder
            .respond(&mut *accepted.stream, Outcome::Connected)
            .await
            .unwrap();
        let mut data = Vec::new();
        accepted.stream.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, b"request");
        accepted.stream.write_all(b"response").await.unwrap();
        accepted.stream.shutdown().await.unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"response");
    })
    .await
    .unwrap();
}
#[tokio::test]
async fn udp_both_modes_fragmentation_multiple_targets_and_dissociate() {
    tokio::time::timeout(Duration::from_secs(15), async {
        for mode in [UdpMode::Native, UdpMode::Quic] {
            let mut server = server();
            let client = client(&server, mode, "secret");
            let udp = client.udp_session(Exit::default()).await.unwrap();
            let payload = vec![42; 5000];
            udp.send_to(&target(53), &payload).await.unwrap();
            let accepted = server.received.recv().await.unwrap();
            let Kind::Datagrams(factory) = accepted.request.kind else {
                panic!("expected datagrams")
            };
            let ingress = factory
                .open(
                    accepted.stream,
                    DatagramContext {
                        listen: server.address,
                        peer: accepted.peer,
                        local: accepted.local,
                    },
                )
                .await
                .unwrap();
            assert_eq!(
                ingress.recv_from().await.unwrap(),
                (target(53), payload.clone())
            );
            ingress.send_to(&target(53), &payload).await.unwrap();
            assert_eq!(udp.recv_from().await.unwrap(), (target(53), payload));
            udp.send_to(&target(5353), b"next").await.unwrap();
            assert_eq!(
                ingress.recv_from().await.unwrap(),
                (target(5353), b"next".to_vec())
            );
            drop(udp);
            assert!(
                tokio::time::timeout(Duration::from_secs(2), ingress.recv_from())
                    .await
                    .unwrap()
                    .is_err()
            );
        }
    })
    .await
    .unwrap();
}
#[tokio::test]
async fn authentication_rejects_tcp_and_udp_before_handoff() {
    tokio::time::timeout(Duration::from_secs(10), async {
        for mode in [UdpMode::Native, UdpMode::Quic] {
            let mut server = server();
            let client = client(&server, mode, "wrong");
            if let Ok(mut stream) = client.connect_tcp(&target(443), Exit::default()).await {
                let _ = stream.write_all(b"blocked").await;
                let mut buf = [0; 1];
                let result = stream.read(&mut buf).await;
                assert!(result.is_err() || matches!(result, Ok(0)));
            }
            assert!(matches!(
                tokio::time::timeout(Duration::from_millis(100), server.received.recv()).await,
                Err(_) | Ok(None)
            ));
        }
    })
    .await
    .unwrap();
}
#[tokio::test]
async fn concurrent_streams_share_authenticated_connection() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut server = server();
        let client = Arc::new(client(&server, UdpMode::Native, "secret"));
        let mut tasks = tokio::task::JoinSet::new();
        for i in 0..32u16 {
            let client = client.clone();
            tasks.spawn(async move {
                let mut stream = client
                    .connect_tcp(&target(1000 + i), Exit::default())
                    .await
                    .unwrap();
                stream.write_all(&i.to_be_bytes()).await.unwrap();
                let mut reply = [0; 2];
                stream.read_exact(&mut reply).await.unwrap();
                assert_eq!(reply, i.to_be_bytes());
            });
        }
        for _ in 0..32 {
            let mut a = server.received.recv().await.unwrap();
            tokio::spawn(async move {
                let mut data = [0; 2];
                a.stream.read_exact(&mut data).await.unwrap();
                a.stream.write_all(&data).await.unwrap();
                a.stream.shutdown().await.unwrap();
            });
        }
        while let Some(result) = tasks.join_next().await {
            result.unwrap();
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn rejected_udp_authentication_never_hands_off() {
    tokio::time::timeout(Duration::from_secs(10), async {
        for mode in [UdpMode::Native, UdpMode::Quic] {
            let mut server = server();
            let client = client(&server, mode, "wrong");
            if let Ok(udp) = client.udp_session(Exit::default()).await {
                let _ = udp.send_to(&target(53), b"blocked").await;
                assert!(udp.recv_from().await.is_err());
            }
            assert!(
                tokio::time::timeout(Duration::from_millis(100), server.received.recv())
                    .await
                    .is_err()
            );
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn listener_cancellation_ends_udp_association() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut server = server();
        let client = client(&server, UdpMode::Native, "secret");
        let udp = client.udp_session(Exit::default()).await.unwrap();
        udp.send_to(&target(53), b"first").await.unwrap();
        let a = server.received.recv().await.unwrap();
        let Kind::Datagrams(factory) = a.request.kind else {
            panic!("expected datagrams")
        };
        let ingress = factory
            .open(
                a.stream,
                DatagramContext {
                    listen: server.address,
                    peer: a.peer,
                    local: a.local,
                },
            )
            .await
            .unwrap();
        ingress.recv_from().await.unwrap();
        server.task.abort();
        assert!(
            tokio::time::timeout(Duration::from_secs(2), ingress.recv_from())
                .await
                .unwrap()
                .is_err()
        );
        assert!(
            tokio::time::timeout(Duration::from_secs(2), udp.recv_from())
                .await
                .unwrap()
                .is_err()
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn discarded_factory_and_unpolled_open_release_association() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut server = server();
        let client = client(&server, UdpMode::Native, "secret");
        let udp = client.udp_session(Exit::default()).await.unwrap();
        for poll_open in [false, true] {
            udp.send_to(&target(53), b"discard").await.unwrap();
            let a = server.received.recv().await.unwrap();
            if poll_open {
                let Kind::Datagrams(factory) = a.request.kind else {
                    panic!("expected datagrams")
                };
                drop(factory.open(
                    a.stream,
                    DatagramContext {
                        listen: server.address,
                        peer: a.peer,
                        local: a.local,
                    },
                ));
            } else {
                drop(a);
            }
        }
        udp.send_to(&target(5353), b"alive").await.unwrap();
        let a = server.received.recv().await.unwrap();
        let Kind::Datagrams(factory) = a.request.kind else {
            panic!("expected datagrams")
        };
        let ingress = factory
            .open(
                a.stream,
                DatagramContext {
                    listen: server.address,
                    peer: a.peer,
                    local: a.local,
                },
            )
            .await
            .unwrap();
        assert_eq!(
            ingress.recv_from().await.unwrap(),
            (target(5353), b"alive".to_vec())
        );
    })
    .await
    .unwrap();
}

async fn raw_connection(server: &Server) -> (quinn::Endpoint, quinn::Connection) {
    raw_connection_with(server, quinn::TransportConfig::default()).await
}
async fn raw_connection_with(
    server: &Server,
    transport: quinn::TransportConfig,
) -> (quinn::Endpoint, quinn::Connection) {
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let config = tls::client_config(&[b"h3".to_vec()], true, true).unwrap();
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(config)).unwrap();
    let mut client = quinn::ClientConfig::new(Arc::new(crypto));
    client.transport_config(Arc::new(transport));
    endpoint.set_default_client_config(client);
    let connection = endpoint
        .connect(server.address, "localhost")
        .unwrap()
        .await
        .unwrap();
    (endpoint, connection)
}
async fn raw_authenticate(connection: &quinn::Connection) {
    let mut token = [0; 32];
    connection
        .export_keying_material(&mut token, &UUID, b"secret")
        .unwrap();
    let mut send = connection.open_uni().await.unwrap();
    let mut data = vec![5, 0];
    data.extend_from_slice(&UUID);
    data.extend_from_slice(&token);
    send.write_all(&data).await.unwrap();
    send.finish().unwrap();
}
async fn raw_tcp(connection: &quinn::Connection, port: u16) -> (quinn::SendStream, quinn::RecvStream) {
    let (mut send, recv) = connection.open_bi().await.unwrap();
    let mut command = vec![5, 1, 1, 127, 0, 0, 1];
    command.extend_from_slice(&port.to_be_bytes());
    send.write_all(&command).await.unwrap();
    (send, recv)
}
fn raw_packet(byte: u8) -> Vec<u8> {
    // assoc=1, packet=1, total=1, fragment=0, size=1, address=127.0.0.1:53
    vec![5, 2, 0, 1, 0, 1, 1, 0, 0, 1, 1, 127, 0, 0, 1, 0, 53, byte]
}
#[tokio::test]
async fn first_packet_fixes_udp_mode_and_later_mixed_mode_is_dropped() {
    tokio::time::timeout(Duration::from_secs(10), async {
        for native in [true, false] {
            let mut server = server();
            let (_endpoint, connection) = raw_connection(&server).await;
            raw_authenticate(&connection).await;
            let packet = raw_packet(42);
            if native {
                connection.send_datagram(packet.into()).unwrap();
            } else {
                let mut send = connection.open_uni().await.unwrap();
                send.write_all(&packet).await.unwrap();
                send.finish().unwrap();
            }
            let a = server.received.recv().await.unwrap();
            let Kind::Datagrams(factory) = a.request.kind else {
                panic!("expected datagrams")
            };
            let ingress = factory
                .open(
                    a.stream,
                    DatagramContext {
                        listen: server.address,
                        peer: a.peer,
                        local: a.local,
                    },
                )
                .await
                .unwrap();
            let (target, data) = ingress.recv_from().await.unwrap();
            assert_eq!(data, [42]);
            let packet = raw_packet(43);
            if native {
                let mut send = connection.open_uni().await.unwrap();
                send.write_all(&packet).await.unwrap();
                send.finish().unwrap();
            } else {
                connection.send_datagram(packet.into()).unwrap();
            }
            assert!(
                tokio::time::timeout(Duration::from_millis(100), ingress.recv_from())
                    .await
                    .is_err()
            );
            ingress.send_to(&target, b"reply").await.unwrap();
            let reply = if native {
                connection.read_datagram().await.unwrap().to_vec()
            } else {
                connection
                    .accept_uni()
                    .await
                    .unwrap()
                    .read_to_end(1024)
                    .await
                    .unwrap()
            };
            assert!(reply.ends_with(b"reply"));
        }
    })
    .await
    .unwrap();
}
#[tokio::test]
async fn packet_stream_waits_for_authentication_before_handoff() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut server = server();
        let (_endpoint, connection) = raw_connection(&server).await;
        let mut send = connection.open_uni().await.unwrap();
        send.write_all(&raw_packet(42)).await.unwrap();
        send.finish().unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), server.received.recv())
                .await
                .is_err()
        );
        raw_authenticate(&connection).await;
        assert!(matches!(
            server.received.recv().await.unwrap().request.kind,
            Kind::Datagrams(_)
        ));
    })
    .await
    .unwrap();
}

/// When connection-level flow control credit is exhausted by other streams, peer STOP_SENDING must fail the write and reset the stream; otherwise the writer hangs forever and the peer never releases credit.
#[tokio::test]
async fn stop_sending_ends_write_blocked_by_connection_flow_control() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut server = server();
        let mut transport = quinn::TransportConfig::default();
        transport
            .receive_window(64_000u32.into())
            .stream_receive_window(1_000_000u32.into());
        let (_endpoint, connection) = raw_connection_with(&server, transport).await;
        raw_authenticate(&connection).await;
        // This stream never reads, exhausting the connection receive window.
        let (_send, _unread) = raw_tcp(&connection, 443).await;
        let mut filler = server.received.recv().await.unwrap();
        let filler = tokio::spawn(async move {
            let chunk = vec![0; 16 * 1024];
            while filler.stream.write_all(&chunk).await.is_ok() {}
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        let (_send, mut recv) = raw_tcp(&connection, 444).await;
        let mut stopped = server.received.recv().await.unwrap();
        let writer = tokio::spawn(async move { stopped.stream.write_all(b"data").await });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!writer.is_finished(), "writer should be blocked by connection-level flow control");
        recv.stop(0u32.into()).unwrap();
        assert!(writer.await.unwrap().is_err());
        filler.abort();
    })
    .await
    .unwrap();
}
