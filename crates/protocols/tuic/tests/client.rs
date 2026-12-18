//! Validates the client against a minimal server implementing the TUIC v5 specification.

use outbound::{Datagrams, Error, Exit, Outbound, Target};
use quinn::{Connection, Endpoint};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tuic::{Config, Pool, Tuic, UdpMode, parse_uuid};

const UUID: &str = "f81c4f7a-3b5d-4e9a-8c21-0abcdef01234";
const PASSWORD: &str = "correct horse";

#[path = "../../socks5/tests/support/mod.rs"]
mod dialer_testing;

#[tokio::test]
async fn dialer_relays_quic_tcp_and_both_udp_modes() {
    tokio::time::timeout(Duration::from_secs(15), async {
        for mode in [UdpMode::Native, UdpMode::Quic] {
            let server = spawn_server().await;
            let (proxy, seen) = dialer_testing::proxy().await;
            let mut config = Config::new(
                target("127.0.0.1", server.address.port()),
                parse_uuid(UUID).unwrap(),
                PASSWORD.into(),
            );
            config.dedicated_drivers = true;
            config.server_name = Some("localhost".into());
            config.skip_cert_verify = true;
            config.udp_mode = mode;
            config.pool.spare = 0;
            let tuic =
                Tuic::with_dialer(config, Some(Arc::new(socks5::Client::new(proxy)))).unwrap();
            let tcp = tuic
                .connect_tcp(&target("example.com", 443), Exit::default())
                .await
                .unwrap();
            // Larger than the adapter queue capacity to exercise backpressure and wakeups when QUIC sends through a dialer.
            let payload = vec![37; 256 * 1024];
            let expected = payload.clone();
            let (mut read, mut write) = tokio::io::split(tcp);
            let writer = tokio::spawn(async move {
                write.write_all(&payload).await.unwrap();
            });
            let mut reply = vec![0; expected.len()];
            read.read_exact(&mut reply).await.unwrap();
            writer.await.unwrap();
            assert_eq!(reply, expected);
            let udp = tuic.udp_session(Exit::default()).await.unwrap();
            let destination = target("example.com", 53);
            let payload = vec![42; 5000];
            udp.send_to(&destination, &payload).await.unwrap();
            assert_eq!(receive(&*udp).await, (destination, payload));
            assert!(
                seen.lock()
                    .unwrap()
                    .iter()
                    .all(|t| t == &target("127.0.0.1", server.address.port()))
            );
            assert!(!seen.lock().unwrap().is_empty());
            assert_eq!(server.connections.load(Ordering::SeqCst), 1);
            server.close_all();
            assert!(receive_error(&*udp).await);
        }
    })
    .await
    .unwrap();
}

async fn receive_error(session: &dyn Datagrams) -> bool {
    tokio::time::timeout(Duration::from_secs(2), session.recv_from())
        .await
        .unwrap()
        .is_err()
}

/// Incomplete fragments: (association ID, packet ID) -> fragment slots.
type Fragments = HashMap<(u16, u16), Vec<Option<Vec<u8>>>>;

/// UDP-related commands received by the server.
#[derive(Default)]
struct UdpLog {
    /// Reassembled datagrams: (target address, payload).
    packets: Mutex<Vec<(String, Vec<u8>)>>,
    /// Number of `Packet` frames received via datagram (counting each fragment).
    datagrams: AtomicUsize,
    dissociated: Mutex<Vec<u16>>,
    pending: Mutex<Fragments>,
}

struct Server {
    address: SocketAddr,
    udp: Arc<UdpLog>,
    echo_port: u16,
    connections: Arc<AtomicUsize>,
    authenticated: Arc<AtomicUsize>,
    requested: Arc<Mutex<Vec<String>>>,
    live: Arc<Mutex<Vec<Connection>>>,
}

impl Server {
    fn close_all(&self) {
        for connection in self.live.lock().unwrap().drain(..) {
            connection.close(0u32.into(), b"test");
        }
    }
}

async fn spawn_echo() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut read, mut write) = stream.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    });
    port
}

async fn spawn_server() -> Server {
    spawn_server_with_backpressure(None, None).await
}

async fn spawn_server_with_backpressure(
    window: Option<u32>,
    paused: Option<watch::Receiver<bool>>,
) -> Server {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert = certified.cert.der().clone();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key.into())
        .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(tls)).unwrap();
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(quic));
    if let Some(window) = window {
        let mut transport = quinn::TransportConfig::default();
        transport
            .receive_window(window.into())
            .stream_receive_window(window.into());
        config.transport_config(Arc::new(transport));
    }
    let endpoint = Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();

    let server = Server {
        address: endpoint.local_addr().unwrap(),
        udp: Arc::default(),
        echo_port: spawn_echo().await,
        connections: Arc::default(),
        authenticated: Arc::default(),
        requested: Arc::default(),
        live: Arc::default(),
    };
    let (connections, authenticated, requested, live, echo_port, udp) = (
        server.connections.clone(),
        server.authenticated.clone(),
        server.requested.clone(),
        server.live.clone(),
        server.echo_port,
        server.udp.clone(),
    );
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let Ok(connection) = incoming.await else {
                continue;
            };
            connections.fetch_add(1, Ordering::SeqCst);
            live.lock().unwrap().push(connection.clone());
            tokio::spawn(serve(
                connection,
                authenticated.clone(),
                requested.clone(),
                echo_port,
                udp.clone(),
                paused.clone(),
            ));
        }
    });
    server
}

async fn serve(
    connection: Connection,
    authenticated: Arc<AtomicUsize>,
    requested: Arc<Mutex<Vec<String>>>,
    echo_port: u16,
    udp: Arc<UdpLog>,
    paused: Option<watch::Receiver<bool>>,
) {
    let (ok_tx, ok_rx) = watch::channel(false);
    let datagrams = connection.clone();
    let datagram_log = udp.clone();
    tokio::spawn(async move {
        while let Ok(bytes) = datagrams.read_datagram().await {
            handle_udp(&datagrams, &datagram_log, &bytes, true);
        }
    });
    let uni = connection.clone();
    tokio::spawn(async move {
        let Ok(mut stream) = uni.accept_uni().await else {
            return;
        };
        let mut command = [0u8; 50];
        if stream.read_exact(&mut command).await.is_err() {
            return;
        }
        let uuid = parse_uuid(UUID).unwrap();
        let mut expected = [0u8; 32];
        uni.export_keying_material(&mut expected, &uuid, PASSWORD.as_bytes())
            .unwrap();
        if command[..2] == [5, 0] && command[2..18] == uuid && command[18..] == expected {
            authenticated.fetch_add(1, Ordering::SeqCst);
            let _ = ok_tx.send(true);
        } else {
            uni.close(1u32.into(), b"authentication failed");
        }
        // Subsequent unidirectional streams carry quic-mode Packet and Dissociate commands.
        while let Ok(mut stream) = uni.accept_uni().await {
            let (uni, udp) = (uni.clone(), udp.clone());
            tokio::spawn(async move {
                if let Ok(bytes) = stream.read_to_end(1 << 20).await {
                    handle_udp(&uni, &udp, &bytes, false);
                }
            });
        }
    });
    while let Ok((mut send, mut recv)) = connection.accept_bi().await {
        let (mut ok, requested, paused) = (ok_rx.clone(), requested.clone(), paused.clone());
        tokio::spawn(async move {
            let mut head = [0u8; 3];
            if recv.read_exact(&mut head).await.is_err() {
                return;
            }
            assert_eq!(head[..2], [5, 1]);
            let host = match head[2] {
                0 => {
                    let length = recv.read_u8().await.unwrap() as usize;
                    let mut name = vec![0u8; length];
                    recv.read_exact(&mut name).await.unwrap();
                    String::from_utf8(name).unwrap()
                }
                1 => {
                    let mut octets = [0u8; 4];
                    recv.read_exact(&mut octets).await.unwrap();
                    std::net::Ipv4Addr::from(octets).to_string()
                }
                other => panic!("unexpected address type {other}"),
            };
            let port = recv.read_u16().await.unwrap();
            // Before authentication completes, read only the command header and pause.
            if !matches!(
                tokio::time::timeout(Duration::from_secs(3), ok.wait_for(|ok| *ok)).await,
                Ok(Ok(_))
            ) {
                return;
            }
            requested.lock().unwrap().push(format!("{host}:{port}"));
            if host == "bulk.test"
                && let Some(mut paused) = paused
            {
                let _ = paused.wait_for(|paused| !*paused).await;
            }
            let mut target = TcpStream::connect(("127.0.0.1", echo_port)).await.unwrap();
            let mut client = tokio::io::join(recv, &mut send);
            let _ = tokio::io::copy_bidirectional(&mut client, &mut target).await;
            let _ = send.finish();
        });
    }
}

#[tokio::test]
async fn blocked_upload_does_not_stall_new_requests_or_abort_existing_streams() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let (resume, paused) = watch::channel(true);
        let server = spawn_server_with_backpressure(Some(4096), Some(paused)).await;
        let mut config = Config::new(
            target("127.0.0.1", server.address.port()),
            parse_uuid(UUID).unwrap(),
            PASSWORD.into(),
        );
        config.dedicated_drivers = true;
        config.server_name = Some("localhost".into());
        config.skip_cert_verify = true;
        config.pool.spare = 0;
        let tuic = Tuic::new(config).unwrap();
        let bulk = tuic
            .connect_tcp(&target("bulk.test", 443), Exit::default())
            .await
            .unwrap();
        let (mut bulk, mut upload) = tokio::io::split(bulk);
        let payload = vec![37; 64 * 1024];
        let bytes = payload.clone();
        let writer = tokio::spawn(async move {
            upload.write_all(&bytes).await.unwrap();
        });
        while server.requested.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;

        let started = std::time::Instant::now();
        let mut small = tokio::time::timeout(
            Duration::from_secs(3),
            tuic.connect_tcp(&target("small.test", 443), Exit::default()),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "should not wait for command timeout when backpressure is already present"
        );
        small.write_all(b"small").await.unwrap();
        let mut reply = [0u8; 5];
        small.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"small");
        assert_eq!(server.connections.load(Ordering::SeqCst), 2);

        resume.send(false).unwrap();
        writer.await.unwrap();
        let mut reply = vec![0u8; payload.len()];
        bulk.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, payload);
        server.close_all();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cancelled_upload_releases_connection_credit_without_reconnecting() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (_resume, paused) = watch::channel(true);
        let server = spawn_server_with_backpressure(Some(4096), Some(paused)).await;
        let tuic = client(&server, PASSWORD, false);
        let mut bulk = tuic
            .connect_tcp(&target("bulk.test", 443), Exit::default())
            .await
            .unwrap();
        let upload = tokio::spawn(async move {
            bulk.write_all(&vec![37; 64 * 1024]).await.unwrap();
        });
        while server.requested.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        upload.abort();
        let _ = upload.await;
        // Server releases connection credit upon receiving RESET_STREAM without waiting for the paused target to resume.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut small = tuic
            .connect_tcp(&target("small.test", 443), Exit::default())
            .await
            .unwrap();
        small.write_all(b"small").await.unwrap();
        let mut reply = [0u8; 5];
        small.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"small");
        assert_eq!(server.connections.load(Ordering::SeqCst), 1);
        server.close_all();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn saturated_cached_pool_preserves_uploads_and_reclaims_retired_connections() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (_resume, paused) = watch::channel(true);
        let server = spawn_server_with_backpressure(Some(4096), Some(paused)).await;
        let tuic = client(&server, PASSWORD, false);
        let mut uploads = Vec::new();
        for count in 1..=4 {
            let mut bulk = tuic
                .connect_tcp(&target("bulk.test", 443), Exit::default())
                .await
                .unwrap();
            uploads.push(tokio::spawn(async move {
                let _ = bulk.write_all(&vec![37; 64 * 1024]).await;
            }));
            while server.requested.lock().unwrap().len() < count {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let retired = server.live.lock().unwrap()[0].clone();
        let mut small = tokio::time::timeout(
            Duration::from_millis(500),
            tuic.connect_tcp(&target("small.test", 443), Exit::default()),
        )
        .await
        .unwrap()
        .unwrap();
        small.write_all(b"small").await.unwrap();
        let mut reply = [0u8; 5];
        small.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"small");
        assert_eq!(server.connections.load(Ordering::SeqCst), 5);
        assert!(
            retired.close_reason().is_none(),
            "must not close the connection before its existing upload finishes"
        );
        for upload in uploads {
            upload.abort();
            let _ = upload.await;
        }
        while retired.close_reason().is_none() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            server.live.lock().unwrap()[1..]
                .iter()
                .all(|c| c.close_reason().is_none())
        );
        server.close_all();
    })
    .await
    .unwrap();
}

fn describe(address: &[u8]) -> String {
    match address[0] {
        1 => format!(
            "{}:{}",
            std::net::Ipv4Addr::new(address[1], address[2], address[3], address[4]),
            u16::from_be_bytes([address[5], address[6]])
        ),
        0 => {
            let length = address[1] as usize;
            format!(
                "{}:{}",
                String::from_utf8_lossy(&address[2..2 + length]),
                u16::from_be_bytes([address[2 + length], address[3 + length]])
            )
        }
        other => panic!("unexpected address type {other}"),
    }
}

fn packet_header(
    assoc: u16,
    packet: u16,
    total: u8,
    id: u8,
    size: usize,
    address: &[u8],
) -> Vec<u8> {
    let mut bytes = vec![5, 2];
    bytes.extend_from_slice(&assoc.to_be_bytes());
    bytes.extend_from_slice(&packet.to_be_bytes());
    bytes.extend_from_slice(&[total, id]);
    bytes.extend_from_slice(&(size as u16).to_be_bytes());
    bytes.extend_from_slice(address);
    bytes
}

/// Server handler for UDP commands: logs reassembled datagrams and echoes them back over the same carrier with target as source.
fn handle_udp(connection: &Connection, udp: &Arc<UdpLog>, bytes: &[u8], via_datagram: bool) {
    if bytes.len() < 4 {
        return;
    }
    if bytes[..2] == [5, 3] {
        udp.dissociated
            .lock()
            .unwrap()
            .push(u16::from_be_bytes([bytes[2], bytes[3]]));
        return;
    }
    if bytes[..2] != [5, 2] {
        return;
    }
    let assoc = u16::from_be_bytes([bytes[2], bytes[3]]);
    let packet = u16::from_be_bytes([bytes[4], bytes[5]]);
    let (total, id) = (bytes[6] as usize, bytes[7] as usize);
    let size = u16::from_be_bytes([bytes[8], bytes[9]]) as usize;
    let address_length = match bytes[10] {
        0xff => 1,
        1 => 7,
        0 => 4 + bytes[11] as usize,
        other => panic!("unexpected address type {other}"),
    };
    let address = bytes[10..10 + address_length].to_vec();
    let payload = bytes[10 + address_length..].to_vec();
    assert_eq!(payload.len(), size, "payload length must match SIZE");
    if via_datagram {
        udp.datagrams.fetch_add(1, Ordering::SeqCst);
    }
    let mut pending = udp.pending.lock().unwrap();
    let parts = pending
        .entry((assoc, packet))
        .or_insert_with(|| vec![None; total]);
    // First fragment carries the address; subsequent ones carry 0xff. Store the address at the front of the first fragment.
    parts[id] = Some(if id == 0 {
        [address.clone(), payload].concat()
    } else {
        payload
    });
    if parts.iter().any(Option::is_none) {
        return;
    }
    let parts = pending.remove(&(assoc, packet)).unwrap();
    let mut parts = parts.into_iter().flatten();
    let first = parts.next().unwrap();
    let address_length = match first[0] {
        1 => 7,
        _ => 4 + first[1] as usize,
    };
    let (address, head) = first.split_at(address_length);
    let full: Vec<u8> = head.iter().copied().chain(parts.flatten()).collect();
    udp.packets
        .lock()
        .unwrap()
        .push((describe(address), full.clone()));
    let (connection, address) = (connection.clone(), address.to_vec());
    tokio::spawn(async move {
        send_packet(connection, assoc, packet, address, full, via_datagram).await
    });
}

async fn send_packet(
    connection: Connection,
    assoc: u16,
    packet: u16,
    address: Vec<u8>,
    payload: Vec<u8>,
    via_datagram: bool,
) {
    if !via_datagram {
        let mut bytes = packet_header(assoc, packet, 1, 0, payload.len(), &address);
        bytes.extend_from_slice(&payload);
        let mut stream = connection.open_uni().await.unwrap();
        stream.write_all(&bytes).await.unwrap();
        stream.finish().unwrap();
        return;
    }
    let max = connection.max_datagram_size().unwrap();
    let (first_room, rest_room) = (max - 10 - address.len(), max - 11);
    let mut chunks = vec![&payload[..payload.len().min(first_room)]];
    let mut offset = chunks[0].len();
    while offset < payload.len() {
        let end = (offset + rest_room).min(payload.len());
        chunks.push(&payload[offset..end]);
        offset = end;
    }
    for (id, chunk) in chunks.iter().enumerate() {
        let mut bytes = packet_header(
            assoc,
            packet,
            chunks.len() as u8,
            id as u8,
            chunk.len(),
            if id == 0 { &address } else { &[0xff] },
        );
        bytes.extend_from_slice(chunk);
        connection.send_datagram(bytes.into()).unwrap();
    }
}

fn client(server: &Server, password: &str, verify: bool) -> Tuic {
    client_with_mode(server, password, verify, UdpMode::Native)
}

fn client_with_mode(server: &Server, password: &str, verify: bool, mode: UdpMode) -> Tuic {
    let mut config = Config::new(
        Target {
            host: "127.0.0.1".into(),
            port: server.address.port(),
        },
        parse_uuid(UUID).unwrap(),
        password.into(),
    );
    config.dedicated_drivers = true;
    config.server_name = Some("localhost".into());
    config.skip_cert_verify = !verify;
    config.udp_mode = mode;
    // Connection count assertions exclude standby connections.
    config.pool.spare = 0;
    Tuic::new(config).unwrap()
}

fn target(host: &str, port: u16) -> Target {
    Target {
        host: host.into(),
        port,
    }
}

#[tokio::test]
async fn relays_tcp_over_one_authenticated_connection() {
    let server = spawn_server().await;
    let tuic = client(&server, PASSWORD, false);
    let exit = Exit::default();

    let mut first = tuic
        .connect_tcp(&target("example.com", 443), exit)
        .await
        .ok()
        .unwrap();
    let mut second = tuic
        .connect_tcp(&target("127.0.0.1", 8080), exit)
        .await
        .ok()
        .unwrap();
    for stream in [&mut first, &mut second] {
        stream.write_all(b"ping").await.unwrap();
        let mut reply = [0u8; 4];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ping");
    }
    // After half-closing the send side, remaining data can still be read until EOF.
    first.write_all(b"tail").await.unwrap();
    first.shutdown().await.unwrap();
    let mut rest = Vec::new();
    first.read_to_end(&mut rest).await.unwrap();
    assert_eq!(rest, b"tail");

    assert_eq!(server.connections.load(Ordering::SeqCst), 1);
    assert_eq!(server.authenticated.load(Ordering::SeqCst), 1);
    assert_eq!(
        *server.requested.lock().unwrap(),
        ["example.com:443", "127.0.0.1:8080"]
    );
}

#[tokio::test]
async fn busy_connections_spread_new_streams_up_to_the_pool_limit() {
    let server = spawn_server().await;
    let mut config = Config::new(
        target("127.0.0.1", server.address.port()),
        parse_uuid(UUID).unwrap(),
        PASSWORD.into(),
    );
    config.dedicated_drivers = true;
    config.server_name = Some("localhost".into());
    config.skip_cert_verify = true;
    config.pool = Pool {
        max_connections: 2,
        streams_per_connection: 1,
        spare: 0,
    };
    let tuic = Tuic::new(config).unwrap();
    let mut streams = Vec::new();
    for index in 0..3 {
        let connected = tuic
            .connect_tcp_with_info(&target("pool.test", 443), Exit::default())
            .await
            .ok()
            .unwrap();
        // Pool expansion runs in the background; when full, new requests still reuse existing connections immediately.
        assert_eq!(connected.info.reused(), index > 0);
        if index > 0 {
            assert!(connected.info.node_rtt().is_some());
        }
        let mut stream = connected.io;
        stream.write_all(b"ping").await.unwrap();
        let mut reply = [0u8; 4];
        stream.read_exact(&mut reply).await.unwrap();
        streams.push(stream);
    }
    // Each connection carrying one stream triggers another connection; once at the limit, reuse the least loaded one.
    while server.connections.load(Ordering::SeqCst) < 2 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(server.connections.load(Ordering::SeqCst), 2);
    server.close_all();
}

#[tokio::test]
async fn standby_connection_takes_over_without_waiting_for_a_handshake() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let server = spawn_server().await;
        let mut config = Config::new(
            target("127.0.0.1", server.address.port()),
            parse_uuid(UUID).unwrap(),
            PASSWORD.into(),
        );
        config.dedicated_drivers = true;
        config.server_name = Some("localhost".into());
        config.skip_cert_verify = true;
        let tuic = Tuic::new(config).unwrap();
        let first = tuic
            .connect_tcp_with_info(&target("a.com", 80), Exit::default())
            .await
            .ok()
            .unwrap();
        assert!(!first.info.reused());
        // Once the first connection carries a request, a standby connection is opened in the background.
        while server.connections.load(Ordering::SeqCst) < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        drop(first);
        let serving = server.live.lock().unwrap()[0].clone();
        serving.close(0u32.into(), b"test");
        tokio::time::sleep(Duration::from_millis(200)).await;

        let connected = tuic
            .connect_tcp_with_info(&target("b.com", 80), Exit::default())
            .await
            .ok()
            .unwrap();
        assert!(connected.info.reused(), "should promote the standby connection directly");
        let mut stream = connected.io;
        stream.write_all(b"ping").await.unwrap();
        let mut reply = [0u8; 4];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ping");
        // Replenish another standby connection once the previous one is promoted.
        while server.connections.load(Ordering::SeqCst) < 3 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        server.close_all();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn wrong_password_never_reaches_the_target() {
    let server = spawn_server().await;
    let tuic = client(&server, "wrong", false);
    let outcome = tokio::time::timeout(Duration::from_secs(5), async {
        let mut stream = tuic
            .connect_tcp(&target("127.0.0.1", 80), Exit::default())
            .await
            .ok()?;
        stream.write_all(b"ping").await.ok()?;
        let mut reply = [0u8; 4];
        stream.read_exact(&mut reply).await.ok()
    })
    .await;
    assert!(
        matches!(outcome, Ok(None)),
        "should not receive echo when authentication fails: {outcome:?}"
    );
    assert_eq!(server.authenticated.load(Ordering::SeqCst), 0);
    assert!(server.requested.lock().unwrap().is_empty());
}

#[tokio::test]
async fn reconnects_after_the_connection_is_closed() {
    let server = spawn_server().await;
    let tuic = client(&server, PASSWORD, false);
    let exit = Exit::default();
    let mut first = tuic.connect_tcp(&target("a.com", 80), exit).await.ok().unwrap();
    // Close only after the first request completes so we don't race with initial auth delivery and skew the auth count assertion.
    first.write_all(b"ping").await.unwrap();
    let mut reply = [0u8; 4];
    first.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"ping");
    drop(first);
    server.close_all();
    // The client needs one round trip to observe the connection close.
    tokio::time::sleep(Duration::from_millis(200)).await;

    let mut stream = tuic
        .connect_tcp(&target("b.com", 80), exit)
        .await
        .ok()
        .unwrap();
    stream.write_all(b"ping").await.unwrap();
    let mut reply = [0u8; 4];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"ping");
    assert_eq!(server.connections.load(Ordering::SeqCst), 2, "connection count");
    assert_eq!(server.authenticated.load(Ordering::SeqCst), 2, "auth count");
}

#[tokio::test]
async fn certificate_is_verified_unless_skipped() {
    let server = spawn_server().await;
    let strict = client(&server, PASSWORD, true);
    let result = strict
        .connect_tcp(&target("a.com", 80), Exit::default())
        .await;
    assert!(
        matches!(result, Err(Error::Protocol(_))),
        "self-signed certificate should be rejected"
    );
    assert_eq!(server.authenticated.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn rejects_targets_that_cannot_be_encoded() {
    let server = spawn_server().await;
    let tuic = client(&server, PASSWORD, false);
    for invalid in [
        target("", 80),
        target("a.com", 0),
        target(&"a".repeat(256), 80),
    ] {
        let result = tuic.connect_tcp(&invalid, Exit::default()).await;
        assert!(matches!(result, Err(Error::InvalidTarget)));
    }
    assert_eq!(server.connections.load(Ordering::SeqCst), 0);
}

async fn receive(session: &dyn Datagrams) -> (Target, Vec<u8>) {
    tokio::time::timeout(Duration::from_secs(5), session.recv_from())
        .await
        .expect("timed out waiting for return datagram")
        .unwrap()
}

/// Uses an incrementing byte pattern so fragment misalignment is easy to catch.
fn pattern(length: usize) -> Vec<u8> {
    (0..length).map(|index| (index % 251) as u8).collect()
}

#[tokio::test]
async fn native_udp_round_trips_and_fragments_large_datagrams() {
    let server = spawn_server().await;
    let tuic = client(&server, PASSWORD, false);
    let session = tuic.udp_session(Exit::default()).await.ok().unwrap();

    session
        .send_to(&target("example.com", 53), b"ping")
        .await
        .unwrap();
    assert_eq!(
        receive(&*session).await,
        (target("example.com", 53), b"ping".to_vec())
    );
    assert_eq!(
        server.udp.datagrams.load(Ordering::SeqCst),
        1,
        "small datagram should not be fragmented"
    );

    // Much larger than a single datagram: both uplink and downlink must fragment and reassemble cleanly.
    let large = pattern(6000);
    session
        .send_to(&target("8.8.4.4", 443), &large)
        .await
        .unwrap();
    assert_eq!(
        receive(&*session).await,
        (target("8.8.4.4", 443), large.clone())
    );
    assert!(
        server.udp.datagrams.load(Ordering::SeqCst) > 2,
        "large datagram should be fragmented"
    );
    let packets = server.udp.packets.lock().unwrap();
    assert_eq!(packets.len(), 2);
    assert_eq!(packets[1], ("8.8.4.4:443".to_string(), large));
}

#[tokio::test]
async fn quic_mode_udp_round_trips_without_fragmenting() {
    let server = spawn_server().await;
    let tuic = client_with_mode(&server, PASSWORD, false, UdpMode::Quic);
    let session = tuic.udp_session(Exit::default()).await.ok().unwrap();

    session
        .send_to(&target("example.com", 53), b"ping")
        .await
        .unwrap();
    assert_eq!(
        receive(&*session).await,
        (target("example.com", 53), b"ping".to_vec())
    );
    let large = pattern(20000);
    session
        .send_to(&target("1.1.1.1", 443), &large)
        .await
        .unwrap();
    assert_eq!(receive(&*session).await, (target("1.1.1.1", 443), large));
    assert_eq!(
        server.udp.datagrams.load(Ordering::SeqCst),
        0,
        "quic mode must not use datagrams"
    );
}

#[tokio::test]
async fn udp_sessions_are_isolated_and_dissociate_on_drop() {
    let server = spawn_server().await;
    let tuic = client(&server, PASSWORD, false);
    let first = tuic.udp_session(Exit::default()).await.ok().unwrap();
    let second = tuic.udp_session(Exit::default()).await.ok().unwrap();
    first.send_to(&target("a.io", 1), b"first").await.unwrap();
    second.send_to(&target("b.io", 2), b"second").await.unwrap();
    assert_eq!(
        receive(&*first).await,
        (target("a.io", 1), b"first".to_vec())
    );
    assert_eq!(
        receive(&*second).await,
        (target("b.io", 2), b"second".to_vec())
    );
    assert_eq!(
        server.connections.load(Ordering::SeqCst),
        1,
        "sessions share a single connection"
    );

    drop(first);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while server.udp.dissociated.lock().unwrap().is_empty() {
        assert!(tokio::time::Instant::now() < deadline, "did not receive Dissociate");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(server.udp.dissociated.lock().unwrap().len(), 1);
    // The other session remains unaffected.
    second.send_to(&target("b.io", 2), b"again").await.unwrap();
    assert_eq!(receive(&*second).await.1, b"again");
}

#[tokio::test]
async fn udp_session_fails_when_the_connection_closes() {
    let server = spawn_server().await;
    let tuic = client(&server, PASSWORD, false);
    let session = tuic.udp_session(Exit::default()).await.ok().unwrap();
    session.send_to(&target("a.io", 1), b"x").await.unwrap();
    receive(&*session).await;
    server.close_all();
    let result = tokio::time::timeout(Duration::from_secs(5), session.recv_from()).await;
    assert!(
        matches!(result, Ok(Err(_))),
        "should return an error after connection closes instead of waiting indefinitely"
    );
}
