//! Exercises an independent Hysteria2 server, including its real HTTP/3 authenticator.
use hysteria2::{Config, Hysteria2};
use outbound::{Exit, Outbound, Target};
use std::{
    process::{Child, Command, Stdio},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
};

struct Server {
    child: Child,
    _directory: tempfile::TempDir,
    port: u16,
    socks_port: u16,
}
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
impl Server {
    async fn start(obfs: bool) -> Option<Self> {
        let binary = std::env::var("CAGE_SING_BOX").unwrap_or_else(|_| "sing-box".into());
        if Command::new(&binary)
            .arg("version")
            .stdout(Stdio::null())
            .status()
            .is_err()
        {
            eprintln!("sing-box unavailable; set CAGE_SING_BOX to run interoperability tests");
            return None;
        }
        let directory = tempfile::tempdir().unwrap();
        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        std::fs::write(directory.path().join("cert.pem"), certificate.cert.pem()).unwrap();
        std::fs::write(
            directory.path().join("key.pem"),
            certificate.signing_key.serialize_pem(),
        )
        .unwrap();
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = socket.local_addr().unwrap().port();
        drop(socket);
        let mut inbound = serde_json::json!({"type":"hysteria2","listen":"127.0.0.1","listen_port":port,
            "users":[{"password":"user:secret"}],
            "tls":{"enabled":true,"certificate_path":directory.path().join("cert.pem"),"key_path":directory.path().join("key.pem")}});
        if obfs {
            inbound["obfs"] = serde_json::json!({"type":"salamander","password":"obfs-secret"});
        }
        let socks_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let socks_port = socks_listener.local_addr().unwrap().port();
        drop(socks_listener);
        let config = serde_json::json!({"log":{"level":"error"},"inbounds":[inbound, {"type":"socks","listen":"127.0.0.1","listen_port":socks_port}],"outbounds":[{"type":"direct"}]});
        let path = directory.path().join("config.json");
        std::fs::write(&path, config.to_string()).unwrap();
        let child = Command::new(binary)
            .arg("run")
            .arg("-c")
            .arg(path)
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let mut server = Self {
            child,
            _directory: directory,
            port,
            socks_port,
        };
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            server.child.try_wait().unwrap().is_none(),
            "sing-box failed to start"
        );
        Some(server)
    }
    fn config(&self, obfs: bool) -> Config {
        Config {
            server: Target {
                host: "127.0.0.1".into(),
                port: self.port,
            },
            password: "user:secret".into(),
            server_name: Some("localhost".into()),
            verify_name: None,
            skip_cert_verify: true,
            client_fingerprint: None,
            ech: None,
            quic_version: None,
            obfs_password: obfs.then(|| "obfs-secret".into()),
            windows: Default::default(),
            transmit: Default::default(),
            hop: None,
        }
    }
}
fn target(port: u16) -> Target {
    Target {
        host: "127.0.0.1".into(),
        port,
    }
}
async fn tcp_echo() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut input = Vec::new();
                stream.read_to_end(&mut input).await.unwrap();
                stream.write_all(&input).await.unwrap();
                stream.shutdown().await.unwrap();
            });
        }
    });
    port
}
async fn udp_echo() -> u16 {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buffer = vec![0; 65535];
        while let Ok((n, peer)) = socket.recv_from(&mut buffer).await {
            socket.send_to(&buffer[..n], peer).await.unwrap();
        }
    });
    port
}

#[tokio::test]
async fn sing_box_tcp_udp_multiplexing_and_salamander() {
    tcp_udp_multiplexing_and_salamander(None).await;
}

#[cfg(feature = "tls-fingerprint")]
#[tokio::test]
async fn chrome_quic_interoperates_with_sing_box() {
    tcp_udp_multiplexing_and_salamander(Some("chrome")).await;
}

async fn tcp_udp_multiplexing_and_salamander(profile: Option<&str>) {
    tokio::time::timeout(Duration::from_secs(30), async {
        let tcp = target(tcp_echo().await);
        let udp = target(udp_echo().await);
        for obfs in [false, true] {
            let Some(server) = Server::start(obfs).await else { return; };
            let mut config = server.config(obfs);
            config.client_fingerprint = profile.map(str::to_owned);
            let client = Arc::new(Hysteria2::with_dialer(config.clone(), None).unwrap());
            let mut tasks = Vec::new();
            for index in 0..4 {
                let client = client.clone();
                let tcp = tcp.clone();
                tasks.push(tokio::spawn(async move {
                    let mut stream = client.connect_tcp(&tcp, Exit::default()).await.unwrap();
                    let payload = vec![index; 65536];
                    stream.write_all(&payload).await.unwrap();
                    stream.shutdown().await.unwrap();
                    let mut response = Vec::new();
                    stream.read_to_end(&mut response).await.unwrap();
                    assert_eq!(response, payload);
                }));
            }
            for task in tasks { task.await.unwrap(); }
            let a = client.udp_session(Exit::default()).await.unwrap();
            let b = client.udp_session(Exit::default()).await.unwrap();
            // Empty data, normal data and fragmented data travel in both directions.
            // sing-box 1.12 truncates outbound UDP reads at 4096 bytes.
            for length in [0, 32, 3000] {
                let first = vec![1; length];
                let second = vec![2; length + 1];
                a.send_to(&udp, &first).await.unwrap();
                b.send_to(&udp, &second).await.unwrap();
                let (source, payload) = a.recv_from().await.unwrap();
                assert_eq!(source, udp);
                assert_eq!(payload.len(), first.len(), "first response length (obfs={obfs})");
                assert!(payload == first);
                let (source, payload) = b.recv_from().await.unwrap();
                assert_eq!(source, udp);
                assert_eq!(payload.len(), second.len(), "second response length (obfs={obfs})");
                assert!(payload == second);
            }
            a.send_to(&target(0), b"invalid").await.unwrap();
            a.send_to(&udp, b"healthy").await.unwrap();
            assert_eq!(a.recv_from().await.unwrap().1, b"healthy");
            let mut wrong_config = config.clone();
            wrong_config.password = "wrong".into();
            let wrong = Hysteria2::with_dialer(wrong_config, None).unwrap();
            let result = wrong.connect_tcp(&tcp, Exit::default()).await;
            assert!(matches!(result, Err(outbound::Error::Protocol(ref error)) if error.contains("authentication failed")));
            config.skip_cert_verify = false;
            let verified = Hysteria2::with_dialer(config, None).unwrap();
            assert!(verified.connect_tcp(&tcp, Exit::default()).await.is_err());
        }
    }).await.expect("Hysteria2 interoperability timed out");
}

#[tokio::test]
async fn sing_box_via_udp_capable_upstream() {
    let Some(server) = Server::start(false).await else {
        return;
    };
    let upstream = socks5::Client::new(target(server.socks_port));
    let client = Hysteria2::with_dialer(server.config(false), Some(Arc::new(upstream))).unwrap();
    let target = target(tcp_echo().await);
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut stream = client.connect_tcp(&target, Exit::default()).await.unwrap();
        stream.write_all(b"upstream").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).await.unwrap();
        assert_eq!(bytes, b"upstream");
    })
    .await
    .unwrap();
}

/// Forwards every listed port to the server port, like the DNAT rule recommended for port hopping.
/// Each client address gets its own upstream socket, so the server sees every hop as a migration.
/// Returns the listening ports and the number of client packets received on each.
async fn hop_forwarder(server: u16, count: usize) -> (Vec<u16>, Arc<std::sync::Mutex<Vec<usize>>>) {
    let received = Arc::new(std::sync::Mutex::new(vec![0; count]));
    let mut ports = Vec::new();
    for index in 0..count {
        let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        ports.push(front.local_addr().unwrap().port());
        let received = received.clone();
        tokio::spawn(async move {
            let mut upstreams = std::collections::HashMap::new();
            let mut buffer = vec![0; 65535];
            while let Ok((n, client)) = front.recv_from(&mut buffer).await {
                received.lock().unwrap()[index] += 1;
                let upstream = upstreams.entry(client).or_insert_with(|| {
                    let upstream = Arc::new(std::net::UdpSocket::bind("127.0.0.1:0").unwrap());
                    upstream.connect(("127.0.0.1", server)).unwrap();
                    upstream.set_nonblocking(true).unwrap();
                    let upstream =
                        Arc::new(UdpSocket::from_std(Arc::try_unwrap(upstream).unwrap()).unwrap());
                    let (reply, front) = (upstream.clone(), front.clone());
                    tokio::spawn(async move {
                        let mut buffer = vec![0; 65535];
                        while let Ok(n) = reply.recv(&mut buffer).await {
                            let _ = front.send_to(&buffer[..n], client).await;
                        }
                    });
                    upstream
                });
                let _ = upstream.send(&buffer[..n]).await;
            }
        });
    }
    (ports, received)
}

/// A stream opened before several hops keeps flowing in both directions without loss.
#[tokio::test]
async fn sing_box_port_hopping_keeps_streams_intact() {
    let echo = target(tcp_echo_stream().await);
    let udp = target(udp_echo().await);
    let mut runs = Vec::new();
    for obfs in [false, true] {
        let echo = echo.clone();
        let udp = udp.clone();
        runs.push(tokio::spawn(async move {
            let Some(server) = Server::start(obfs).await else {
                return;
            };
            let (ports, received) = hop_forwarder(server.port, 3).await;
            let mut config = server.config(obfs);
            config.hop = Some(hysteria2::Hop {
                ports,
                interval: hysteria2::MIN_HOP_INTERVAL,
            });
            let client = Hysteria2::with_dialer(config, None).unwrap();
            let stream = client.connect_tcp(&echo, Exit::default()).await.unwrap();
            let (mut reader, mut writer) = tokio::io::split(stream);
            let payload: Vec<u8> = (0..2_000_000u32).map(|i| (i % 251) as u8).collect();
            let expected = payload.clone();
            let write = tokio::spawn(async move {
                // About 12 seconds of traffic: at least two hops.
                for chunk in payload.chunks(20_000) {
                    writer.write_all(chunk).await.unwrap();
                    tokio::time::sleep(Duration::from_millis(120)).await;
                }
                writer.shutdown().await.unwrap();
            });
            let mut echoed = Vec::new();
            tokio::time::timeout(Duration::from_secs(30), reader.read_to_end(&mut echoed))
                .await
                .expect("stream stalled across hops")
                .unwrap();
            write.await.unwrap();
            assert!(echoed == expected, "echo differs (obfs={obfs})");
            let session = client.udp_session(Exit::default()).await.unwrap();
            session.send_to(&udp, b"after hops").await.unwrap();
            assert_eq!(session.recv_from().await.unwrap().1, b"after hops");
            let used = received.lock().unwrap().iter().filter(|&&n| n > 0).count();
            assert!(
                used >= 2,
                "no hop observed (obfs={obfs}): {:?}",
                received.lock().unwrap()
            );
        }));
    }
    for run in runs {
        run.await.unwrap();
    }
}

/// Echoes a stream as it arrives, so data flows in both directions throughout.
async fn tcp_echo_stream() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut reader, mut writer) = stream.into_split();
                tokio::io::copy(&mut reader, &mut writer).await.unwrap();
                writer.shutdown().await.unwrap();
            });
        }
    });
    port
}
