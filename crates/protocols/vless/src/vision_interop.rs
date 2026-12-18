//! Optional local Xray interoperability, without external network access.
use super::*;
use std::{
    process::{Child, Command, Stdio},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use tokio_rustls::{
    TlsAcceptor, TlsConnector,
    rustls::{
        self,
        pki_types::{PrivatePkcs8KeyDer, ServerName},
    },
};

struct Xray {
    child: Child,
    directory: std::path::PathBuf,
}
impl Drop for Xray {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

#[tokio::test]
#[ignore = "requires XRAY_BINARY pointing to an Xray executable"]
async fn xray_vision_plain_tls12_tls13_and_udp() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let binary = std::env::var("XRAY_BINARY").expect("set XRAY_BINARY");
        let directory = std::env::temp_dir().join(format!("cage-vision-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        std::fs::write(directory.join("cert.pem"), certified.cert.pem()).unwrap();
        std::fs::write(directory.join("key.pem"), certified.signing_key.serialize_pem()).unwrap();
        let vacant = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = vacant.local_addr().unwrap().port();
        drop(vacant);
        let config = format!(r#"{{"log":{{"loglevel":"debug"}},"inbounds":[{{"listen":"127.0.0.1","port":{port},"protocol":"vless","settings":{{"clients":[{{"id":"00000000-0000-0000-0000-000000000007","flow":"xtls-rprx-vision"}}],"decryption":"none"}},"streamSettings":{{"network":"tcp","security":"tls","tlsSettings":{{"certificates":[{{"certificateFile":"{}/cert.pem","keyFile":"{}/key.pem"}}]}}}}}}],"outbounds":[{{"protocol":"freedom"}}]}}"#, directory.display(), directory.display());
        std::fs::write(directory.join("config.json"), config).unwrap();
        let log = std::fs::File::create(directory.join("xray.log")).unwrap();
        let child = Command::new(binary).arg("run").arg("-c").arg(directory.join("config.json")).stdout(Stdio::from(log.try_clone().unwrap())).stderr(Stdio::from(log)).spawn().unwrap();
        let mut xray = Xray { child, directory };
        loop {
            assert!(xray.child.try_wait().unwrap().is_none(), "Xray exited: {}", std::fs::read_to_string(xray.directory.join("xray.log")).unwrap());
            if tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_ok() { break; }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let proxy = Vless::new(Config {
            server: Target { host: "127.0.0.1".into(), port },
            uuid: { let mut id = [0; 16]; id[15] = 7; id },
            flow: Some(VISION.into()),
            tls: Some(Tls { client_fingerprint: None, server_name: Some("localhost".into()), verify_name: None, skip_cert_verify: true, alpn: vec![], ech: None }),
            transport: Transport::Tcp,
        }).unwrap();
        for version in [None, Some(&rustls::version::TLS12), Some(&rustls::version::TLS13)] {
            let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target = Target { host: "127.0.0.1".into(), port: echo.local_addr().unwrap().port() };
            let acceptor = version.map(|version| {
                let config = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                    .with_protocol_versions(&[version]).unwrap().with_no_client_auth()
                    .with_single_cert(vec![certified.cert.der().clone()], PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der()).into()).unwrap();
                TlsAcceptor::from(Arc::new(config))
            });
            let server = tokio::spawn(async move {
                let (socket, _) = echo.accept().await.unwrap();
                let mut stream: BoxStream = match acceptor { Some(acceptor) => Box::new(acceptor.accept(socket).await.unwrap()), None => Box::new(socket) };
                let mut buffer = [0; 16384];
                loop {
                    let n = stream.read(&mut buffer).await.unwrap();
                    if n == 0 { break; }
                    stream.write_all(&buffer[..n]).await.unwrap();
                    stream.flush().await.unwrap();
                }
                stream.shutdown().await.unwrap();
            });
            let stream = proxy.connect_tcp(&target, Exit::default()).await.unwrap();
            let mut stream: BoxStream = if let Some(version) = version {
                let mut roots = rustls::RootCertStore::empty(); roots.add(certified.cert.der().clone()).unwrap();
                let config = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                    .with_protocol_versions(&[version]).unwrap().with_root_certificates(roots).with_no_client_auth();
                Box::new(TlsConnector::from(Arc::new(config)).connect(ServerName::try_from("localhost").unwrap(), stream).await.unwrap())
            } else { stream };
            // Alternating request/reply exercises both switching directions before the bulk transfer.
            for size in [5, 32768, 262144] {
                let data: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
                let (mut read, mut write) = tokio::io::split(stream);
                let payload = data.clone();
                let writer = tokio::spawn(async move { write.write_all(&payload).await.unwrap(); write.flush().await.unwrap(); write });
                let mut received = vec![0; size];
                read.read_exact(&mut received).await.unwrap();
                assert_eq!(received, data, "{version:?}");
                stream = read.unsplit(writer.await.unwrap());
            }
            stream.shutdown().await.unwrap();
            let mut tail = Vec::new();
            stream.read_to_end(&mut tail).await.unwrap();
            assert!(tail.is_empty());
            server.await.unwrap();
        }
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = Target { host: "127.0.0.1".into(), port: socket.local_addr().unwrap().port() };
        let echo = tokio::spawn(async move { let mut b = [0; 256]; let (n, peer) = socket.recv_from(&mut b).await.unwrap(); socket.send_to(&b[..n], peer).await.unwrap(); });
        let udp = proxy.udp_session(Exit::default()).await.unwrap();
        udp.send_to(&target, b"vision udp").await.unwrap();
        assert_eq!(udp.recv_from().await.unwrap().1, b"vision udp");
        echo.await.unwrap();
        let log = std::fs::read_to_string(xray.directory.join("xray.log")).unwrap();
        assert!(log.contains("XtlsPadding") && log.contains("Xtls Unpadding"), "{log}");
        assert!(log.lines().any(|line| line.contains("Xtls Unpadding") && line.ends_with("command 2")), "uplink did not switch to direct copy: {log}");
        assert!(log.lines().any(|line| line.contains("XtlsPadding") && line.ends_with(" 2")), "downlink did not switch to direct copy: {log}");
    }).await.expect("Vision interoperability timed out");
}

/// Xray client reaching plaintext, inner TLS 1.2, and inner TLS 1.3 targets through the Cage inbound; TLS 1.3 must switch to bidirectional direct copy.
/// Xray Vision UDP uses XUDP (Mux), which the inbound does not support yet, so only TCP is tested here.
#[tokio::test]
#[ignore = "requires XRAY_BINARY pointing to an Xray executable"]
async fn xray_client_through_vision_inbound() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let binary = std::env::var("XRAY_BINARY").expect("set XRAY_BINARY");
        let directory = std::env::temp_dir().join(format!("cage-vision-inbound-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        std::fs::write(directory.join("cert.pem"), certified.cert.pem()).unwrap();
        let key = PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
        let outer = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13]).unwrap().with_no_client_auth()
            .with_single_cert(vec![certified.cert.der().clone()], key.clone_key().into()).unwrap();
        let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_port = socket.local_addr().unwrap().port();
        let listener = transport::server::Listener::new(socket, Some(Arc::new(outer)), Transport::Tcp).unwrap().with_vision(true);
        let uuid = { let mut id = [0; 16]; id[15] = 7; id };
        let user = server::User { uuid, vision: true };
        let (controls, mut switched) = tokio::sync::mpsc::unbounded_channel();
        let inbound = tokio::spawn(async move {
            let (tx, mut rx) = tokio::sync::mpsc::channel(4);
            let serve = listener.serve(tx);
            tokio::pin!(serve);
            let mut relays = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    _ = &mut serve => break,
                    _ = relays.join_next(), if !relays.is_empty() => {}
                    accepted = rx.recv() => {
                        let Some(mut accepted) = accepted else { break };
                        let controls = controls.clone();
                        relays.spawn(async move {
                            let control = accepted.vision.clone().expect("outer transport is TLS 1.3");
                            let (request, vision) = server::accept(&mut *accepted.stream, &[user], true).await.unwrap();
                            assert_eq!(vision, Some(uuid));
                            control.gate_records();
                            let mut relay = vision::Vision::server(accepted.stream, uuid, control.clone(), vec![0, 0]);
                            let mut remote = tokio::net::TcpStream::connect((request.target.host.as_str(), request.target.port)).await.unwrap();
                            request.responder.respond(&mut relay, inbound::Outcome::Connected).await.unwrap();
                            let _ = tokio::io::copy_bidirectional(&mut relay, &mut remote).await;
                            controls.send(control.is_direct()).unwrap();
                        });
                    }
                }
            }
        });
        let vacant = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_port = vacant.local_addr().unwrap().port();
        drop(vacant);
        let config = format!(r#"{{"log":{{"loglevel":"debug"}},"inbounds":[{{"listen":"127.0.0.1","port":{socks_port},"protocol":"socks","settings":{{"auth":"noauth"}}}}],"outbounds":[{{"protocol":"vless","settings":{{"vnext":[{{"address":"127.0.0.1","port":{server_port},"users":[{{"id":"00000000-0000-0000-0000-000000000007","flow":"xtls-rprx-vision","encryption":"none"}}]}}]}},"streamSettings":{{"network":"tcp","security":"tls","tlsSettings":{{"serverName":"localhost","disableSystemRoot":true,"certificates":[{{"usage":"verify","certificateFile":"{}/cert.pem"}}]}}}}}}]}}"#, directory.display());
        std::fs::write(directory.join("config.json"), config).unwrap();
        let log = std::fs::File::create(directory.join("xray.log")).unwrap();
        let child = Command::new(binary).arg("run").arg("-c").arg(directory.join("config.json")).stdout(Stdio::from(log.try_clone().unwrap())).stderr(Stdio::from(log)).spawn().unwrap();
        let mut xray = Xray { child, directory };
        loop {
            assert!(xray.child.try_wait().unwrap().is_none(), "Xray exited: {}", std::fs::read_to_string(xray.directory.join("xray.log")).unwrap());
            if tokio::net::TcpStream::connect(("127.0.0.1", socks_port)).await.is_ok() { break; }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let socks = socks5::Client::new(Target { host: "127.0.0.1".into(), port: socks_port });
        for version in [None, Some(&rustls::version::TLS12), Some(&rustls::version::TLS13)] {
            let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target = Target { host: "127.0.0.1".into(), port: echo.local_addr().unwrap().port() };
            let acceptor = version.map(|version| {
                let config = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                    .with_protocol_versions(&[version]).unwrap().with_no_client_auth()
                    .with_single_cert(vec![certified.cert.der().clone()], key.clone_key().into()).unwrap();
                TlsAcceptor::from(Arc::new(config))
            });
            let server = tokio::spawn(async move {
                let (socket, _) = echo.accept().await.unwrap();
                let mut stream: BoxStream = match acceptor { Some(acceptor) => Box::new(acceptor.accept(socket).await.unwrap()), None => Box::new(socket) };
                let mut buffer = [0; 16384];
                loop {
                    let n = stream.read(&mut buffer).await.unwrap();
                    if n == 0 { break; }
                    stream.write_all(&buffer[..n]).await.unwrap();
                    stream.flush().await.unwrap();
                }
                stream.shutdown().await.unwrap();
            });
            let stream = socks.connect_tcp(&target, Exit::default()).await.unwrap();
            let mut stream: BoxStream = if let Some(version) = version {
                let mut roots = rustls::RootCertStore::empty(); roots.add(certified.cert.der().clone()).unwrap();
                let config = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                    .with_protocol_versions(&[version]).unwrap().with_root_certificates(roots).with_no_client_auth();
                Box::new(TlsConnector::from(Arc::new(config)).connect(ServerName::try_from("localhost").unwrap(), stream).await.unwrap())
            } else { stream };
            for size in [5, 32768, 262144] {
                let data: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
                let (mut read, mut write) = tokio::io::split(stream);
                let payload = data.clone();
                let writer = tokio::spawn(async move { write.write_all(&payload).await.unwrap(); write.flush().await.unwrap(); write });
                let mut received = vec![0; size];
                read.read_exact(&mut received).await.unwrap();
                assert_eq!(received, data, "{version:?}");
                stream = read.unsplit(writer.await.unwrap());
            }
            stream.shutdown().await.unwrap();
            let mut tail = Vec::new();
            stream.read_to_end(&mut tail).await.unwrap();
            assert!(tail.is_empty());
            server.await.unwrap();
            let direct = switched.recv().await.unwrap();
            assert_eq!(direct, version == Some(&rustls::version::TLS13), "{version:?}");
        }
        let log = std::fs::read_to_string(xray.directory.join("xray.log")).unwrap();
        assert!(log.contains("XtlsPadding") && log.contains("Xtls Unpadding"), "{log}");
        inbound.abort();
    }).await.expect("Vision inbound interoperability timed out");
}

#[tokio::test]
async fn direct_read_keeps_decrypted_tail_and_coalesced_raw_bytes() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![certified.cert.der().clone()],
            PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der()).into(),
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (ready, received) = tokio::sync::oneshot::channel();
        let peer = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut stream = TlsAcceptor::from(Arc::new(config))
                .accept(socket)
                .await
                .unwrap();
            let request =
                crate::codec::with_vision(crate::codec::request([7; 16], "a.io", 80).unwrap());
            let mut bytes = vec![0; request.len()];
            stream.read_exact(&mut bytes).await.unwrap();
            assert_eq!(bytes, request);
            let mut hello = [0; 26]; // UUID, five-byte frame header, five-byte payload
            stream.read_exact(&mut hello).await.unwrap();
            let padding = u16::from_be_bytes([hello[19], hello[20]]) as usize;
            stream.read_exact(&mut vec![0; padding]).await.unwrap();
            // Include a decrypted tail after the direct frame, then enqueue raw bytes.
            let mut response = vec![0, 0];
            response.extend_from_slice(&[7; 16]);
            response.extend_from_slice(&[2, 0, 2, 0, 3, b'o', b'k', 0, 0, 0]);
            response.extend_from_slice(b"decrypted");
            stream.write_all(&response).await.unwrap();
            stream.flush().await.unwrap();
            let (mut raw, _) = stream.into_inner();
            raw.write_all(b"raw").await.unwrap();
            raw.shutdown().await.unwrap();
            ready.send(()).unwrap();
        });
        let proxy = Vless::new(Config {
            server: Target {
                host: "127.0.0.1".into(),
                port,
            },
            uuid: [7; 16],
            flow: Some(VISION.into()),
            tls: Some(Tls {
                skip_cert_verify: true,
                ..Tls::default()
            }),
            transport: Transport::Tcp,
        })
        .unwrap();
        let target = Target {
            host: "a.io".into(),
            port: 80,
        };
        let mut stream = proxy.connect_tcp(&target, Exit::default()).await.unwrap();
        stream.write_all(b"hello").await.unwrap();
        stream.flush().await.unwrap();
        received.await.unwrap();
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"okdecryptedraw");
        peer.await.unwrap();
    })
    .await
    .expect("direct copy boundary timed out");
}

#[tokio::test]
async fn vision_rejects_outer_tls12_before_sending_credentials() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS12]).unwrap().with_no_client_auth()
            .with_single_cert(vec![certified.cert.der().clone()], PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der()).into()).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let peer = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut stream = TlsAcceptor::from(Arc::new(config)).accept(socket).await.unwrap();
            let mut bytes = Vec::new();
            let _ = stream.read_to_end(&mut bytes).await;
            assert!(bytes.is_empty());
        });
        let proxy = Vless::new(Config {
            server: Target { host: "127.0.0.1".into(), port }, uuid: [7; 16], flow: Some(VISION.into()),
            tls: Some(Tls { skip_cert_verify: true, ..Tls::default() }), transport: Transport::Tcp,
        }).unwrap();
        let target = Target { host: "a.io".into(), port: 80 };
        assert!(matches!(proxy.connect_tcp(&target, Exit::default()).await, Err(Error::Protocol(message)) if message.contains("TLS 1.3")));
        peer.await.unwrap();
    }).await.unwrap();
}
