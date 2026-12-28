//! Verifies end-to-end interoperability for remote protocols through listener config and the common routing handler.
use super::*;
use std::path::PathBuf;
const UUID: &str = "f81c4f7a-3b5d-4e9a-8c21-0abcdef01234";
const PASSWORD: &str = "server-test-password";

#[path = "adaptive_tests.rs"]
mod adaptive_tests;
#[path = "dynamic_users_tests.rs"]
mod dynamic_users_tests;
#[path = "ingress_tests.rs"]
mod ingress_tests;
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
#[path = "measurement_bench.rs"]
mod measurement_bench;

struct CertificateFiles(PathBuf);
impl CertificateFiles {
    fn new() -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "cage-server-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir(&root).unwrap();
        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        std::fs::write(root.join("certificate.pem"), certificate.cert.pem()).unwrap();
        let key = root.join("key.pem");
        std::fs::write(&key, certificate.signing_key.serialize_pem()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        Self(root)
    }
    fn tls(&self) -> serde_json::Value {
        serde_json::json!({"cert":{"type":"file","certificate":self.0.join("certificate.pem"),"privateKey":self.0.join("key.pem")}})
    }
}
impl Drop for CertificateFiles {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn start(config: &mut ProxyConfig) -> (SocketAddr, tokio::task::JoinHandle<io::Result<()>>) {
    let listener = protocol_listener::bind(
        &config.inbounds[0],
        config.tweak.quic_transmit(),
        None,
        None,
    )
    .await
    .unwrap();
    let address = listener.local_addr().unwrap();
    config.inbounds[0].listen = vec![address];
    config.validate().unwrap();
    let engine = Arc::new(Engine::new(config).unwrap());
    let live = LiveEngine::new(engine, 0);
    let addresses = if matches!(
        config.inbounds[0].kind,
        InboundKind::Tuic | InboundKind::Hysteria2
    ) {
        vec![]
    } else {
        vec![address]
    };
    let task = tokio::spawn(serve_protocol(
        listener,
        config.inbounds[0].clone(),
        live,
        Arc::new(addresses),
        None,
        Arc::new(flow_admission::FlowAdmission::new(config.max_inbound_flows)),
    ));
    (address, task)
}

#[tokio::test]
async fn cable_relay_forwards_upload_before_exit_confirmation() {
    check_cable_relay(None).await;
}

#[tokio::test]
async fn cable_relay_forwards_upload_before_wire_confirmation() {
    check_cable_relay(Some("raw")).await;
    check_cable_relay(Some("chunked")).await;
}

async fn check_cable_relay(wire_mode: Option<&str>) {
    let cert = CertificateFiles::new();
    let psk = "42".repeat(32);
    let inbound = serde_json::json!({
        "name":"cable-in", "type":"cage-cable", "listen":"127.0.0.1:0",
        "serviceId":"localhost", "users":[{"uuid":UUID,"psk":psk}], "tls":cert.tls()
    });
    let node = |addr: SocketAddr| {
        serde_json::json!({
            "name":"next", "type":"cage-cable", "server":addr.ip().to_string(),
            "port":addr.port(), "uuid":UUID, "psk":psk, "serviceId":"localhost",
            "carrier":"h2", "tls":{"sni":"localhost", "skipCertVerify":true}
        })
    };
    // The exit deliberately withholds its result until it receives the prefix.
    let mut exit_inbound = inbound.clone();
    if wire_mode.is_some() {
        exit_inbound["type"] = "cage-wire".into();
    }
    let exit: ProxyConfig =
        serde_json::from_value(serde_json::json!({"inbounds":[exit_inbound]})).unwrap();
    let exit = protocol_listener::bind(&exit.inbounds[0], exit.tweak.quic_transmit(), None, None)
        .await
        .unwrap();
    let mut outbound = node(exit.local_addr().unwrap());
    if let Some(mode) = wire_mode {
        outbound["type"] = "cage-wire".into();
        outbound.as_object_mut().unwrap().remove("carrier");
        outbound["prewarm"] = serde_json::json!({"enabled":false});
        outbound["tcp"] = serde_json::json!({"mode":mode});
    }
    let mut relay: ProxyConfig = serde_json::from_value(serde_json::json!({
        "inbounds":[inbound], "proxies":[outbound], "rules":["MATCH,next"]
    }))
    .unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::channel(2);
    let exit_task = tokio::spawn(async move { exit.serve(tx).await });
    let (address, relay_task) = start(&mut relay).await;
    let config = serde_json::from_value(serde_json::json!({"proxies":[node(address)]})).unwrap();
    let client = Engine::new(&config).unwrap().proxy(0).unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        let target = Target {
            host: "example.com".into(),
            port: 443,
        };
        if wire_mode == Some("chunked") {
            // Wire counts block headers too. Filling its early window leaves
            // part of the last Cable DATA pending when confirmation arrives.
            let mut data = vec![0x5a; cage_cable::state::MAX_PRE_OPEN_BYTES];
            let mut opened = outbound::confirmation::scope(
                outbound::confirmation::Policy::PipelinedPending,
                client.connect_tcp_with_initial(&target, Exit::default(), &data),
            )
            .await
            .unwrap();
            let mut result = opened.info.take_remote_confirm().unwrap();
            let mut request = rx.recv().await.unwrap();
            let mut blocks = vec![0; cage_wire::wire::EARLY_BUDGET];
            request.stream.read_exact(&mut blocks).await.unwrap();
            let responder = request.request.responder;
            responder.validate_pending_upload(&blocks).unwrap();
            assert!(matches!(
                result.try_recv(),
                Err(tokio::sync::oneshot::error::TryRecvError::Empty)
            ));
            responder
                .respond(&mut *request.stream, Outcome::Connected)
                .await
                .unwrap();
            let mut flow =
                responder.prepare_relay(outbound::with_read_prefix(request.stream, blocks));
            result.await.unwrap().unwrap();
            opened.io.write_all(b"tail").await.unwrap();
            opened.io.shutdown().await.unwrap();
            data.extend_from_slice(b"tail");
            let mut received = Vec::new();
            flow.read_to_end(&mut received).await.unwrap();
            assert_eq!(received.len(), data.len());
            assert_eq!(received, data);
            flow.shutdown().await.unwrap();
            assert_eq!(opened.io.read_to_end(&mut Vec::new()).await.unwrap(), 0);
            return;
        }
        for (reject, early_fin) in [(false, false), (true, false), (false, true)] {
            let mut opened = outbound::confirmation::scope(
                outbound::confirmation::Policy::PipelinedPending,
                client.connect_tcp_with_initial(&target, Exit::default(), b"one"),
            )
            .await
            .unwrap();
            let mut result = opened.info.take_remote_confirm().unwrap();
            let mut request = rx.recv().await.unwrap();
            let mut prefix = [0; 3];
            request.stream.read_exact(&mut prefix).await.unwrap();
            assert_eq!(&prefix, b"one");
            opened.io.write_all(b"two").await.unwrap();
            request.stream.read_exact(&mut prefix).await.unwrap();
            assert_eq!(&prefix, b"two");
            if !reject && !early_fin {
                // Fill the remaining credit across both hops before the exit replies.
                let rest = vec![0xa5; cage_cable::state::MAX_PRE_OPEN_BYTES - 6];
                opened.io.write_all(&rest).await.unwrap();
                let mut received = vec![0; rest.len()];
                request.stream.read_exact(&mut received).await.unwrap();
                assert_eq!(received, rest);
                let mut extra = std::pin::pin!(opened.io.write(b"tail"));
                assert!(futures_util::poll!(&mut extra).is_pending());
            }
            if early_fin {
                opened.io.shutdown().await.unwrap();
                assert_eq!(request.stream.read(&mut [0; 1]).await.unwrap(), 0);
            }
            assert!(matches!(
                result.try_recv(),
                Err(tokio::sync::oneshot::error::TryRecvError::Empty)
            ));
            if reject {
                request
                    .request
                    .responder
                    .respond(&mut *request.stream, Outcome::Rejected)
                    .await
                    .unwrap();
                assert!(result.await.unwrap().is_err());
                continue;
            }
            request
                .request
                .responder
                .respond(&mut *request.stream, Outcome::Connected)
                .await
                .unwrap();
            result.await.unwrap().unwrap();
            if !early_fin {
                opened.io.write_all(b"tail").await.unwrap();
                opened.io.shutdown().await.unwrap();
            }
            let mut tail = Vec::new();
            request.stream.read_to_end(&mut tail).await.unwrap();
            assert_eq!(tail, if early_fin { &b""[..] } else { b"tail" });
            request.stream.write_all(b"done").await.unwrap();
            request.stream.shutdown().await.unwrap();
            let mut reply = Vec::new();
            opened.io.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"done");
        }
    })
    .await
    .unwrap();
    relay_task.abort();
    exit_task.abort();
}

fn client_node(
    kind: &str,
    address: SocketAddr,
    tls: bool,
    ws: bool,
    mode: &str,
) -> serde_json::Value {
    let mut node = serde_json::json!({"name":"remote","type":kind,"server":address.ip().to_string(),"port":address.port(),"uuid":UUID});
    if kind == "tuic" {
        node["password"] = PASSWORD.into();
        node["tls"] = serde_json::json!({"sni":"localhost","skipCertVerify":true});
        node["udpRelayMode"] = mode.into();
    } else {
        node["tls"] = if tls {
            serde_json::json!({"sni":"localhost","skipCertVerify":true})
        } else {
            serde_json::json!(false)
        };
        if ws {
            node["transport"] = stream_transport("ws");
        }
    }
    node
}

async fn exercise(node: serde_json::Value) {
    exercise_with_half_close(node, true).await;
}

async fn exercise_with_half_close(node: serde_json::Value, half_close: bool) {
    exercise_connection(node, half_close, false).await;
}

async fn exercise_connection(node: serde_json::Value, half_close: bool, reset_after_reply: bool) {
    exercise_connection_payload(node, half_close, reset_after_reply, 5000).await;
}
async fn exercise_connection_payload(
    node: serde_json::Value,
    half_close: bool,
    reset_after_reply: bool,
    udp_length: usize,
) {
    let websocket = node
        .pointer("/transport/type")
        .and_then(|value| value.as_str())
        == Some("ws");
    let half_close = half_close && !websocket;
    let config: ProxyConfig =
        serde_json::from_value(serde_json::json!({"proxies":[node]})).unwrap();
    let engine = Engine::new(&config).unwrap();
    let outbound = engine.proxy(0).unwrap();
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = tcp.local_addr().unwrap();
    let echo = tokio::spawn(async move {
        let (mut stream, _) = tcp.accept().await.unwrap();
        let mut data = Vec::new();
        if !half_close {
            data.resize(65537, 0);
            stream.read_exact(&mut data).await.unwrap();
        } else {
            stream.read_to_end(&mut data).await.unwrap();
        }
        assert_eq!(data.len(), 65537);
        assert!(data.iter().all(|byte| *byte == 37));
        stream.write_all(b"reply-after-fin").await.unwrap();
        stream.shutdown().await.unwrap();
    });
    let mut stream = outbound
        .connect_tcp(
            &Target {
                host: target.ip().to_string(),
                port: target.port(),
            },
            Exit::default(),
        )
        .await
        .unwrap();
    stream.write_all(&vec![37; 65537]).await.unwrap();
    if half_close {
        stream.shutdown().await.unwrap();
    }
    let mut received = Vec::new();
    if !reset_after_reply {
        stream.read_to_end(&mut received).await.unwrap();
    } else {
        // External implementations may reset the substream after replying; verify the full reply here while half-close is covered by the other branch.
        received.resize(b"reply-after-fin".len(), 0);
        stream.read_exact(&mut received).await.unwrap();
    }
    assert_eq!(received, b"reply-after-fin");
    echo.await.unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let destination = udp.local_addr().unwrap();
    let echo = tokio::spawn(async move {
        let mut buffer = vec![0; 8192];
        let (n, peer) = udp.recv_from(&mut buffer).await.unwrap();
        udp.send_to(&buffer[..n], peer).await.unwrap();
    });
    let session = outbound.udp_session(Exit::default()).await.unwrap();
    let target = Target {
        host: destination.ip().to_string(),
        port: destination.port(),
    };
    let payload = vec![42; udp_length];
    session.send_to(&target, &payload).await.unwrap();
    assert_eq!(session.recv_from().await.unwrap(), (target, payload));
    echo.await.unwrap();
}

#[tokio::test]
async fn configured_socks5_tls_authenticates_and_relays_tcp_and_udp() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let files = CertificateFiles::new();
        let mut config: ProxyConfig = serde_json::from_value(serde_json::json!({"rules":["MATCH,DIRECT"],"inbounds":[{"name":"socks","type":"socks5","listen":"127.0.0.1:0","tls":files.tls(),"udp":true,"users":[{"username":"alice","password":PASSWORD},{"username":"bob","password":PASSWORD}]}]})).unwrap();
        let (address, server) = start(&mut config).await;
        let mut node = serde_json::json!({"name":"remote","type":"socks5","server":"127.0.0.1","port":address.port(),"udp":true,"username":"alice","password":PASSWORD,"tls":{"sni":"localhost","skipCertVerify":true}});
        exercise(node.clone()).await;
        let mut untrusted = node.clone();
        untrusted["tls"]["skipCertVerify"] = false.into();
        let client_config = serde_json::from_value(serde_json::json!({"proxies": [untrusted]})).unwrap();
        let engine = Engine::new(&client_config).unwrap();
        let proxy = engine.proxy(0).unwrap();
        let target = Target { host: "localhost".into(), port: 9 };
        assert!(matches!(
            proxy.connect_tcp(&target, Exit::default()).await,
            Err(outbound::Error::Protocol(message))
                if message.to_ascii_lowercase().contains("tls handshake")
        ));

        let mut tcp_only = node.clone();
        tcp_only.as_object_mut().unwrap().remove("udp");
        let client_config = serde_json::from_value(serde_json::json!({"proxies": [tcp_only]})).unwrap();
        let engine = Engine::new(&client_config).unwrap();
        let proxy = engine.proxy(0).unwrap();
        assert!(matches!(proxy.udp_session(Exit::default()).await, Err(outbound::Error::Unsupported)));

        node["password"] = "wrong".into();
        let client_config = serde_json::from_value(serde_json::json!({"proxies": [node]})).unwrap();
        let engine = Engine::new(&client_config).unwrap();
        let proxy = engine.proxy(0).unwrap();
        let result = proxy.connect_tcp(&target, Exit::default()).await;
        assert!(matches!(
            result,
            Err(outbound::Error::Protocol(message))
                if {
                    let lower = message.to_ascii_lowercase();
                    lower.contains("username")
                        || lower.contains("password")
                        || lower.contains("authentication failed")
                        || lower.contains("credentials")
                }
        ));
        server.abort();
    }).await.unwrap();
}

#[tokio::test]
async fn configured_socks5_bind_replies_twice_and_checks_peer() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut config: ProxyConfig = serde_json::from_value(serde_json::json!({"rules":["MATCH,DIRECT"],"inbounds":[{"name":"socks","type":"socks5","listen":"127.0.0.1:0"}]})).unwrap();
        let (address, server) = start(&mut config).await;
        let socks = socks5::Client::new(Target { host: address.ip().to_string(), port: address.port() });
        let announced_peer = tokio::net::TcpSocket::new_v4().unwrap();
        announced_peer.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let peer = announced_peer.local_addr().unwrap();
        let (mut control, bound) = socks.bind(
            &Target { host: peer.ip().to_string(), port: peer.port() }, Exit::default(),
        ).await.unwrap();
        let unexpected = TcpStream::connect((bound.host.as_str(), bound.port)).await.unwrap();
        let mut data_peer = announced_peer.connect(SocketAddr::new(bound.host.parse().unwrap(), bound.port)).await.unwrap();
        let connected = socks5::accept_bind(&mut control).await.unwrap();
        assert_eq!((connected.host, connected.port), (peer.ip().to_string(), peer.port()));
        drop(unexpected);
        control.write_all(b"up").await.unwrap();
        let mut upload = [0; 2];
        data_peer.read_exact(&mut upload).await.unwrap();
        assert_eq!(&upload, b"up");
        data_peer.write_all(b"down").await.unwrap();
        let mut download = [0; 4];
        control.read_exact(&mut download).await.unwrap();
        assert_eq!(&download, b"down");
        server.abort();
    }).await.unwrap();
}

#[tokio::test]
async fn configured_tuic_and_vless_inbounds_use_public_tcp_and_udp_routing() {
    tokio::time::timeout(Duration::from_secs(20),async {
        let files=CertificateFiles::new();
        for (kind,tls,ws,mode) in [
            ("tuic",true,false,"native"),("tuic",true,false,"quic"),
            ("vless",false,false,"native"),("vless",true,false,"native"),
            ("vless",false,true,"native"),("vless",true,true,"native"),
        ] {
            let mut entry=serde_json::json!({"name":"server","type":kind,"listen":"127.0.0.1:0","users":[{"uuid":UUID}]});
            if kind=="tuic" {entry["users"][0]["password"]=PASSWORD.into();}
            if tls {entry["tls"]=files.tls();}
            if ws {entry["transport"]=stream_transport("ws");}
            let mut config:ProxyConfig=serde_json::from_value(serde_json::json!({"rules":["MATCH,DIRECT"],"inbounds":[entry]})).unwrap();
            let(address,server)=start(&mut config).await;
            exercise(client_node(kind,address,tls,ws,mode)).await;
            server.abort();let _=server.await;
        }
    }).await.unwrap();
}

/// Vision inbound relays TCP (including half-close) and non-flow-controlled UDP via the common handler.
#[tokio::test]
async fn configured_vision_inbound_routes_tcp_and_udp() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let files = CertificateFiles::new();
        let inbound = serde_json::json!({"name":"vision","type":"vless","listen":"127.0.0.1:0","tls":files.tls(),"users":[{"uuid":UUID,"flow":"xtls-rprx-vision"}]});
        let mut config: ProxyConfig = serde_json::from_value(serde_json::json!({"rules":["MATCH,DIRECT"],"inbounds":[inbound]})).unwrap();
        let (address, server) = start(&mut config).await;
        let mut node = client_node("vless", address, true, false, "native");
        node["flow"] = "xtls-rprx-vision".into();
        exercise(node).await;
        server.abort();
        let _ = server.await;
    }).await.unwrap();
}

#[tokio::test]
async fn vless_server_routes_tcp_and_udp_through_tuic_outbound() {
    tokio::time::timeout(Duration::from_secs(10),async {
        let files=CertificateFiles::new();
        let mut remote:ProxyConfig=serde_json::from_value(serde_json::json!({"inbounds":[{"name":"tuic","type":"tuic","listen":"127.0.0.1:0","tls":files.tls(),"users":[{"uuid":UUID,"password":PASSWORD}]}]})).unwrap();
        let(address,tuic)=start(&mut remote).await;
        let mut relay:ProxyConfig=serde_json::from_value(serde_json::json!({"rules":["MATCH,remote"],"proxies":[client_node("tuic",address,true,false,"native")],"inbounds":[{"name":"vless","type":"vless","listen":"127.0.0.1:0","users":[{"uuid":UUID}]}]})).unwrap();
        let(address,vless)=start(&mut relay).await;
        exercise(client_node("vless",address,false,false,"native")).await;
        vless.abort();let _=vless.await;tuic.abort();let _=tuic.await;
    }).await.unwrap();
}

#[tokio::test]
async fn configured_grpc_vless_inbounds_route_tcp_and_udp() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let files = CertificateFiles::new();
        for tls in [false, true] {
            let mut entry = serde_json::json!({"name":"server","type":"vless","listen":"127.0.0.1:0","users":[{"uuid":UUID}],"transport":{"type":"grpc","serviceName":"proxy"}});
            if tls { entry["tls"] = files.tls(); }
            let mut config: ProxyConfig = serde_json::from_value(serde_json::json!({"rules":["MATCH,DIRECT"],"inbounds":[entry]})).unwrap();
            let (address, server) = start(&mut config).await;
            let mut node = client_node("vless", address, tls, false, "native");
            node["transport"]=stream_transport("grpc");
            exercise(node).await;
            server.abort();
            let _ = server.await;
        }
    }).await.unwrap();
}

struct SingBox(std::process::Child);
impl Drop for SingBox {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
async fn sing_box(files: &CertificateFiles, config: serde_json::Value) -> (SingBox, SocketAddr) {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut config = config;
    config["inbounds"][0]["listen_port"] = port.into();
    if config.get("log").is_none() {
        config["log"] = serde_json::json!({"level":"error"});
    }
    let path = files.0.join("sing-box.json");
    std::fs::write(&path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
    let log = files.0.join("sing-box.log");
    let mut child = SingBox(
        std::process::Command::new(
            std::env::var("CAGE_SING_BOX").unwrap_or_else(|_| "sing-box".into()),
        )
        .args(["run", "-c"])
        .arg(&path)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::from(
            std::fs::File::create(&log).unwrap(),
        ))
        .spawn()
        .unwrap(),
    );
    let address = SocketAddr::from(([127, 0, 0, 1], port));
    for _ in 0..100 {
        if let Some(status) = child.0.try_wait().unwrap() {
            panic!(
                "sing-box exited {status}: {}",
                std::fs::read_to_string(&log).unwrap()
            );
        }
        if TcpStream::connect(address).await.is_ok() {
            return (child, address);
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!(
        "sing-box startup timeout: {}",
        std::fs::read_to_string(&log).unwrap()
    );
}

#[tokio::test]
#[ignore = "requires an installed sing-box; run with --ignored"]
async fn grpc_interoperates_with_sing_box_in_both_directions() {
    tokio::time::timeout(Duration::from_secs(45), async {
        let files = CertificateFiles::new();
        for tls in [false, true] {
            eprintln!("Cage client -> sing-box server, TLS={tls}");
            let mut inbound = serde_json::json!({"type":"vless","listen":"127.0.0.1","users":[{"uuid":UUID}],"transport":{"type":"grpc","service_name":"proxy"}});
            if tls { inbound["tls"] = serde_json::json!({"enabled":true,"certificate_path":files.0.join("certificate.pem"),"key_path":files.0.join("key.pem")}); }
            let (peer, address) = sing_box(&files, serde_json::json!({"inbounds":[inbound],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}})).await;
            let mut node = client_node("vless", address, tls, false, "native");
            node["transport"]=stream_transport("grpc");
            exercise_with_half_close(node, false).await;
            drop(peer);

            eprintln!("sing-box client -> Cage server, TLS={tls}");
            let mut inbound = serde_json::json!({"name":"server","type":"vless","listen":"127.0.0.1:0","users":[{"uuid":UUID}],"transport":{"type":"grpc","serviceName":"proxy"}});
            if tls { inbound["tls"] = files.tls(); }
            let mut config: ProxyConfig = serde_json::from_value(serde_json::json!({"rules":["MATCH,DIRECT"],"inbounds":[inbound]})).unwrap();
            let (address, server) = start(&mut config).await;
            let outbound = serde_json::json!({"type":"vless","tag":"remote","packet_encoding":"","server":address.ip().to_string(),"server_port":address.port(),"uuid":UUID,"transport":{"type":"grpc","service_name":"proxy"},"tls":{"enabled":tls,"server_name":"localhost","insecure":true}});
            let (peer, address) = sing_box(&files, serde_json::json!({"inbounds":[{"type":"socks","listen":"127.0.0.1"}],"outbounds":[outbound],"route":{"final":"remote"}})).await;
            exercise_with_half_close(serde_json::json!({"name":"remote","type":"socks5","server":address.ip().to_string(),"port":address.port()}), false).await;
            drop(peer);
            server.abort();
            let _ = server.await;
        }
    }).await.unwrap();
}

async fn plain_mixed() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let config: ProxyConfig = serde_json::from_value(serde_json::json!({"rules":["MATCH,DIRECT"],"inbounds":[{"name":"mixed","type":"mixed","listen":address.to_string()}]})).unwrap();
    let inbound = config.inbounds[0].clone();
    let engine = Arc::new(Engine::new(&config).unwrap());
    let task = tokio::spawn(async move {
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                connection = listener.accept() => {
                    let (stream, peer) = connection.unwrap();
                    let inbound = inbound.clone();
                    let engine = engine.clone();
                    tasks.spawn(async move { let _ = handle_inner(stream, peer, &inbound, &engine, &[address], None).await; });
                }
                _ = tasks.join_next(), if !tasks.is_empty() => {}
            }
        }
    });
    (address, task)
}

fn stream_transport(network: &str) -> serde_json::Value {
    match network {
        "ws" => serde_json::json!({"type":"ws","path":"/proxy"}),
        "grpc" => serde_json::json!({"type":"grpc","serviceName":"proxy"}),
        _ => serde_json::json!({"type":"tcp"}),
    }
}

fn trojan_node(address: SocketAddr, network: &str) -> serde_json::Value {
    serde_json::json!({"name":"remote","type":"trojan","server":address.ip().to_string(),"port":address.port(),"password":PASSWORD,"transport":stream_transport(network),"tls":{"sni":"localhost","skipCertVerify":true}})
}

async fn anytls_server(
    files: &CertificateFiles,
) -> (SocketAddr, tokio::task::JoinHandle<io::Result<()>>) {
    let mut config = serde_json::from_value(serde_json::json!({"rules":["INBOUND-PROTO,ANYTLS,DIRECT","MATCH,REJECT"],"inbounds":[{"name":"anytls","type":"anytls","listen":"127.0.0.1:0","users":[{"password":PASSWORD}],"tls":files.tls()}]})).unwrap();
    start(&mut config).await
}

async fn echo_target(count: usize) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..count {
            let (mut stream, _) = listener.accept().await.unwrap();
            tasks.spawn(async move {
                let mut data = vec![0; 65537];
                stream.read_exact(&mut data).await.unwrap();
                tokio::time::sleep(Duration::from_millis(25)).await;
                stream.write_all(&data).await.unwrap();
                stream.shutdown().await.unwrap();
            });
        }
        while let Some(result) = tasks.join_next().await {
            result.unwrap();
        }
    });
    (address, task)
}

fn anytls_node(address: SocketAddr, password: &str) -> serde_json::Value {
    serde_json::json!({"name":"remote","type":"anytls","server":address.ip().to_string(),"port":address.port(),"password":password,"tls":{"sni":"localhost","skipCertVerify":true}})
}

#[tokio::test]
async fn configured_anytls_routes_tcp_udp_and_reuses_authenticated_session() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let files = CertificateFiles::new();
        let (address, server) = anytls_server(&files).await;
        exercise_connection(anytls_node(address, PASSWORD), false, false).await;

        let good = anytls_node(address, PASSWORD);
        let mut bad = anytls_node(address, "wrong");
        bad["name"] = "bad".into();
        let config = serde_json::from_value(serde_json::json!({"proxies": [good, bad]})).unwrap();
        let engine = Engine::new(&config).unwrap();
        let client = engine.proxy(0).unwrap();
        let (echo, echo_task) = echo_target(2).await;
        let target = Target {
            host: echo.ip().to_string(),
            port: echo.port(),
        };
        let payload = vec![97; 65537];
        for reused in [false, true] {
            let mut connection = client
                .connect_tcp_with_info(&target, Exit::default())
                .await
                .unwrap();
            assert_eq!(connection.info.reused(), reused);
            connection.io.write_all(&payload).await.unwrap();
            let mut received = Vec::new();
            connection.io.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, payload);
        }
        echo_task.await.unwrap();
        let bad = engine.proxy(1).unwrap();
        let canary = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = Target {
            host: "127.0.0.1".into(),
            port: canary.local_addr().unwrap().port(),
        };
        if let Ok(mut stream) = bad.connect_tcp(&target, Exit::default()).await {
            assert!(!matches!(stream.read(&mut [0; 1]).await, Ok(1..)));
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(50), canary.accept())
                .await
                .is_err()
        );
        server.abort();
        let _ = server.await;
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires an installed sing-box; run with --ignored"]
async fn anytls_inbound_accepts_sing_box_tcp_and_uot() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let files = CertificateFiles::new();
        let (address, server) = anytls_server(&files).await;
        let outbound = serde_json::json!({
            "type": "anytls", "tag": "remote", "server": address.ip(),
            "server_port": address.port(), "password": PASSWORD,
            "tls": {"enabled": true, "server_name": "localhost", "insecure": true}
        });
        let (_peer, socks) = sing_box(&files, serde_json::json!({
            "inbounds": [{"type": "socks", "listen": "127.0.0.1"}],
            "outbounds": [outbound], "route": {"final":"remote"}
        })).await;
        exercise_connection_payload(
            serde_json::json!({"name":"remote","type":"socks5","server":socks.ip(),"port":socks.port()}),
            false, true, 1200,
        ).await;
        server.abort();
        let _ = server.await;
    }).await.unwrap();
}

#[tokio::test]
async fn configured_trojan_routes_tcp_and_udp() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let files = CertificateFiles::new();
        for network in ["tcp", "ws", "grpc"] {
            let mut config: ProxyConfig = serde_json::from_value(serde_json::json!({"rules":["MATCH,DIRECT"],"inbounds":[{"name":"server","type":"trojan","listen":"127.0.0.1:0","users":[{"password":PASSWORD}],"tls":files.tls(),"transport":stream_transport(network)}]})).unwrap();
            let (address, server) = start(&mut config).await;
            let node = trojan_node(address, network);
            exercise(node).await;
            server.abort();
            let _ = server.await;
        }
    }).await.unwrap();
}

#[tokio::test]
#[ignore = "requires an installed sing-box; run with --ignored"]
async fn trojan_interoperates_with_sing_box_in_both_directions() {
    tokio::time::timeout(Duration::from_secs(45), async {
        let files = CertificateFiles::new();
        for network in ["tcp", "ws", "grpc"] {
            eprintln!("Cage -> sing-box: Trojan {network}");
            let transport = match network {
                "ws" => serde_json::json!({"type":"ws","path":"/proxy"}),
                "grpc" => serde_json::json!({"type":"grpc","service_name":"proxy"}),
                _ => serde_json::Value::Null,
            };
            let inbound = serde_json::json!({"type":"trojan","listen":"127.0.0.1","users":[{"password":PASSWORD}],"tls":{"enabled":true,"certificate_path":files.0.join("certificate.pem"),"key_path":files.0.join("key.pem")},"transport":transport});
            let (peer, address) = sing_box(&files, serde_json::json!({"inbounds":[inbound],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}})).await;
            exercise_connection(trojan_node(address, network), false, true).await;
            drop(peer);

            eprintln!("sing-box -> Cage: Trojan {network}");
            let inbound = serde_json::json!({"name":"server","type":"trojan","listen":"127.0.0.1:0","users":[{"password":PASSWORD}],"tls":files.tls(),"transport":stream_transport(network)});
            let mut config: ProxyConfig = serde_json::from_value(serde_json::json!({"rules":["MATCH,DIRECT"],"inbounds":[inbound]})).unwrap();
            let (address, server) = start(&mut config).await;
            let outbound = serde_json::json!({"type":"trojan","tag":"remote","server":address.ip().to_string(),"server_port":address.port(),"password":PASSWORD,"transport":transport,"tls":{"enabled":true,"server_name":"localhost","insecure":true}});
            let (peer, address) = sing_box(&files, serde_json::json!({"inbounds":[{"type":"socks","listen":"127.0.0.1"}],"outbounds":[outbound],"route":{"final":"remote"}})).await;
            exercise_connection(serde_json::json!({"name":"remote","type":"socks5","server":address.ip().to_string(),"port":address.port()}), false, true).await;
            drop(peer);
            server.abort();
            let _ = server.await;
        }
    }).await.unwrap();
}

#[tokio::test]
async fn trojan_rejects_untrusted_certificates_and_wrong_passwords() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let files = CertificateFiles::new();
        let mut config: ProxyConfig = serde_json::from_value(serde_json::json!({"inbounds":[{"name":"server","type":"trojan","listen":"127.0.0.1:0","users":[{"password":PASSWORD}],"tls":files.tls()}]})).unwrap();
        let (address, server) = start(&mut config).await;
        let destination = Target { host: "127.0.0.1".into(), port: 1234 };
        let mut node = trojan_node(address, "tcp");
        node["tls"]["skipCertVerify"] = false.into();
        let config: ProxyConfig = serde_json::from_value(serde_json::json!({"proxies":[node]})).unwrap();
        let engine = Engine::new(&config).unwrap();
        assert!(engine.proxy(0).unwrap().connect_tcp(&destination, Exit::default()).await.is_err());
        let mut node = trojan_node(address, "tcp");
        node["password"] = "wrong".into();
        let config: ProxyConfig = serde_json::from_value(serde_json::json!({"proxies":[node]})).unwrap();
        let engine = Engine::new(&config).unwrap();
        let mut stream = engine.proxy(0).unwrap().connect_tcp(&destination, Exit::default()).await.unwrap();
        stream.write_all(b"unauthorized").await.unwrap();
        let mut reply = [0; 1];
        assert!(!matches!(stream.read(&mut reply).await, Ok(1..)));
        let udp = engine.proxy(0).unwrap().udp_session(Exit::default()).await.unwrap();
        udp.send_to(&destination, b"unauthorized").await.unwrap();
        assert!(udp.recv_from().await.is_err());
        server.abort();
        let _ = server.await;
    }).await.unwrap();
}

fn hysteria2_node(address: SocketAddr, obfs: bool) -> serde_json::Value {
    {
        let mut node = serde_json::json!({"name":"remote","type":"hysteria2","server":address.ip().to_string(),"port":address.port(),"password":PASSWORD,"tls":{"sni":"localhost","skipCertVerify":true}});
        if obfs {
            node["obfsPassword"] = "obfs-secret".into();
        }
        node
    }
}
async fn hysteria2_server(
    files: &CertificateFiles,
    obfs: bool,
) -> (SocketAddr, tokio::task::JoinHandle<io::Result<()>>) {
    let mut entry = serde_json::json!({"name":"server","type":"hysteria2","listen":"127.0.0.1:0","users":[{"password":PASSWORD}],"tls":files.tls(),"masquerade":{"body":"<html>Example site</html>"}});
    if obfs {
        entry["obfsPassword"] = "obfs-secret".into();
    }
    let mut config: ProxyConfig =
        serde_json::from_value(serde_json::json!({"rules":["MATCH,DIRECT"],"inbounds":[entry]}))
            .unwrap();
    start(&mut config).await
}
#[tokio::test]
async fn hysteria2_routes_tcp_udp_and_salamander() {
    tokio::time::timeout(Duration::from_secs(25), async {
        let files = CertificateFiles::new();
        for obfs in [false, true] {
            let (address, server) = hysteria2_server(&files, obfs).await;
            exercise(hysteria2_node(address, obfs)).await;
            let config: ProxyConfig = serde_json::from_value(
                serde_json::json!({"proxies":[hysteria2_node(address, obfs)]}),
            )
            .unwrap();
            let engine = Engine::new(&config).unwrap();
            let client = engine.proxy(0).unwrap();
            let (target, echo) = echo_target(4).await;
            let mut streams = tokio::task::JoinSet::new();
            for byte in 0..4 {
                let client = client.clone();
                streams.spawn(async move {
                    let mut stream = client
                        .connect_tcp(
                            &Target {
                                host: target.ip().to_string(),
                                port: target.port(),
                            },
                            Exit::default(),
                        )
                        .await
                        .unwrap();
                    stream.write_all(&vec![byte; 65537]).await.unwrap();
                    stream.shutdown().await.unwrap();
                    let mut response = Vec::new();
                    stream.read_to_end(&mut response).await.unwrap();
                    assert_eq!(response, vec![byte; 65537]);
                });
            }
            while let Some(result) = streams.join_next().await {
                result.unwrap();
            }
            echo.await.unwrap();
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let destination = udp.local_addr().unwrap();
            let target = Target {
                host: destination.ip().to_string(),
                port: destination.port(),
            };
            let echo = tokio::spawn(async move {
                let mut buffer = vec![0; 65535];
                for _ in 0..6 {
                    let (n, peer) = udp.recv_from(&mut buffer).await.unwrap();
                    udp.send_to(&buffer[..n], peer).await.unwrap();
                }
            });
            let a = client.udp_session(Exit::default()).await.unwrap();
            let b = client.udp_session(Exit::default()).await.unwrap();
            // macOS limits native UDP payloads to net.inet.udp.maxdgram (9216 by default).
            let large = if cfg!(target_os = "macos") {
                8192
            } else {
                32768
            };
            for length in [0, 32, large] {
                a.send_to(&target, &vec![11; length]).await.unwrap();
                b.send_to(&target, &vec![22; length]).await.unwrap();
                assert_eq!(
                    a.recv_from().await.unwrap(),
                    (target.clone(), vec![11; length])
                );
                assert_eq!(
                    b.recv_from().await.unwrap(),
                    (target.clone(), vec![22; length])
                );
            }
            echo.await.unwrap();
            let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let closed_target = Target {
                host: "127.0.0.1".into(),
                port: closed.local_addr().unwrap().port(),
            };
            drop(closed);
            assert!(matches!(
                client.connect_tcp(&closed_target, Exit::default()).await,
                Err(outbound::Error::Protocol(_))
            ));
            let mut wrong = hysteria2_node(address, obfs);
            wrong["password"] = "wrong".into();
            let config: ProxyConfig =
                serde_json::from_value(serde_json::json!({"proxies":[wrong]})).unwrap();
            let engine = Engine::new(&config).unwrap();
            assert!(
                engine
                    .proxy(0)
                    .unwrap()
                    .connect_tcp(&target, Exit::default())
                    .await
                    .is_err()
            );
            let mut untrusted = hysteria2_node(address, obfs);
            untrusted["tls"]["skipCertVerify"] = false.into();
            let config: ProxyConfig =
                serde_json::from_value(serde_json::json!({"proxies":[untrusted]})).unwrap();
            let engine = Engine::new(&config).unwrap();
            assert!(
                engine
                    .proxy(0)
                    .unwrap()
                    .connect_tcp(&target, Exit::default())
                    .await
                    .is_err()
            );
            server.abort();
            let _ = server.await;
        }
    })
    .await
    .unwrap();
}
#[tokio::test]
#[ignore = "requires an installed sing-box; run with --ignored"]
async fn hysteria2_sing_box_client_tcp_udp_and_salamander() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let files = CertificateFiles::new();
        for obfs in [false, true] {
            let (address, server) = hysteria2_server(&files, obfs).await;
            let mut outbound = serde_json::json!({"type":"hysteria2","tag":"remote","server":address.ip().to_string(),"server_port":address.port(),"password":PASSWORD,"tls":{"enabled":true,"server_name":"localhost","insecure":true}});
            if obfs { outbound["obfs"] = serde_json::json!({"type":"salamander","password":"obfs-secret"}); }
            let (peer, address) = sing_box(&files, serde_json::json!({"log":{"level":"debug"},"inbounds":[{"type":"socks","listen":"127.0.0.1"}],"outbounds":[outbound],"route":{"final":"remote"}})).await;
            // sing-box 1.14.3 rejects UDP payloads above 4096 bytes on this path.
            // 3000 bytes still exercises QUIC fragmentation in both directions.
            let result = tokio::spawn(exercise_connection_payload(serde_json::json!({"name":"remote","type":"socks5","server":address.ip().to_string(),"port":address.port()}), false, true, 3000)).await;
            if result.is_err() { eprintln!("sing-box log: {}", std::fs::read_to_string(files.0.join("sing-box.log")).unwrap()); }
            result.unwrap();
            drop(peer); server.abort(); let _ = server.await;
        }
    }).await.unwrap();
}

#[tokio::test]
async fn dynamic_acme_resolver_hot_swaps_tcp_and_quic_listeners_without_restart() {
    use tokio_rustls::TlsConnector;
    use tokio_rustls::rustls;

    fn make_cert(names: &[&str]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let ck = rcgen::generate_simple_self_signed(
            names.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
        )
        .unwrap();
        (
            ck.cert.der().to_vec(),
            ck.cert.pem().into_bytes(),
            ck.signing_key.serialize_pem().into_bytes(),
        )
    }

    fn client_for_der(der: &[u8]) -> TlsConnector {
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(der.to_vec()))
            .unwrap();
        let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        TlsConnector::from(Arc::new(cfg))
    }

    let resolver = Arc::new(tls::DynamicCertResolver::new());
    let tcp_inbound: InboundConfig = serde_json::from_value(serde_json::json!({"name":"vless-acme","type":"vless","listen":["127.0.0.1:0"],"users":[{"uuid":UUID}],"tls":{"cert":{"type":"acme","hosts":["localhost"]}}}))
    .unwrap();
    let listener = protocol_listener::bind(
        &tcp_inbound,
        Default::default(),
        Some(resolver.clone()),
        None,
    )
    .await
    .unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, _rx) = tokio::sync::mpsc::channel(4);
    let tcp_task = tokio::spawn(async move {
        let _ = listener.serve(tx).await;
    });

    // 1. Before a certificate is issued, connections fail immediately rather than hanging.
    let (der1, pem1, key1) = make_cert(&["localhost"]);
    let stream_unready = TcpStream::connect(addr).await.unwrap();
    let unready_res = tokio::time::timeout(
        Duration::from_secs(2),
        client_for_der(&der1).connect(tls::server_name("localhost").unwrap(), stream_unready),
    )
    .await
    .expect("must reject handshake quickly while unready");
    assert!(unready_res.is_err());

    // 2. Once the initial certificate is loaded, new connections succeed immediately and present cert1.
    resolver.update_pem(&pem1, &key1).unwrap();
    let stream1 = TcpStream::connect(addr).await.unwrap();
    let tls1 = client_for_der(&der1)
        .connect(tls::server_name("localhost").unwrap(), stream1)
        .await
        .unwrap();
    assert_eq!(
        tls1.get_ref().1.peer_certificates().unwrap()[0].as_ref(),
        der1.as_slice()
    );
    drop(tls1);

    // 3. Hot-swapping on renewal (switching to a self-signed test cert with IPv6 SAN) takes effect without restarting the listener.
    let (der2, pem2, key2) = make_cert(&["localhost", "::1"]);
    resolver.update_pem(&pem2, &key2).unwrap();
    let stream2 = TcpStream::connect(addr).await.unwrap();
    let tls2 = client_for_der(&der2)
        .connect(tls::server_name("[::1]").unwrap(), stream2)
        .await
        .unwrap();
    assert_eq!(
        tls2.get_ref().1.peer_certificates().unwrap()[0].as_ref(),
        der2.as_slice()
    );
    tcp_task.abort();

    // 4. Verify the same for QUIC (TUIC): hot-swapping a new certificate takes effect without restarting the endpoint.
    let quic_resolver = Arc::new(tls::DynamicCertResolver::new());
    quic_resolver.update_pem(&pem1, &key1).unwrap();
    let quic_inbound: InboundConfig = serde_json::from_value(serde_json::json!({"name":"tuic-acme","type":"tuic","listen":["127.0.0.1:0"],"users":[{"uuid":UUID,"password":PASSWORD}],"tls":{"alpn":["h3"],"cert":{"type":"acme","hosts":["localhost"]}}}))
    .unwrap();
    let quic_listener = protocol_listener::bind(
        &quic_inbound,
        Default::default(),
        Some(quic_resolver.clone()),
        None,
    )
    .await
    .unwrap();
    let quic_addr = quic_listener.local_addr().unwrap();
    let (qtx, _qrx) = tokio::sync::mpsc::channel(4);
    let quic_task = tokio::spawn(async move {
        let _ = quic_listener.serve(qtx).await;
    });

    quic_resolver.update_pem(&pem2, &key2).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(der2.clone()))
        .unwrap();
    // Build a quinn client trusting cert2 to verify the hot reload.
    let mut crypto = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    crypto.alpn_protocols = vec![b"h3".to_vec()];
    let q_client_cfg = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(crypto).unwrap(),
    ));
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(q_client_cfg.clone());
    let conn = endpoint
        .connect_with(q_client_cfg, quic_addr, tls::normalize_server_name("[::1]"))
        .unwrap()
        .await
        .unwrap();
    let peer = conn
        .peer_identity()
        .unwrap()
        .downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
        .unwrap();
    assert_eq!(peer[0].as_ref(), der2.as_slice());
    conn.close(0u32.into(), b"done");
    quic_task.abort();
}

async fn start_mixed_inbound(
    config: &mut ProxyConfig,
) -> (SocketAddr, tokio::task::JoinHandle<io::Result<()>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    config.inbounds[0].listen = vec![address];
    config.validate().unwrap();
    let engine = Arc::new(Engine::new(config).unwrap());
    let live = LiveEngine::new(engine, 0);
    let task = tokio::spawn(serve_mixed(
        listener,
        config.inbounds[0].clone(),
        live,
        Arc::new(vec![address]),
        None,
    ));
    (address, task)
}

async fn socks5_connect_reply(stream: &mut TcpStream, host: &str, port: u16) -> u8 {
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0u8; 2];
    stream.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0]);
    let mut req = vec![5, 1, 0, 3, host.len() as u8];
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&req).await.unwrap();
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await.unwrap();
    assert_eq!(head[0], 5);
    let addr_len = match head[3] {
        1 => 4,
        3 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await.unwrap();
            len[0] as usize
        }
        4 => 16,
        other => panic!("unexpected SOCKS5 atyp {other}"),
    };
    let mut tail = vec![0u8; addr_len + 2];
    stream.read_exact(&mut tail).await.unwrap();
    head[1]
}

async fn http_connect_status(stream: &mut TcpStream, host: &str, port: u16) -> String {
    let req = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        let n = stream.read(&mut byte).await.unwrap();
        assert_ne!(n, 0, "unexpected EOF reading HTTP CONNECT response");
        buf.push(byte[0]);
    }
    let text = String::from_utf8(buf).unwrap();
    text.lines().next().unwrap().to_owned()
}

fn wire_or_cable_exit_and_proxy(
    cert: &CertificateFiles,
    protocol: &str,
    wire_mode: &str,
) -> (serde_json::Value, Box<dyn Fn(SocketAddr) -> serde_json::Value>) {
    let psk = "42".repeat(32);
    let exit_inbound = if protocol == "cage-wire" {
        serde_json::json!({
            "name":"exit", "type":"cage-wire", "listen":"127.0.0.1:0",
            "serviceId":"localhost", "users":[{"uuid":UUID,"psk":psk}], "tls":cert.tls()
        })
    } else {
        serde_json::json!({
            "name":"exit", "type":"cage-cable", "listen":"127.0.0.1:0",
            "serviceId":"localhost", "users":[{"uuid":UUID,"psk":psk}], "tls":cert.tls()
        })
    };
    let protocol = protocol.to_owned();
    let wire_mode = wire_mode.to_owned();
    let make_proxy = Box::new(move |addr: SocketAddr| {
        if protocol == "cage-wire" {
            serde_json::json!({
                "name":"next", "type":"cage-wire", "server":addr.ip().to_string(),
                "port":addr.port(), "uuid":UUID, "psk":psk, "serviceId":"localhost",
                "prewarm":{"enabled":false},
                "tcp":{"mode":wire_mode},
                "tls":{"sni":"localhost","skipCertVerify":true}
            })
        } else {
            serde_json::json!({
                "name":"next", "type":"cage-cable", "server":addr.ip().to_string(),
                "port":addr.port(), "uuid":UUID, "psk":psk, "serviceId":"localhost",
                "carrier":"h2",
                "tls":{"sni":"localhost","skipCertVerify":true}
            })
        }
    });
    (exit_inbound, make_proxy)
}

#[tokio::test]
async fn optimistic_connect_defaults_to_sync_confirmation_on_mixed() {
    let cert = CertificateFiles::new();
    let (exit_inbound, make_proxy) = wire_or_cable_exit_and_proxy(&cert, "cage-wire", "chunked");
    let exit_cfg: ProxyConfig =
        serde_json::from_value(serde_json::json!({"inbounds":[exit_inbound]})).unwrap();
    let exit = protocol_listener::bind(&exit_cfg.inbounds[0], Default::default(), None, None)
        .await
        .unwrap();
    let exit_addr = exit.local_addr().unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::channel(4);
    let exit_task = tokio::spawn(async move { exit.serve(tx).await });

    let mut cfg: ProxyConfig = serde_json::from_value(serde_json::json!({
        "inbounds":[{"name":"local","type":"mixed","listen":"127.0.0.1:0"}],
        "proxies":[make_proxy(exit_addr)],
        "rules":["MATCH,next"]
    }))
    .unwrap();
    let (addr, server_task) = start_mixed_inbound(&mut cfg).await;

    tokio::time::timeout(Duration::from_secs(5), async {
        // SOCKS5: reply must wait for remote confirmation and propagate rejection.
        let mut s5 = TcpStream::connect(addr).await.unwrap();
        let s5_fut = tokio::spawn(async move {
            let rep = socks5_connect_reply(&mut s5, "example.com", 443).await;
            (rep, s5)
        });
        let mut req = rx.recv().await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !s5_fut.is_finished(),
            "default mixed inbound must hold SOCKS5 reply until remote OPEN_OK"
        );
        req.request
            .responder
            .respond(&mut *req.stream, Outcome::Rejected)
            .await
            .unwrap();
        let (rep, _) = s5_fut.await.unwrap();
        assert_ne!(rep, 0, "default sync mode must report SOCKS5 rejection");

        // HTTP CONNECT: reply must wait for remote confirmation and propagate failure.
        let mut http = TcpStream::connect(addr).await.unwrap();
        let http_fut = tokio::spawn(async move {
            let status = http_connect_status(&mut http, "example.com", 443).await;
            (status, http)
        });
        let mut req = rx.recv().await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !http_fut.is_finished(),
            "default mixed inbound must hold HTTP CONNECT 200 until remote OPEN_OK"
        );
        req.request
            .responder
            .respond(&mut *req.stream, Outcome::Failed)
            .await
            .unwrap();
        let (status, _) = http_fut.await.unwrap();
        assert!(status.contains("502"), "expected 502, got {status}");
    })
    .await
    .unwrap();

    server_task.abort();
    exit_task.abort();
}

#[tokio::test]
async fn optimistic_connect_delivers_payload_before_remote_confirmation() {
    for (inbound_type, client_proto, outbound_proto, wire_mode) in [
        ("mixed", "socks5", "cage-wire", "raw"),
        ("mixed", "socks5", "cage-wire", "chunked"),
        ("mixed", "http", "cage-wire", "chunked"),
        ("mixed", "socks5", "cage-cable", ""),
        ("socks5", "socks5", "cage-wire", "chunked"),
    ] {
        let cert = CertificateFiles::new();
        let (exit_inbound, make_proxy) =
            wire_or_cable_exit_and_proxy(&cert, outbound_proto, wire_mode);
        let exit_cfg: ProxyConfig =
            serde_json::from_value(serde_json::json!({"inbounds":[exit_inbound]})).unwrap();
        let exit = protocol_listener::bind(&exit_cfg.inbounds[0], Default::default(), None, None)
            .await
            .unwrap();
        let exit_addr = exit.local_addr().unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        let exit_task = tokio::spawn(async move { exit.serve(tx).await });

        let mut cfg: ProxyConfig = serde_json::from_value(serde_json::json!({
            "inbounds":[{"name":"local","type":inbound_type,"listen":"127.0.0.1:0","optimisticConnect":true}],
            "proxies":[make_proxy(exit_addr)],
            "rules":["MATCH,next"]
        }))
        .unwrap();
        let (addr, server_task) = if inbound_type == "mixed" {
            start_mixed_inbound(&mut cfg).await
        } else {
            start(&mut cfg).await
        };

        tokio::time::timeout(Duration::from_secs(5), async {
            let mut client = TcpStream::connect(addr).await.unwrap();
            if client_proto == "socks5" {
                let rep = socks5_connect_reply(&mut client, "example.com", 443).await;
                assert_eq!(rep, 0, "optimistic SOCKS5 should succeed before OPEN_OK");
            } else {
                let status = http_connect_status(&mut client, "example.com", 443).await;
                assert!(
                    status.contains("200"),
                    "optimistic HTTP CONNECT should return 200 before OPEN_OK, got {status}"
                );
            }
            // The exit has NOT responded yet; write application payload now.
            let payload = b"hello-before-open-ok";
            client.write_all(payload).await.unwrap();

            let mut req = rx.recv().await.unwrap();
            let prefix = if outbound_proto == "cage-wire" && wire_mode == "chunked" {
                // Wire Chunked frames payload with a 4-byte header inside the pre-open budget.
                let mut frame = vec![0u8; 4 + payload.len()];
                req.stream.read_exact(&mut frame).await.unwrap();
                req.request.responder.validate_pending_upload(&frame).unwrap();
                frame
            } else {
                let mut raw = vec![0u8; payload.len()];
                req.stream.read_exact(&mut raw).await.unwrap();
                assert_eq!(&raw, payload);
                raw
            };
            // Only now send OPEN_OK from the exit and verify full round-trip + clean close.
            req.request
                .responder
                .respond(&mut *req.stream, Outcome::Connected)
                .await
                .unwrap();
            let mut flow = req
                .request
                .responder
                .prepare_relay(outbound::with_read_prefix(req.stream, prefix));
            client.write_all(b"-tail").await.unwrap();
            client.shutdown().await.unwrap();

            let mut received = Vec::new();
            flow.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, b"hello-before-open-ok-tail");
            flow.write_all(&received).await.unwrap();
            flow.shutdown().await.unwrap();

            let mut echoed = Vec::new();
            client.read_to_end(&mut echoed).await.unwrap();
            assert_eq!(echoed, b"hello-before-open-ok-tail");
        })
        .await
        .unwrap();

        server_task.abort();
        exit_task.abort();
    }
}

#[tokio::test]
async fn optimistic_connect_closes_on_remote_rejection_and_timeout() {
    let cert = CertificateFiles::new();
    let (exit_inbound, make_proxy) = wire_or_cable_exit_and_proxy(&cert, "cage-wire", "chunked");
    let exit_cfg: ProxyConfig =
        serde_json::from_value(serde_json::json!({"inbounds":[exit_inbound]})).unwrap();
    let exit = protocol_listener::bind(&exit_cfg.inbounds[0], Default::default(), None, None)
        .await
        .unwrap();
    let exit_addr = exit.local_addr().unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::channel(4);
    let exit_task = tokio::spawn(async move { exit.serve(tx).await });

    let mut cfg: ProxyConfig = serde_json::from_value(serde_json::json!({
        "tweak":{"connection":{"connectTimeoutMs":1000}},
        "inbounds":[{"name":"local","type":"mixed","listen":"127.0.0.1:0","optimisticConnect":true}],
        "proxies":[make_proxy(exit_addr)],
        "rules":["MATCH,next"]
    }))
    .unwrap();
    let (addr, server_task) = start_mixed_inbound(&mut cfg).await;

    tokio::time::timeout(Duration::from_secs(5), async {
        // 1. Remote rejection closes the optimistically accepted tunnel promptly.
        let mut client = TcpStream::connect(addr).await.unwrap();
        assert_eq!(socks5_connect_reply(&mut client, "example.com", 443).await, 0);
        client.write_all(b"early").await.unwrap();
        let mut req = rx.recv().await.unwrap();
        let mut frame = vec![0u8; 4 + 5];
        req.stream.read_exact(&mut frame).await.unwrap();
        req.request
            .responder
            .respond(&mut *req.stream, Outcome::Rejected)
            .await
            .unwrap();
        let mut reply = Vec::new();
        let _ = client.read_to_end(&mut reply).await;
        assert!(reply.is_empty());

        // 2. Missing confirmation enforces the absolute connect timeout and closes the tunnel.
        let mut client = TcpStream::connect(addr).await.unwrap();
        let status = http_connect_status(&mut client, "example.com", 443).await;
        assert!(status.contains("200"), "expected optimistic 200, got {status}");
        client.write_all(b"wait").await.unwrap();
        let _held = rx.recv().await.unwrap();
        let mut reply = Vec::new();
        let _ = client.read_to_end(&mut reply).await;
        assert!(reply.is_empty());
    })
    .await
    .unwrap();

    server_task.abort();
    exit_task.abort();
}

#[tokio::test]
async fn optimistic_connect_keeps_sync_errors_for_unreachable_proxy_and_direct() {
    // Bind and drop a listener to obtain a closed local port.
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_port = closed_listener.local_addr().unwrap().port();
    drop(closed_listener);

    let psk = "42".repeat(32);
    let mut cfg: ProxyConfig = serde_json::from_value(serde_json::json!({
        "inbounds":[{"name":"local","type":"mixed","listen":"127.0.0.1:0","optimisticConnect":true}],
        "proxies":[{
            "name":"down", "type":"cage-wire", "server":"127.0.0.1", "port":closed_port,
            "uuid":UUID, "psk":psk, "serviceId":"localhost",
            "prewarm":{"enabled":false},
            "tls":{"sni":"localhost","skipCertVerify":true}
        }],
        "rules":[
            "IP-CIDR,127.0.0.1/32,DIRECT,no-resolve",
            "MATCH,down"
        ]
    }))
    .unwrap();
    let (addr, server_task) = start_mixed_inbound(&mut cfg).await;

    tokio::time::timeout(Duration::from_secs(15), async {
        // Proxy server itself unreachable -> still synchronous SOCKS5 error & HTTP 502.
        let mut s5 = TcpStream::connect(addr).await.unwrap();
        assert_ne!(socks5_connect_reply(&mut s5, "proxy.test", 443).await, 0);
        let mut http = TcpStream::connect(addr).await.unwrap();
        let status = http_connect_status(&mut http, "proxy.test", 443).await;
        assert!(status.contains("502"), "expected 502, got {status}");

        // Direct target refused -> still synchronous SOCKS5 error & HTTP 502.
        let mut s5_direct = TcpStream::connect(addr).await.unwrap();
        assert_ne!(
            socks5_connect_reply(&mut s5_direct, "127.0.0.1", closed_port).await,
            0
        );
        let mut http_direct = TcpStream::connect(addr).await.unwrap();
        let status_direct = http_connect_status(&mut http_direct, "127.0.0.1", closed_port).await;
        assert!(status_direct.contains("502"), "expected 502, got {status_direct}");
    })
    .await
    .unwrap();

    server_task.abort();
}
