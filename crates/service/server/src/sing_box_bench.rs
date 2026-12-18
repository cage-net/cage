//! Cross-implementation benchmark comparison; a common SOCKS entrypoint normalizes the workload driver's connection path.
use super::*;

struct Evidence {
    destination: PathBuf,
    sources: [PathBuf; 2],
}
impl Drop for Evidence {
    fn drop(&mut self) {
        let _ = std::fs::create_dir_all(&self.destination);
        for (label, source) in ["server", "client"].into_iter().zip(&self.sources) {
            for name in ["sing-box.json", "sing-box.log"] {
                if source.join(name).exists() {
                    let _ = std::fs::copy(
                        source.join(name),
                        self.destination.join(format!("{label}-{name}")),
                    );
                }
            }
        }
    }
}

fn unused_address(udp: bool) -> SocketAddr {
    if udp {
        std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
    } else {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
    }
}

async fn tls_bridge(
    files: &CertificateFiles,
    destination: SocketAddr,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    use std::os::fd::AsRawFd;
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let enabled: libc::c_int = 1;
    assert_eq!(
        unsafe {
            libc::setsockopt(
                tcp.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_NODELAY,
                (&enabled as *const libc::c_int).cast(),
                std::mem::size_of_val(&enabled) as libc::socklen_t,
            )
        },
        0
    );
    let address = tcp.local_addr().unwrap();
    let crypto = tls::server_config(
        &std::fs::read(files.0.join("certificate.pem")).unwrap(),
        &std::fs::read(files.0.join("key.pem")).unwrap(),
        &[],
        false,
        false,
    )
    .unwrap();
    let listener =
        transport::server::Listener::new(tcp, Some(Arc::new(crypto)), transport::Transport::Tcp)
            .unwrap();
    let task = tokio::spawn(async move {
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        let serve = listener.serve(tx);
        tokio::pin!(serve);
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _ = &mut serve => break,
                connection = rx.recv() => {
                    let Some(mut connection) = connection else { break; };
                    tasks.spawn(async move {
                        let mut remote = TcpStream::connect(destination).await.unwrap();
                        remote.set_nodelay(true).unwrap();
                        tokio::io::copy_bidirectional(&mut connection.stream, &mut remote).await.unwrap();
                    });
                }
                result = tasks.join_next(), if !tasks.is_empty() => { result.unwrap().unwrap(); }
            }
        }
    });
    (address, task)
}

async fn tls_client_bridge(destination: SocketAddr) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let dialer = Arc::new(
        transport::Client::new(
            target(destination),
            Some(transport::Tls {
                client_fingerprint: None,
                server_name: Some("localhost".into()),
                verify_name: None,
                skip_cert_verify: true,
                alpn: Vec::new(),
                ech: None,
            }),
            transport::Transport::Tcp,
            None,
        )
        .unwrap(),
    );
    let task = tokio::spawn(async move {
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                connection = listener.accept() => {
                    let (mut local, _) = connection.unwrap(); local.set_nodelay(true).unwrap();
                    let dialer = dialer.clone();
                    tasks.spawn(async move {
                        let mut remote = dialer.connect(Exit::default()).await.unwrap();
                        tokio::io::copy_bidirectional(&mut local, &mut remote).await.unwrap();
                    });
                }
                result = tasks.join_next(), if !tasks.is_empty() => { result.unwrap().unwrap(); }
            }
        }
    });
    (address, task)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "explicit release sing-box implementation comparison"]
async fn implementation_comparison() {
    let protocol = std::env::var("CAGE_BENCH_PROTOCOL").unwrap();
    let workload = std::env::var("CAGE_BENCH_WORKLOAD").unwrap();
    let client_impl = std::env::var("CAGE_BENCH_CLIENT").unwrap();
    let server_impl = std::env::var("CAGE_BENCH_SERVER").unwrap();
    assert!(matches!(client_impl.as_str(), "cage" | "sing-box"));
    assert!(matches!(server_impl.as_str(), "cage" | "sing-box"));
    let kind = match protocol.as_str() {
        "vless-tls" => "vless",
        "socks5-tls" | "socks5" => "socks5",
        "tuic" => "tuic",
        _ => panic!("unsupported protocol"),
    };
    assert!(matches!(
        workload.as_str(),
        "tcp_short" | "tcp_download" | "tcp_upload"
    ));
    // Optional JSON tweak parameters applied to both Cage client and server; ignored by sing-box.
    let tweak: serde_json::Value = std::env::var("CAGE_BENCH_TWEAK")
        .map(|value| serde_json::from_str(&value).unwrap())
        .unwrap_or_else(|_| serde_json::json!({}));
    tokio::time::timeout(Duration::from_secs(90), async {
        let files = CertificateFiles::new();
        let client_files = CertificateFiles::new();
        let _evidence = std::env::var("CAGE_BENCH_EVIDENCE").ok().map(|path| Evidence { destination: path.into(), sources: [files.0.clone(), client_files.0.clone()] });
        let mut peers = Vec::new();
        let mut tasks = Vec::new();
        let secure = kind != "socks5";
        let address = if server_impl == "sing-box" {
            let address = unused_address(kind == "tuic");
            let mut entry = serde_json::json!({"type":if kind == "socks5" {"socks"} else {kind},"listen":"127.0.0.1","listen_port":address.port()});
            if kind != "socks5" { entry["users"] = serde_json::json!([{"uuid":UUID}]); }
            if secure { entry["tls"] = serde_json::json!({"enabled":true,"certificate_path":files.0.join("certificate.pem"),"key_path":files.0.join("key.pem")}); }
            if kind == "tuic" {
                entry["users"][0]["password"] = PASSWORD.into();
                entry["congestion_control"] = "bbr".into();
                entry["zero_rtt_handshake"] = true.into();
                entry["tls"]["alpn"] = serde_json::json!(["h3"]);
            }
            let (peer, _) = sing_box(&files, serde_json::json!({"inbounds":[{"type":"socks","listen":"127.0.0.1"},entry],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}})).await;
            peers.push(peer); address
        } else if kind == "socks5" {
            let (address, task) = plain_mixed().await; tasks.push(task); address
        } else {
            let mut entry = serde_json::json!({"name":"server","type":kind,"listen":"127.0.0.1:0","users":[{"uuid":UUID}],"tls":files.tls()});
            if kind == "tuic" {
                entry["users"][0]["password"] = PASSWORD.into();
                entry["congestion"] = "bbr-quiche".into();
                entry["tls"]["zeroRtt"] = true.into();
            }
            let mut config: ProxyConfig = serde_json::from_value(serde_json::json!({"rules":["MATCH,DIRECT"],"tweak":tweak,"inbounds":[entry]})).unwrap();
            let (address, task) = start(&mut config).await;
            tasks.push(tokio::spawn(async move { task.await.unwrap().unwrap(); })); address
        };
        // sing-box has no SOCKS TLS config; both implementations use the same shared TLS frontend/backend bridges.
        // Account for this path separately and do not compare it directly against native single-hop TLS baselines.
        let address = if protocol == "socks5-tls" {
            let (secure_address, task) = tls_bridge(&files, address).await; tasks.push(task);
            let (plain_address, task) = tls_client_bridge(secure_address).await; tasks.push(task); plain_address
        } else { address };
        let client_address = if client_impl == "sing-box" {
            let mut node = serde_json::json!({"type":if kind == "socks5" {"socks"} else {kind},"tag":"remote","server":"127.0.0.1","server_port":address.port()});
            if kind != "socks5" { node["uuid"] = UUID.into(); }
            if secure { node["tls"] = serde_json::json!({"enabled":true,"server_name":"localhost","insecure":true}); }
            if kind == "vless" { node["packet_encoding"] = "".into(); }
            if kind == "tuic" { node["password"] = PASSWORD.into(); node["congestion_control"] = "bbr".into(); node["zero_rtt_handshake"] = true.into(); node["tls"]["alpn"] = serde_json::json!(["h3"]); }
            let (peer, address) = sing_box(&client_files, serde_json::json!({"inbounds":[{"type":"socks","listen":"127.0.0.1"}],"outbounds":[node],"route":{"final":"remote"}})).await;
            peers.push(peer); address
        } else {
            let mut node = client_node(kind, address, secure, false, "native");

            if kind == "socks5" { node = serde_json::json!({"name":"remote","type":"socks5","server":"127.0.0.1","port":address.port()}); }
            if kind == "tuic" { node["congestion"] = "bbr-quiche".into(); node["zeroRtt"] = true.into(); }
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let config: ProxyConfig = serde_json::from_value(serde_json::json!({"rules":["MATCH,remote"],"tweak":tweak,"proxies":[node],"inbounds":[{"name":"local","type":"mixed","listen":address.to_string()}]})).unwrap();
            let inbound = config.inbounds[0].clone();
            let engine = Arc::new(Engine::new(&config).unwrap());
            tasks.push(tokio::spawn(async move {
                let mut connections = tokio::task::JoinSet::new();
                loop {
                    tokio::select! {
                        connection = listener.accept() => {
                            let (stream, peer) = connection.unwrap();
                            let inbound = inbound.clone(); let engine = engine.clone();
                            connections.spawn(async move { handle_inner(stream, peer, &inbound, &engine, &[address], None).await.unwrap(); });
                        }
                        result = connections.join_next(), if !connections.is_empty() => { result.unwrap().unwrap(); }
                    }
                }
            })); address
        };
        let proxy: Arc<dyn outbound::Outbound> = Arc::new(socks5::Client::new(target(client_address)));
        let metrics = match workload.as_str() { "tcp_short" => tcp_short(proxy).await, "tcp_download" => tcp_bulk(proxy, false).await, "tcp_upload" => tcp_bulk(proxy, true).await, _ => unreachable!() };
        assert_eq!(metrics["remote_records"], 0);
        // Save logs and configs before cleaning up the temp directory; all credentials are benchmark-only.
        if let Ok(path) = std::env::var("CAGE_BENCH_EVIDENCE") {
            std::fs::create_dir_all(&path).unwrap();
            for (label, source) in [("server", &files), ("client", &client_files)] {
                for name in ["sing-box.json", "sing-box.log"] {
                    if source.0.join(name).exists() { std::fs::copy(source.0.join(name), PathBuf::from(&path).join(format!("{label}-{name}"))).unwrap(); }
                }
            }
        }
        drop(peers);
        for task in tasks { task.abort(); let _ = task.await; }
        let mut children = std::mem::MaybeUninit::<libc::rusage>::uninit();
        assert_eq!(unsafe { libc::getrusage(libc::RUSAGE_CHILDREN, children.as_mut_ptr()) }, 0);
        let children = unsafe { children.assume_init() };
        let child_cpu = children.ru_utime.tv_sec as f64 + children.ru_utime.tv_usec as f64 / 1e6 + children.ru_stime.tv_sec as f64 + children.ru_stime.tv_usec as f64 / 1e6;
        println!("BENCH_JSON {}", serde_json::json!({"protocol":protocol,"workload":workload,"client":client_impl,"server":server_impl,"measurement":false,"common_socks_ingress":true,"shared_tls_bridges":protocol=="socks5-tls","congestion":if kind == "tuic" {Some("cage=bbr_quiche,sing-box=bbr")} else {None},"zero_rtt_configured":kind == "tuic","tweak":tweak,"child_lifetime_cpu_seconds":child_cpu,"parent_lifetime_cpu_seconds":resources().0,"peak_parent_rss_bytes":resources().1,"metrics":metrics}));
    }).await.unwrap();
}
