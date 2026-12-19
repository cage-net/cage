#![cfg(feature = "ech")]
//! Cross-protocol end-to-end ECH acceptance tests:
//! Assembles servers and clients via real `engine::ProxyConfig` and `server::protocol_listener::bind` to verify:
//! - ECH handshakes and stale-config retry for standard TLS protocols (VLESS, Trojan, AnyTLS);
//! - ECH handshakes, retry, and Digest auth for HTTPS proxies (H1, H2, H3);
//! - ECH handshakes and retry for QUIC protocols (TUIC, Hysteria2);
//! - VLESS Vision and QUIC 0-RTT work normally without ECH and are explicitly rejected when ECH is enabled.

use engine::{InboundConfig, ProxyConfig};
use outbound::{Exit, Target};
use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::mpsc,
};

const TEST_UUID: &str = "f81c4f7a-3b5d-4e9a-8c21-0abcdef01234";
const TEST_PASS: &str = "ech-test-password";
const PUBLIC_NAME: &str = "public.protocols.test";
const INNER_NAME: &str = "inner.protocols.test";

struct TempEchFiles {
    dir: PathBuf,
    inner_cert: PathBuf,
    inner_key: PathBuf,
    public_cert: PathBuf,
    public_key: PathBuf,
    ech_config: PathBuf,
    ech_key: PathBuf,
    active_list: String,
    stale_list: String,
}

impl TempEchFiles {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cage-ech-test-{}-{}-{id}",
            std::process::id(),
            tag
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let mut ca_params = rcgen::CertificateParams::new(Vec::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.distinguished_name.push(
            rcgen::DnType::CommonName,
            format!("Cage Protocol ECH CA {tag}-{id}"),
        );
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca = ca_params.self_signed(&ca_key).unwrap();
        transport::ech::register_test_root_der(ca.der());
        let issuer = rcgen::Issuer::new(ca_params, ca_key);

        let sign = |name: &str| {
            let key = rcgen::KeyPair::generate().unwrap();
            let cert = rcgen::CertificateParams::new(vec![name.into()])
                .unwrap()
                .signed_by(&key, &issuer)
                .unwrap();
            (cert.pem(), key.serialize_pem())
        };
        let (pub_pem, pub_key) = sign(PUBLIC_NAME);
        let (inner_pem, inner_key_pem) = sign(INNER_NAME);

        let old_secret = [0x31; 32];
        let new_secret = [0x42; 32];
        let old_cfg =
            transport::ech::marshal_test_config(1, &old_secret, PUBLIC_NAME, INNER_NAME.len());
        let new_cfg =
            transport::ech::marshal_test_config(2, &new_secret, PUBLIC_NAME, INNER_NAME.len());

        let inner_cert = dir.join("inner.pem");
        let inner_key = dir.join("inner.key");
        let public_cert = dir.join("public.pem");
        let public_key = dir.join("public.key");
        let ech_config = dir.join("ech.bin");
        let ech_key = dir.join("ech.key");

        std::fs::write(&inner_cert, inner_pem).unwrap();
        std::fs::write(&inner_key, inner_key_pem).unwrap();
        std::fs::write(&public_cert, pub_pem).unwrap();
        std::fs::write(&public_key, pub_key).unwrap();
        std::fs::write(&ech_config, &new_cfg).unwrap();
        std::fs::write(&ech_key, new_secret).unwrap();

        Self {
            dir,
            inner_cert,
            inner_key,
            public_cert,
            public_key,
            ech_config,
            ech_key,
            active_list: transport::ech::encode_test_config_list(&new_cfg),
            stale_list: transport::ech::encode_test_config_list(&old_cfg),
        }
    }

    fn tls_json(&self, with_ech: bool, zero_rtt: bool) -> serde_json::Value {
        let mut tls = serde_json::json!({
            "cert": {
                "type": "file",
                "certificate": self.inner_cert,
                "privateKey": self.inner_key,
            },
        });
        if zero_rtt {
            tls["zeroRtt"] = true.into();
        }
        if with_ech {
            tls["ech"] = serde_json::json!({
                "publicCertificate": self.public_cert.to_str().unwrap(),
                "publicPrivateKey": self.public_key.to_str().unwrap(),
                "keys": [{
                    "config": self.ech_config.to_str().unwrap(),
                    "privateKey": self.ech_key.to_str().unwrap(),
                    "retry": true
                }]
            });
        }
        tls
    }
}

impl Drop for TempEchFiles {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn spawn_echo_target() -> (Target, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if stream.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (
        Target {
            host: addr.ip().to_string(),
            port: addr.port(),
        },
        task,
    )
}

fn spawn_relay(mut rx: mpsc::Receiver<inbound::Accepted>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(mut accepted) = rx.recv().await {
            tokio::spawn(async move {
                let target = accepted.request.target.clone();
                let Ok(mut upstream) =
                    tokio::net::TcpStream::connect((target.host.as_str(), target.port)).await
                else {
                    let _ = accepted
                        .request
                        .responder
                        .respond(&mut *accepted.stream, inbound::Outcome::Failed)
                        .await;
                    return;
                };
                if accepted
                    .request
                    .responder
                    .respond(&mut *accepted.stream, inbound::Outcome::Connected)
                    .await
                    .is_err()
                {
                    return;
                }
                if let inbound::Kind::Tcp { initial_upload, .. } = &accepted.request.kind
                    && !initial_upload.is_empty()
                    && upstream.write_all(initial_upload).await.is_err()
                {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut *accepted.stream, &mut upstream).await;
            });
        }
    })
}

async fn start_inbound(
    inbound_json: serde_json::Value,
) -> (SocketAddr, tokio::task::JoinHandle<()>, tokio::task::JoinHandle<()>) {
    let config: InboundConfig = serde_json::from_value(inbound_json).unwrap();
    let listener = server::protocol_listener::bind(&config, Default::default(), None, None)
        .await
        .unwrap_or_else(|e| panic!("bind inbound '{}' failed: {e}", config.name));
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::channel(32);
    let relay = spawn_relay(rx);
    let serve = tokio::spawn(async move {
        let _ = listener.serve(tx).await;
    });
    (addr, serve, relay)
}

async fn verify_proxy_echo(proxy_json: serde_json::Value, echo: &Target, label: &str) {
    let cfg: ProxyConfig = serde_json::from_value(serde_json::json!({
        "proxies": [proxy_json]
    }))
    .unwrap();
    cfg.validate()
        .unwrap_or_else(|e| panic!("{label}: validate failed: {e}"));
    let outbounds = cfg
        .outbounds()
        .unwrap_or_else(|e| panic!("{label}: outbounds failed: {e}"));
    let mut stream = tokio::time::timeout(
        Duration::from_secs(6),
        outbounds[0].connect_tcp(echo, Exit::default()),
    )
    .await
    .unwrap_or_else(|_| panic!("{label}: connect timed out"))
    .unwrap_or_else(|e| panic!("{label}: connect failed: {e}"));

    let payload = format!("ech-e2e-{label}");
    stream.write_all(payload.as_bytes()).await.unwrap();
    let mut reply = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut reply))
        .await
        .unwrap_or_else(|_| panic!("{label}: read timed out"))
        .unwrap_or_else(|e| panic!("{label}: read failed: {e}"));
    assert_eq!(reply, payload.as_bytes(), "{label}");
    let _ = stream.shutdown().await;
}

#[tokio::test]
async fn diagnostic_compares_plain_and_ech_handshakes_after_key_rotation() {
    let files = TempEchFiles::new("diagnostic");
    let (addr, serve, relay) = start_inbound(serde_json::json!({
        "name": "http-ech-probe",
        "type": "http",
        "listen": "127.0.0.1:0",
        "users": [{"uuid": TEST_UUID, "password": TEST_PASS}],
        "tls": files.tls_json(true, false),
    }))
    .await;
    let report = engine::ech_check::run(
        INNER_NAME, Exit::default(), Some((addr, &files.stale_list)),
    )
    .await
    .unwrap();
    serve.abort();
    relay.abort();
    assert_eq!(report.endpoint, Some(addr));
    assert!(report.baseline.as_ref().is_some_and(|outcome| outcome.is_success()), "{report:?}");
    assert!(report.ech.is_success(), "{report:?}");
}

#[tokio::test]
async fn regular_tls_protocols_and_https_proxy_support_ech_with_retry() {
    let files = TempEchFiles::new("tls-http");
    let (echo, echo_task) = spawn_echo_target().await;

    // 1. HTTPS Forward Proxy (H1, H2, H3)
    {
        let (addr, serve, relay) = start_inbound(serde_json::json!({
            "name": "http-ech",
            "type": "http",
            "listen": "127.0.0.1:0",
            "users": [{"uuid": TEST_UUID, "password": TEST_PASS}],
            "tls": files.tls_json(true, false),
        }))
        .await;
        for carrier in ["h1", "h2", "h3"] {
            for (tag, ech) in [
                ("active", &files.active_list),
                ("stale-retry", &files.stale_list),
            ] {
                verify_proxy_echo(
                    serde_json::json!({
                        "name": format!("http-{carrier}-{tag}"),
                        "type": "http",
                        "protocol": {
                            "type": carrier,
                            "tls": {
                                "sni": INNER_NAME,
                                "ech": {"type": "config-list", "enabled": true, "configList": ech},
                            },
                        },
                        "server": addr.ip().to_string(),
                        "port": addr.port(),
                        "username": TEST_UUID,
                        "password": TEST_PASS,
                    }),
                    &echo,
                    &format!("http-{carrier}-{tag}"),
                )
                .await;
            }
        }
        serve.abort();
        relay.abort();
    }

    // 2. VLESS (TCP + TLS, non-Vision)
    {
        let (addr, serve, relay) = start_inbound(serde_json::json!({
            "name": "vless-ech",
            "type": "vless",
            "listen": "127.0.0.1:0",
            "users": [{"uuid": TEST_UUID}],
            "tls": files.tls_json(true, false),
        }))
        .await;
        for (tag, ech) in [
            ("active", &files.active_list),
            ("stale-retry", &files.stale_list),
        ] {
            verify_proxy_echo(
                serde_json::json!({
                    "name": format!("vless-{tag}"),
                    "type": "vless",
                    "server": addr.ip().to_string(),
                    "port": addr.port(),
                    "uuid": TEST_UUID,
                    "tls": {
                        "sni": INNER_NAME,
                        "ech": {"type": "config-list", "configList": ech},
                    },
                }),
                &echo,
                &format!("vless-{tag}"),
            )
            .await;
        }
        serve.abort();
        relay.abort();
    }

    // 3. Trojan (TCP + TLS)
    {
        let (addr, serve, relay) = start_inbound(serde_json::json!({
            "name": "trojan-ech",
            "type": "trojan",
            "listen": "127.0.0.1:0",
            "users": [{"password": TEST_PASS}],
            "tls": files.tls_json(true, false),
        }))
        .await;
        for (tag, ech) in [
            ("active", &files.active_list),
            ("stale-retry", &files.stale_list),
        ] {
            verify_proxy_echo(
                serde_json::json!({
                    "name": format!("trojan-{tag}"),
                    "type": "trojan",
                    "server": addr.ip().to_string(),
                    "port": addr.port(),
                    "password": TEST_PASS,
                    "tls": {
                        "sni": INNER_NAME,
                        "ech": {"type": "config-list", "enabled": true, "configList": ech},
                    },
                }),
                &echo,
                &format!("trojan-{tag}"),
            )
            .await;
        }
        serve.abort();
        relay.abort();
    }

    // 4. AnyTLS
    {
        let (addr, serve, relay) = start_inbound(serde_json::json!({
            "name": "anytls-ech",
            "type": "anytls",
            "listen": "127.0.0.1:0",
            "users": [{"password": TEST_PASS}],
            "tls": files.tls_json(true, false),
        }))
        .await;
        for (tag, ech) in [
            ("active", &files.active_list),
            ("stale-retry", &files.stale_list),
        ] {
            verify_proxy_echo(
                serde_json::json!({
                    "name": format!("anytls-{tag}"),
                    "type": "anytls",
                    "server": addr.ip().to_string(),
                    "port": addr.port(),
                    "password": TEST_PASS,
                    "tls": {
                        "sni": INNER_NAME,
                        "ech": {"type": "config-list", "enabled": true, "configList": ech},
                    },
                }),
                &echo,
                &format!("anytls-{tag}"),
            )
            .await;
        }
        serve.abort();
        relay.abort();
    }

    // 5. QUIC protocols (TUIC, Hysteria2)
    for (kind, user, proxy_extra) in [
        (
            "tuic",
            serde_json::json!({"uuid": TEST_UUID, "password": TEST_PASS}),
            serde_json::json!({"uuid": TEST_UUID, "password": TEST_PASS}),
        ),
        (
            "hysteria2",
            serde_json::json!({"password": TEST_PASS}),
            serde_json::json!({"password": TEST_PASS}),
        ),
    ] {
        let (addr, serve, relay) = start_inbound(serde_json::json!({
            "name": format!("{kind}-ech"),
            "type": kind,
            "listen": "127.0.0.1:0",
            "users": [user],
            "tls": files.tls_json(true, false),
        }))
        .await;
        let mut proxy = serde_json::json!({
            "name": format!("{kind}-stale-retry"),
            "type": kind,
            "server": addr.ip().to_string(),
            "port": addr.port(),
            "tls": {
                "sni": INNER_NAME,
                "ech": {"type": "config-list", "configList": &files.stale_list},
            },
        });
        for (k, v) in proxy_extra.as_object().unwrap() {
            proxy[k] = v.clone();
        }
        verify_proxy_echo(proxy, &echo, &format!("{kind}-stale-retry")).await;
        serve.abort();
        relay.abort();
    }

    echo_task.abort();
}

#[tokio::test]
async fn vless_vision_and_quic_zero_rtt_compatibility() {
    let files = TempEchFiles::new("compat");
    let (echo, echo_task) = spawn_echo_target().await;

    // 1. VLESS Vision WITHOUT ECH continues to work end-to-end.
    {
        let (addr, serve, relay) = start_inbound(serde_json::json!({
            "name": "vless-vision",
            "type": "vless",
            "listen": "127.0.0.1:0",
            "users": [{"uuid": TEST_UUID, "flow": "xtls-rprx-vision"}],
            "tls": files.tls_json(false, false),
        }))
        .await;
        verify_proxy_echo(
            serde_json::json!({
                "name": "vision-ok",
                "type": "vless",
                "flow": "xtls-rprx-vision",
                "server": addr.ip().to_string(),
                "port": addr.port(),
                "uuid": TEST_UUID,
                "tls": {
                    "sni": INNER_NAME,
                    "skipCertVerify": true,
                },
            }),
            &echo,
            "vless-vision-plain",
        )
        .await;
        serve.abort();
        relay.abort();
    }

    // 2. VLESS Vision WITH ECH is rejected at server bind AND client build.
    {
        let inbound: InboundConfig = serde_json::from_value(serde_json::json!({
            "name": "vision-ech",
            "type": "vless",
            "listen": "127.0.0.1:0",
            "users": [{"uuid": TEST_UUID, "flow": "xtls-rprx-vision"}],
            "tls": files.tls_json(true, false),
        }))
        .unwrap();
        let err = server::protocol_listener::bind(&inbound, Default::default(), None, None)
            .await
            .err()
            .expect("VLESS Vision inbound with ECH must fail");
        assert!(err.contains("Vision"), "unexpected error: {err}");

        let cfg: ProxyConfig = serde_json::from_value(serde_json::json!({
            "proxies": [{
                "name": "vision-ech",
                "type": "vless",
                "flow": "xtls-rprx-vision",
                "server": "127.0.0.1",
                "port": 443,
                "uuid": TEST_UUID,
                "tls": {
                    "sni": INNER_NAME,
                    "ech": {"type": "config-list", "configList": &files.active_list},
                },
            }]
        }))
        .unwrap();
        assert!(cfg.outbounds().err().unwrap().contains("Vision"));
    }

    // 3. QUIC 0-RTT (TUIC) WITHOUT ECH continues to work end-to-end, while WITH ECH is rejected on both sides.
    {
        let (addr, serve, relay) = start_inbound(serde_json::json!({
            "name": "tuic-0rtt",
            "type": "tuic",
            "listen": "127.0.0.1:0",
            "users": [{"uuid": TEST_UUID, "password": TEST_PASS}],
            "tls": files.tls_json(false, true),
        }))
        .await;
        verify_proxy_echo(
            serde_json::json!({
                "name": "tuic-0rtt-ok",
                "type": "tuic",
                "zeroRtt": true,
                "server": addr.ip().to_string(),
                "port": addr.port(),
                "uuid": TEST_UUID,
                "password": TEST_PASS,
                "tls": {
                    "sni": INNER_NAME,
                    "skipCertVerify": true,
                },
            }),
            &echo,
            "tuic-0rtt-plain",
        )
        .await;
        serve.abort();
        relay.abort();

        let inbound: InboundConfig = serde_json::from_value(serde_json::json!({
            "name": "tuic-0rtt-ech",
            "type": "tuic",
            "listen": "127.0.0.1:0",
            "users": [{"uuid": TEST_UUID, "password": TEST_PASS}],
            "tls": files.tls_json(true, true),
        }))
        .unwrap();
        let err = server::protocol_listener::bind(&inbound, Default::default(), None, None)
            .await
            .err()
            .expect("QUIC 0-RTT inbound with ECH must fail");
        assert!(err.contains("0-RTT"), "unexpected error: {err}");

        let cfg: ProxyConfig = serde_json::from_value(serde_json::json!({
            "proxies": [{
                "name": "tuic-0rtt-ech",
                "type": "tuic",
                "zeroRtt": true,
                "server": "127.0.0.1",
                "port": 443,
                "uuid": TEST_UUID,
                "password": TEST_PASS,
                "tls": {
                    "sni": INNER_NAME,
                    "ech": {"type": "config-list", "configList": &files.active_list},
                },
            }]
        }))
        .unwrap();
        assert!(cfg.outbounds().err().unwrap().contains("0-RTT"));
    }

    echo_task.abort();
}

async fn try_proxy_echo(proxy: serde_json::Value, echo: &Target) -> Result<(), String> {
    let cfg: ProxyConfig = serde_json::from_value(serde_json::json!({
        "proxies": [proxy],
    }))
    .map_err(|e| e.to_string())?;
    cfg.validate()?;
    let outbounds = cfg.outbounds()?;
    let outbound = outbounds[0].clone();
    let mut stream = tokio::time::timeout(Duration::from_secs(5), outbound.connect_tcp(echo, Exit::default()))
        .await
        .map_err(|_| "connect timeout".to_string())?
        .map_err(|e| e.to_string())?;
    stream
        .write_all(b"verify-name-ok")
        .await
        .map_err(|e| e.to_string())?;
    stream.flush().await.map_err(|e| e.to_string())?;
    let mut reply = [0u8; 14];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut reply))
        .await
        .map_err(|_| "read timeout".to_string())?
        .map_err(|e| e.to_string())?;
    if &reply != b"verify-name-ok" {
        return Err("unexpected echo payload".into());
    }
    Ok(())
}

#[tokio::test]
async fn tls_verify_name_and_disabled_ech_across_stacks() {
    let files = TempEchFiles::new("verify-name");
    let (echo, echo_task) = spawn_echo_target().await;
    let fake_sni = "sni-only.protocols.test";
    let wrong_verify = "wrong.protocols.test";

    // 1. TCP TLS (Rustls + BoringSSL fingerprint): SNI != cert SAN, tlsVerifyName controls cert check.
    {
        let (addr, serve, relay) = start_inbound(serde_json::json!({
            "name": "vless-verify",
            "type": "vless",
            "listen": "127.0.0.1:0",
            "users": [{"uuid": TEST_UUID}],
            "tls": files.tls_json(false, false),
        }))
        .await;
        for fp in [None, Some("chrome")] {
            let make = |verify_name: Option<&str>| {
                let mut node = serde_json::json!({
                    "name": "vless-vn",
                    "type": "vless",
                    "server": addr.ip().to_string(),
                    "port": addr.port(),
                    "uuid": TEST_UUID,
                    "tls": {"sni": fake_sni},
                });
                if let Some(fp) = fp {
                    node["tls"]["fingerprint"] = fp.into();
                }
                if let Some(vn) = verify_name {
                    node["tls"]["verifyName"] = vn.into();
                }
                node
            };
            assert!(
                try_proxy_echo(make(None), &echo).await.is_err(),
                "fp={fp:?}: omitted tlsVerifyName must fail when SNI != cert SAN"
            );
            try_proxy_echo(make(Some(INNER_NAME)), &echo)
                .await
                .unwrap_or_else(|e| panic!("fp={fp:?}: matching tlsVerifyName must succeed: {e}"));
            assert!(
                try_proxy_echo(make(Some(wrong_verify)), &echo).await.is_err(),
                "fp={fp:?}: mismatched tlsVerifyName must fail"
            );
        }
        serve.abort();
        relay.abort();
    }

    // 2. QUIC (Rustls + BoringSSL fingerprint): SNI != cert SAN, tlsVerifyName controls cert check.
    {
        let (addr, serve, relay) = start_inbound(serde_json::json!({
            "name": "tuic-verify",
            "type": "tuic",
            "listen": "127.0.0.1:0",
            "users": [{"uuid": TEST_UUID, "password": TEST_PASS}],
            "tls": files.tls_json(false, false),
        }))
        .await;
        for fp in [None, Some("chrome")] {
            let make = |verify_name: Option<&str>| {
                let mut node = serde_json::json!({
                    "name": "tuic-vn",
                    "type": "tuic",
                    "server": addr.ip().to_string(),
                    "port": addr.port(),
                    "uuid": TEST_UUID,
                    "password": TEST_PASS,
                    "tls": {"sni": fake_sni},
                });
                if let Some(fp) = fp {
                    node["tls"]["fingerprint"] = fp.into();
                }
                if let Some(vn) = verify_name {
                    node["tls"]["verifyName"] = vn.into();
                }
                node
            };
            assert!(
                try_proxy_echo(make(None), &echo).await.is_err(),
                "quic fp={fp:?}: omitted tlsVerifyName must fail when SNI != cert SAN"
            );
            try_proxy_echo(make(Some(INNER_NAME)), &echo)
                .await
                .unwrap_or_else(|e| panic!("quic fp={fp:?}: matching tlsVerifyName must succeed: {e}"));
            assert!(
                try_proxy_echo(make(Some(wrong_verify)), &echo).await.is_err(),
                "quic fp={fp:?}: mismatched tlsVerifyName must fail"
            );
        }
        serve.abort();
        relay.abort();
    }

    // 3. ECH TCP TLS (Trojan) + ECH QUIC (Cage Cable H3) with tlsVerifyName.
    {
        let (addr, serve, relay) = start_inbound(serde_json::json!({
            "name": "trojan-ech-verify",
            "type": "trojan",
            "listen": "127.0.0.1:0",
            "users": [{"password": TEST_PASS}],
            "tls": files.tls_json(true, false),
        }))
        .await;
        try_proxy_echo(
            serde_json::json!({
                "name": "trojan-ech-ok",
                "type": "trojan",
                "server": addr.ip().to_string(),
                "port": addr.port(),
                "password": TEST_PASS,
                "tls": {
                    "sni": INNER_NAME,
                    "verifyName": INNER_NAME,
                    "ech": {"type": "config-list", "enabled": true, "configList": &files.stale_list},
                },
            }),
            &echo,
        )
        .await
        .expect("ECH TCP TLS with matching tlsVerifyName must succeed");
        assert!(
            try_proxy_echo(
                serde_json::json!({
                    "name": "trojan-ech-bad",
                    "type": "trojan",
                    "server": addr.ip().to_string(),
                    "port": addr.port(),
                    "password": TEST_PASS,
                    "tls": {
                        "sni": INNER_NAME,
                        "verifyName": wrong_verify,
                        "ech": {"type": "config-list", "enabled": true, "configList": &files.stale_list},
                    },
                }),
                &echo,
            )
            .await
            .is_err(),
            "ECH TCP TLS with mismatched tlsVerifyName must fail"
        );
        serve.abort();
        relay.abort();
    }
    {
        let psk = "42".repeat(32);
        let (addr, serve, relay) = start_inbound(serde_json::json!({
            "name": "cable-ech-verify",
            "type": "cage-cable",
            "listen": "127.0.0.1:0",
            "access": "direct",
            "serviceId": INNER_NAME,
            "users": [{"uuid": TEST_UUID, "psk": &psk}],
            "tls": files.tls_json(true, false),
        }))
        .await;
        try_proxy_echo(
            serde_json::json!({
                "name": "cable-h3-ok",
                "type": "cage-cable",
                "carrier": "h3",
                "server": addr.ip().to_string(),
                "port": addr.port(),
                "uuid": TEST_UUID,
                "psk": &psk,
                "serviceId": INNER_NAME,
                "tls": {
                    "sni": INNER_NAME,
                    "verifyName": INNER_NAME,
                    "ech": {"type": "config-list", "configList": &files.stale_list},
                },
            }),
            &echo,
        )
        .await
        .expect("Cable H3 ECH with matching tlsVerifyName must succeed");
        assert!(
            try_proxy_echo(
                serde_json::json!({
                    "name": "cable-h3-bad",
                    "type": "cage-cable",
                    "carrier": "h3",
                    "server": addr.ip().to_string(),
                    "port": addr.port(),
                    "uuid": TEST_UUID,
                    "psk": &psk,
                    "serviceId": INNER_NAME,
                    "tls": {
                        "sni": INNER_NAME,
                        "verifyName": wrong_verify,
                        "ech": {"type": "config-list", "configList": &files.stale_list},
                    },
                }),
                &echo,
            )
            .await
            .is_err(),
            "Cable H3 ECH with mismatched tlsVerifyName must fail"
        );
        serve.abort();
        relay.abort();
    }

    // 4. Disabled ech (enabled: false) on both server and client falls back to regular TLS (allows 0-RTT).
    {
        let mut tls = files.tls_json(true, true);
        tls["ech"]["enabled"] = serde_json::json!(false);
        let (addr, serve, relay) = start_inbound(serde_json::json!({
            "name": "tuic-ech-disabled",
            "type": "tuic",
            "listen": "127.0.0.1:0",
            "users": [{"uuid": TEST_UUID, "password": TEST_PASS}],
            "tls": tls,
        }))
        .await;
        try_proxy_echo(
            serde_json::json!({
                "name": "tuic-ech-off",
                "type": "tuic",
                "zeroRtt": true,
                "server": addr.ip().to_string(),
                "port": addr.port(),
                "uuid": TEST_UUID,
                "password": TEST_PASS,
                "tls": {
                    "sni": fake_sni,
                    "verifyName": INNER_NAME,
                    "ech": {"type": "config-list", "enabled": false, "configList": &files.active_list},
                },
            }),
            &echo,
        )
        .await
        .expect("disabled ECH on both sides must connect over standard TLS with 0-RTT and tlsVerifyName");
        serve.abort();
        relay.abort();
    }

    echo_task.abort();
}

#[tokio::test]
async fn cage_wire_supports_ech_and_retries_stale_configs() {
    let files = TempEchFiles::new("wire");
    let (echo, echo_task) = spawn_echo_target().await;
    let psk = "9c".repeat(32);
    let (addr, serve, relay) = start_inbound(serde_json::json!({
        "name": "wire-ech",
        "type": "cage-wire",
        "listen": "127.0.0.1:0",
        "serviceId": INNER_NAME,
        "users": [{"uuid": TEST_UUID, "psk": psk}],
        "tls": files.tls_json(true, false),
    })).await;

    for (tag, ech) in [("active", &files.active_list), ("stale-retry", &files.stale_list)] {
        let label = format!("wire-{tag}");
        verify_proxy_echo(
            serde_json::json!({
                "name": label,
                "type": "cage-wire",
                "server": addr.ip().to_string(),
                "port": addr.port(),
                "uuid": TEST_UUID,
                "psk": psk,
                "serviceId": INNER_NAME,
                "tls": {
                    "sni": INNER_NAME,
                    "fingerprint": "chrome",
                    "verifyName": INNER_NAME,
                    "ech": {"type": "config-list", "configList": ech},
                },
                "prewarm": {"enabled": false}
            }),
            &echo,
            &label,
        ).await;
    }

    serve.abort();
    relay.abort();
    echo_task.abort();
}
