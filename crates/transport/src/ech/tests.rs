use super::*;
use btls::{hpke::HpkeKey, ssl::SslMethod, x509::X509};
use foreign_types::ForeignType;
use std::{io, pin::Pin};
use std::{
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub(crate) const INNER: &str = "cable.example.test";
const PUBLIC: &str = "public.example.test";
pub(crate) const EXPORTER: &str = "EXPORTER-cage-cable-v1";
const TEST_PEER: std::net::SocketAddr =
    std::net::SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 443);

pub(crate) struct Fixture {
    pub(crate) root: X509,
    public_der: Vec<u8>,
    inner_der: Vec<u8>,
    pub(crate) server: ServerConfig,
    pub(crate) stale_client: ClientConfig,
    active_client: ClientConfig,
}

impl Fixture {
    pub(crate) fn new() -> Self {
        let mut ca_params = rcgen::CertificateParams::new(Vec::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Cage ECH test root");
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let issuer = rcgen::Issuer::new(ca_params, ca_key);
        let pem_for = |name: &str| {
            let key = rcgen::KeyPair::generate().unwrap();
            let cert = rcgen::CertificateParams::new(vec![name.into()])
                .unwrap()
                .signed_by(&key, &issuer)
                .unwrap();
            (cert.pem(), key.serialize_pem())
        };
        let old_key = [0x6a; 32];
        let new_key = [0x51; 32];
        let old_config = wire_config(1, &old_key);
        let new_config = wire_config(2, &new_key);
        let (public, public_key) = pem_for(PUBLIC);
        let (certificate, private_key) = pem_for(INNER);
        let resolver = Arc::new(
            tls::DynamicCertResolver::from_pem(certificate.as_bytes(), private_key.as_bytes())
                .unwrap(),
        );
        let server = ServerConfig::new(
            &[ServerKey {
                config: &new_config,
                private_key: &new_key,
                retry: true,
            }],
            Certificate::from_pem(public.as_bytes(), public_key.as_bytes()).unwrap(),
            ServerCertificate::Dynamic(resolver),
        )
        .unwrap();
        Self {
            root: X509::from_der(ca.der()).unwrap(),
            inner_der: X509::from_pem(certificate.as_bytes()).unwrap().to_der().unwrap(),
            public_der: X509::from_pem(public.as_bytes()).unwrap().to_der().unwrap(),
            server,
            stale_client: ClientConfig::from_base64(&config_list(&old_config), INNER).unwrap(),
            active_client: ClientConfig::from_base64(&config_list(&new_config), INNER).unwrap(),
        }
    }
}

fn wire_config(id: u8, secret: &[u8; 32]) -> Vec<u8> {
    let hpke = HpkeKey::dhkem_p256_sha256(secret).unwrap();
    let mut data = std::ptr::null_mut();
    let mut len = 0;
    let name = std::ffi::CString::new(PUBLIC).unwrap();
    // BoringSSL allocates a serialized ECHConfig for the private fixture key.
    unsafe {
        assert_eq!(
            ffi::SSL_marshal_ech_config(
                &mut data,
                &mut len,
                id,
                hpke.as_ptr(),
                name.as_ptr(),
                INNER.len(),
            ),
            1
        );
        let config = std::slice::from_raw_parts(data, len).to_vec();
        ffi::OPENSSL_free(data.cast());
        config
    }
}

fn config_list(config: &[u8]) -> String {
    let mut list = (config.len() as u16).to_be_bytes().to_vec();
    list.extend_from_slice(config);
    STANDARD.encode(list)
}

pub(crate) fn assert_default_outer_hello(wire: &[u8]) {
    assert!(
        wire.windows(PUBLIC.len())
            .any(|window| window == PUBLIC.as_bytes())
    );
    assert!(
        !wire
            .windows(INNER.len())
            .any(|window| window == INNER.as_bytes())
    );
    use tokio_rustls::rustls::{NamedGroup, server::Acceptor};
    // QUIC carries handshake messages directly; prepend a TLS record header so one parser checks both transports.
    let mut record = Vec::new();
    if wire[0] == 1 {
        record.extend_from_slice(&[22, 3, 3]);
        record.extend_from_slice(&u16::try_from(wire.len()).unwrap().to_be_bytes());
        record.extend_from_slice(wire);
    }
    let mut input = if record.is_empty() { wire } else { &record };
    let mut acceptor = Acceptor::default();
    acceptor.read_tls(&mut input).unwrap();
    let accepted = acceptor.accept().unwrap().unwrap();
    let groups = accepted.client_hello().named_groups().unwrap();
    assert!(groups.contains(&NamedGroup::secp384r1));
    assert!(!groups.contains(&NamedGroup::secp256r1));
}

#[test]
fn unusable_ech_config_is_rejected_before_tls() {
    let mut config = wire_config(1, &[0x33; 32]);
    assert!(ClientConfig::from_base64(&config_list(&config), PUBLIC).is_err());
    // BoringSSL accepts this list syntactically, but would send a clear ClientHello.
    config[0..2].copy_from_slice(&0xffffu16.to_be_bytes());
    assert!(ClientConfig::from_base64(&config_list(&config), INNER).is_err());
}

struct Capture {
    stream: tokio::io::DuplexStream,
    wire: Arc<Mutex<Vec<u8>>>,
}

impl AsyncRead for Capture {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Capture {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write(cx, buf);
        if let Poll::Ready(Ok(written)) = result {
            self.wire.lock().unwrap().extend_from_slice(&buf[..written]);
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

async fn tcp_handshake(
    server: &TcpAcceptor,
    client: &crate::TlsClient,
    attempt: &Attempt,
) -> (
    Result<crate::TlsConnection, outbound::Error>,
    io::Result<crate::TlsConnection>,
) {
    let (client_io, server_io) = tokio::io::duplex(16 * 1024);
    let wire = Arc::new(Mutex::new(Vec::new()));
    let client_io = Capture {
        stream: client_io,
        wire: wire.clone(),
    };
    let result = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(
            client.connect_ech(
                INNER,
                Box::new(client_io),
                Some(EXPORTER.as_bytes()),
                attempt
            ),
            server.accept(Box::new(server_io), Some(EXPORTER)),
        )
    })
    .await
    .unwrap();
    assert_default_outer_hello(&wire.lock().unwrap());
    result
}

#[tokio::test]
async fn h2_and_wss_ech_retry_and_exporter() {
    let fixture = Fixture::new();
    let server = TcpAcceptor::new(&fixture.server, &[b"h2".to_vec(), b"http/1.1".to_vec()]).unwrap();
    let mut bindings = Vec::new();
    for (alpn, mut peer) in [
        (b"h2".as_slice(), TEST_PEER),
        (b"http/1.1".as_slice(), TEST_PEER),
    ] {
        peer.set_port(peer.port() + bindings.len() as u16);
        let options = crate::Tls {
            alpn: vec![alpn.to_vec()],
            ..Default::default()
        };
        let client = crate::TlsClient {
            connector: crate::Connector::Profile(
                crate::fingerprint::Connector::with_test_root(&options, &fixture.root),
            ),
            verify_name: None,
            ech: None,
            node_resolver: None,
        };
        let old = fixture.stale_client.attempt(Some(peer));
        let (rejected, server_result) = tcp_handshake(&server, &client, &old).await;
        let error = rejected.err().expect("expired ECH configuration must fail");
        let retry = old.retry().unwrap_or_else(|| {
            panic!(
                "verified ECH retry configuration: {error}; server: {:?}",
                server_result.err()
            )
        });
        let (client, server) = tcp_handshake(&server, &client, &retry).await;
        let client = client.unwrap();
        let server = server.unwrap();
        assert!(client.ech_accepted);
        assert!(server.ech_accepted);
        assert_eq!(client.server_name.as_deref(), Some(INNER));
        assert_eq!(server.server_name.as_deref(), Some(INNER));
        assert_eq!(client.alpn.as_deref(), Some(alpn));
        assert_eq!(server.alpn, client.alpn);
        let binding = client.binding.unwrap();
        assert_eq!(server.binding, Some(binding));
        fixture.stale_client.remember(&old, &retry);
        assert!(Arc::ptr_eq(
            &fixture.stale_client.attempt(Some(peer)).list,
            &retry.list
        ));
        bindings.push(binding);
    }
    assert_ne!(bindings[0], bindings[1]);
}

#[tokio::test]
async fn untrusted_public_certificate_cannot_replace_ech_configuration() {
    let fixture = Fixture::new();
    let server = TcpAcceptor::new(&fixture.server, &[b"h2".to_vec(), b"http/1.1".to_vec()]).unwrap();
    let options = crate::Tls {
        alpn: vec![b"h2".to_vec()],
        ..Default::default()
    };
    let client = crate::TlsClient::with_ech(&options).unwrap();
    let old = fixture.stale_client.attempt(Some(TEST_PEER));
    let (rejected, _) = tcp_handshake(&server, &client, &old).await;
    assert!(rejected.is_err());
    assert!(old.retry().is_none());
}

#[tokio::test]
async fn handshake_policy_selects_peer_certificate_and_alpn() {
    let mut fixture = Fixture::new();
    let mut connector = btls::ssl::SslConnector::builder(SslMethod::tls()).unwrap();
    let mut trust = btls::x509::store::X509StoreBuilder::new().unwrap();
    trust.add_cert(fixture.root).unwrap();
    connector.set_cert_store(trust.build());
    let connector = connector.build();
    let expected = fixture.public_der;
    let private = (INNER.into(), true);
    let wildcard = ("*.example.test".into(), true);
    for (rules, name, use_ech, inner) in [
        (vec![], "unassigned.example.test", false, false),
        (vec![], "unassigned.example.test", true, false),
        (vec![], INNER, false, true),
        (vec![private.clone(), ("*.example.test".into(), false)], INNER, false, false),
        (vec![private.clone()], PUBLIC, false, false),
        (vec![private], INNER, true, true),
        (vec![wildcard.clone()], INNER, false, false),
        (vec![(INNER.into(), false), wildcard], INNER, false, true),
    ] {
        fixture.server.set_ingress_policy(rules, Some(vec![b"h2".to_vec()]));
        let server = crate::server::TlsAcceptor::from_ech_with_alpn_by_sni(
            &fixture.server, &[b"h2".to_vec()], &[(INNER.into(), vec![b"http/1.1".to_vec()])], false
        ).unwrap();
        let mut config = connector.configure().unwrap();
        // Observe which certificate the endpoint presents for the unknown name.
        config.set_verify_hostname(false);
        let mut ssl = config.into_ssl(name).unwrap();
        ssl.set_alpn_protos(b"\x02h2\x08http/1.1").unwrap();
        if use_ech {
            fixture
                .active_client
                .attempt(Some(TEST_PEER))
                .apply(&mut ssl, name)
                .unwrap();
        }
        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let mut client = tokio_btls::SslStream::new(ssl, client_io).unwrap();
        let (connected, accepted) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(
                Pin::new(&mut client).connect(),
                server.accept(Box::new(server_io))
            )
        })
        .await
        .unwrap();
        connected.unwrap();
        assert!(accepted.is_ok());
        assert_eq!(client.ssl().ech_accepted(), use_ech);
        assert_eq!(
            client.ssl().peer_certificate().unwrap().to_der().unwrap(),
            if inner {
                fixture.inner_der.clone()
            } else { expected.clone() }
        );
        let alpn: &[u8] = if inner { b"http/1.1" } else { b"h2" };
        assert_eq!(client.ssl().selected_alpn_protocol(), Some(alpn));
    }
}

#[tokio::test]
async fn server_tls_acceptor_exposes_ech_status_sni_dynamic_alpn_and_exporter() {
    let fixture = Fixture::new();
    let custom_alpn = vec![b"tuic".to_vec(), b"h2".to_vec()];
    let acceptor = crate::server::TlsAcceptor::from_ech(&fixture.server, &custom_alpn).unwrap();
    assert!(acceptor.is_ech());
    assert!(!acceptor.supports_vision());

    let options = crate::Tls {
        alpn: vec![b"tuic".to_vec()],
        ..Default::default()
    };
    let client = crate::TlsClient {
        connector: crate::Connector::Profile(
            crate::fingerprint::Connector::with_test_root(&options, &fixture.root),
        ),
        verify_name: None,
        ech: None,
        node_resolver: None,
    };
    let attempt = fixture.active_client.attempt(Some(TEST_PEER));
    let (client_io, server_io) = tokio::io::duplex(16 * 1024);
    let (client_res, server_res) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(
            client.connect_ech(
                INNER,
                Box::new(client_io),
                Some(EXPORTER.as_bytes()),
                &attempt
            ),
            acceptor.accept(Box::new(server_io)),
        )
    })
    .await
    .unwrap();
    let client_conn = client_res.unwrap();
    let server_session = server_res.unwrap();
    assert!(client_conn.ech_accepted);
    assert!(server_session.ech_accepted());
    assert!(server_session.is_tls13());
    assert_eq!(server_session.server_name(), Some(INNER));
    assert_eq!(server_session.alpn(), Some(b"tuic".as_slice()));
    let binding = server_session
        .export_tls13_binding(EXPORTER.as_bytes())
        .unwrap()
        .unwrap();
    assert_eq!(Some(binding), client_conn.binding);

    // Empty ALPN on TCP (e.g. VLESS / Trojan without explicit ALPN) succeeds cleanly.
    let no_alpn_acceptor = crate::server::TlsAcceptor::from_ech(&fixture.server, &[]).unwrap();
    let no_alpn_client = crate::TlsClient {
        connector: crate::Connector::Profile(crate::fingerprint::Connector::with_test_root(
            &crate::Tls::default(),
            &fixture.root,
        )),
        verify_name: None,
        ech: None,
        node_resolver: None,
    };
    let (c_io, s_io) = tokio::io::duplex(16 * 1024);
    let (c_res, s_res) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(
            no_alpn_client.connect_ech(INNER, Box::new(c_io), None, &attempt),
            no_alpn_acceptor.accept(Box::new(s_io)),
        )
    })
    .await
    .unwrap();
    assert!(c_res.unwrap().ech_accepted);
    let s_session = s_res.unwrap();
    assert!(s_session.ech_accepted());
    assert_eq!(s_session.alpn(), None);
    assert_eq!(s_session.server_name(), Some(INNER));
}

#[tokio::test]
async fn verify_name_decouples_certificate_check_from_handshake_sni_with_ech_retry() {
    let fixture = Fixture::new();
    let acceptor =
        crate::server::TlsAcceptor::from_ech(&fixture.server, &[b"h2".to_vec()]).unwrap();
    let options = crate::Tls {
        alpn: vec![b"h2".to_vec()],
        ..Default::default()
    };

    // Inner cert only matches INNER ("cable.example.test").
    // With verify_name = "wrong.example.test", even valid ECH handshake must fail cert verification.
    let wrong_verify = crate::TlsClient {
        connector: crate::Connector::Profile(
            crate::fingerprint::Connector::with_test_root(&options, &fixture.root),
        ),
        verify_name: Some("wrong.example.test".into()),
        ech: None,
        node_resolver: None,
    };
    let attempt = fixture.active_client.attempt(Some(TEST_PEER));
    let (c_io, s_io) = tokio::io::duplex(16 * 1024);
    let (c_res, _) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(
            wrong_verify.connect_ech(INNER, Box::new(c_io), None, &attempt),
            acceptor.accept(Box::new(s_io)),
        )
    })
    .await
    .unwrap();
    assert!(c_res.is_err());

    // Conversely, when handshake SNI differs from cert SAN (server presents cert for INNER via
    // fallback or multi-domain), passing verify_name = INNER verifies against INNER while still
    // verifying PUBLIC on ECH retry!
    let custom_sni = "alias.example.test";
    let mut ca_params = rcgen::CertificateParams::new(Vec::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Cage ECH verify_name test root");
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issuer = rcgen::Issuer::new(ca_params, ca_key);
    let cert_for = |sans: Vec<String>| {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(sans)
            .unwrap()
            .signed_by(&key, &issuer)
            .unwrap();
        (cert.pem(), key.serialize_pem())
    };
    let old_key = [0x21; 32];
    let new_key = [0x32; 32];
    let old_cfg = wire_config(7, &old_key);
    let new_cfg = wire_config(8, &new_key);
    let (pub_pem, pub_key) = cert_for(vec![PUBLIC.into()]);
    // Inner cert has SAN = custom_sni (so server selects it for custom_sni) AND "verify.example.test".
    // Better yet: test a server cert with SAN = ["verify.example.test"] where we verify against
    // verify.example.test while sending SNI = custom_sni via public_certificate fallback:
    let (inner_pem, inner_key) = cert_for(vec![PUBLIC.into(), "verify.example.test".into()]);
    let server_cfg = ServerConfig::new(
        &[ServerKey {
            config: &new_cfg,
            private_key: &new_key,
            retry: true,
        }],
        Certificate::from_pem(inner_pem.as_bytes(), inner_key.as_bytes()).unwrap(),
        ServerCertificate::Static(
            Certificate::from_pem(pub_pem.as_bytes(), pub_key.as_bytes()).unwrap(),
        ),
    )
    .unwrap();
    let server = crate::server::TlsAcceptor::from_ech(&server_cfg, &[b"h2".to_vec()]).unwrap();
    let root = X509::from_der(ca.der()).unwrap();
    let stale = ClientConfig::from_base64(&config_list(&old_cfg), custom_sni).unwrap();
    let client = crate::TlsClient {
        connector: crate::Connector::Profile(
            crate::fingerprint::Connector::with_test_root(&options, &root),
        ),
        verify_name: Some("verify.example.test".into()),
        ech: None,
        node_resolver: None,
    };
    let old = stale.attempt(Some(TEST_PEER));
    let (c_io, s_io) = tokio::io::duplex(16 * 1024);
    let (rejected, _) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(
            client.connect_ech(custom_sni, Box::new(c_io), None, &old),
            server.accept(Box::new(s_io)),
        )
    })
    .await
    .unwrap();
    assert!(rejected.is_err());
    let retry = old.retry().expect("ECH retry must succeed with separate verify_name");
    let (c_io, s_io) = tokio::io::duplex(16 * 1024);
    let (c_ok, s_ok) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(
            client.connect_ech(custom_sni, Box::new(c_io), None, &retry),
            server.accept(Box::new(s_io)),
        )
    })
    .await
    .unwrap();
    let c_ok = c_ok.unwrap();
    let s_ok = s_ok.unwrap();
    assert!(c_ok.ech_accepted);
    assert!(s_ok.ech_accepted());
    assert_eq!(s_ok.server_name(), Some(custom_sni));
}

#[tokio::test]
async fn strict_eof_distinguishes_tls_half_close_from_transport_loss() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let fixture = Fixture::new();
    let server = TcpAcceptor::new(&fixture.server, &[b"http/1.1".to_vec()]).unwrap();
    let options = crate::Tls {
        alpn: vec![b"http/1.1".to_vec()],
        ..Default::default()
    };
    let connector = crate::TlsClient {
        connector: crate::Connector::Profile(crate::fingerprint::Connector::with_test_root(
            &options,
            &fixture.root,
        )),
        verify_name: None,
        ech: None,
        node_resolver: None,
    };
    for clean in [false, true] {
        let attempt = fixture.active_client.attempt(Some(TEST_PEER));
        let (client, server) = tcp_handshake(&server, &connector, &attempt).await;
        let mut client = crate::require_close_notify(client.unwrap().stream);
        let mut server = crate::require_close_notify(server.unwrap().stream);
        client.write_all(b"request").await.unwrap();
        client.flush().await.unwrap();
        let mut request = [0; 7];
        server.read_exact(&mut request).await.unwrap();
        assert_eq!(&request, b"request");
        if clean {
            client.shutdown().await.unwrap();
            assert_eq!(server.read(&mut [0]).await.unwrap(), 0);
            server.write_all(b"reply").await.unwrap();
            server.shutdown().await.unwrap();
            let mut reply = Vec::new();
            client.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"reply");
        } else {
            drop(client);
            assert_eq!(
                server.read(&mut [0]).await.unwrap_err().kind(),
                io::ErrorKind::UnexpectedEof
            );
        }
    }
}
