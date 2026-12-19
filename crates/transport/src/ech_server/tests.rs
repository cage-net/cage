use super::*;
use rustls::crypto::aws_lc_rs::hpke::*;
use rustls::crypto::hpke::{Hpke, HpkePrivateKey};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const INNER: &str = "inner.example.test";
const PUBLIC: &str = "public.example.test";
const LABEL: &[u8] = b"EXPORTER-cage-test";
const SUITES: [&dyn Hpke; 3] = [
    DH_KEM_X25519_HKDF_SHA256_AES_128,
    DH_KEM_X25519_HKDF_SHA256_AES_256,
    DH_KEM_X25519_HKDF_SHA256_CHACHA20_POLY1305,
];

fn list(bytes: &[u8]) -> Vec<u8> {
    let mut v = (bytes.len() as u16).to_be_bytes().to_vec();
    v.extend_from_slice(bytes);
    v
}

struct Key(Vec<u8>, HpkePrivateKey);
impl Key {
    fn new(id: u8) -> Self {
        let (pk, sk) = SUITES[0].generate_key_pair().unwrap();
        let mut body = vec![id, 0, 32];
        body.extend(list(&pk.0));
        body.extend(list(&[0, 1, 0, 1, 0, 1, 0, 2, 0, 1, 0, 3]));
        body.extend([32, PUBLIC.len() as u8]);
        body.extend(PUBLIC.as_bytes());
        body.extend([0, 0]);
        let mut payload = vec![0xfe, 0x0d];
        payload.extend(list(&body));
        Self(payload, sk)
    }

    fn entry(&self, retry: bool) -> ServerKey<'_> {
        ServerKey {
            config: &self.0,
            private_key: self.1.secret_bytes(),
            retry,
        }
    }
}

fn certificate(name: &str) -> Certificate {
    let cert = rcgen::generate_simple_self_signed(vec![name.into()]).unwrap();
    Certificate::from_pem(
        cert.cert.pem().as_bytes(),
        cert.signing_key.serialize_pem().as_bytes(),
    )
    .unwrap()
}

struct Fixture {
    public: Certificate,
    inner: Certificate,
    source: Arc<tls::DynamicCertResolver>,
}

impl Fixture {
    fn new() -> Self {
        let source = Arc::new(tls::DynamicCertResolver::new());
        let inner = certificate(INNER);
        source.update(inner.0.clone());
        Self {
            public: certificate(PUBLIC),
            inner,
            source,
        }
    }

    fn server(&self, keys: &[ServerKey<'_>]) -> Result<ServerConfig, String> {
        ServerConfig::new(
            keys,
            Certificate(self.public.0.clone()),
            ServerCertificate::Dynamic(self.source.clone()),
        )
    }

    fn client(
        &self,
        key: Option<&Key>,
        suite: &'static dyn Hpke,
        alpn: &[u8],
    ) -> Arc<rustls::ClientConfig> {
        let mut roots = rustls::RootCertStore::empty();
        for cert in [&self.public, &self.inner] {
            roots.add(cert.0.cert[0].clone()).unwrap();
        }
        let builder = rustls::ClientConfig::builder_with_provider(tls::default_crypto_provider());
        let builder = match key {
            Some(key) => {
                let ech = rustls::client::EchConfig::new(list(&key.0).into(), &[suite]).unwrap();
                builder.with_ech(ech.into()).unwrap()
            }
            None => builder.with_safe_default_protocol_versions().unwrap(),
        };
        let mut config = builder.with_root_certificates(roots).with_no_client_auth();
        config.alpn_protocols = vec![alpn.to_vec()];
        Arc::new(config)
    }
}

async fn exchange(
    acceptor: &TlsAcceptor,
    config: Arc<rustls::ClientConfig>,
    name: &str,
) -> std::io::Result<rustls::HandshakeKind> {
    let (c, s) = tokio::io::duplex(32 * 1024);
    let client = async {
        let mut stream = tokio_rustls::TlsConnector::from(config)
            .connect(tls::server_name(name).unwrap(), c)
            .await?;
        // Process tickets before reconnecting to test real resumption.
        assert_eq!(stream.read_u8().await?, 7);
        let conn = stream.get_ref().1;
        let binding = conn.export_keying_material([0; 32], LABEL, None).unwrap();
        Ok::<_, std::io::Error>((
            conn.handshake_kind().unwrap(),
            conn.ech_status(),
            conn.alpn_protocol().unwrap().to_vec(),
            binding,
        ))
    };
    let server = async {
        let mut session = acceptor.accept(Box::new(s)).await?;
        session.write_u8(7).await?;
        session.flush().await?;
        Ok::<_, std::io::Error>(session)
    };
    let (client, server) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(client, server)
    })
    .await
    .unwrap();
    let (kind, status, alpn, binding) = client?;
    let session = server?;
    assert_eq!(session.server_name(), Some(name));
    assert_eq!(status == rustls::client::EchStatus::Accepted, name == INNER);
    assert_eq!(session.ech_accepted(), name == INNER);
    assert_eq!(session.alpn(), Some(alpn.as_slice()));
    assert_eq!(session.export_tls13_binding(LABEL).unwrap(), Some(binding));
    Ok(kind)
}

#[tokio::test]
async fn effective_sni_all_suites_resumption_and_rotation() {
    let fixture = Fixture::new();
    let old = Key::new(1);
    let new = Key::new(2);
    let acceptor = fixture
        .server(&[old.entry(false), new.entry(true)])
        .unwrap()
        .into_tcp(
            &[b"http/1.1".to_vec()],
            &[("*.example.test".into(), vec![b"h2".to_vec()])],
            false,
        )
        .unwrap();
    assert!(acceptor.is_ech());
    assert!(!acceptor.supports_vision());
    for suite in SUITES {
        let client = fixture.client(Some(&new), suite, b"h2");
        exchange(&acceptor, client.clone(), INNER).await.unwrap();
        assert_eq!(
            exchange(&acceptor, client, INNER).await.unwrap(),
            rustls::HandshakeKind::Resumed
        );
    }
    exchange(
        &acceptor,
        fixture.client(Some(&old), SUITES[0], b"h2"),
        INNER,
    )
    .await
    .unwrap();
    let stale = Key::new(3);
    let error = exchange(
        &acceptor,
        fixture.client(Some(&stale), SUITES[0], b"h2"),
        INNER,
    )
    .await
    .unwrap_err();
    let cause = error
        .get_ref()
        .unwrap()
        .downcast_ref::<rustls::Error>()
        .unwrap();
    let rustls::Error::PeerIncompatible(
        rustls::PeerIncompatible::ServerRejectedEncryptedClientHello(Some(retry)),
    ) = cause
    else {
        panic!("{cause:?}")
    };
    use rustls::internal::msgs::codec::Codec;
    assert_eq!(retry.len(), 1);
    assert_eq!(retry[0].get_encoding(), new.0);
}

#[tokio::test]
async fn hello_retry_request_reuses_the_ech_context() {
    let fixture = Fixture::new();
    let key = Key::new(1);
    let server = fixture.server(&[key.entry(true)]).unwrap();
    let mut provider = (*tls::default_crypto_provider()).clone();
    // ring starts with P-384 in this tree. AWS-LC may send both a hybrid
    // share and X25519, so force P-384 for that client.
    let requested = if provider.kx_groups[0].name() == rustls::NamedGroup::secp384r1 {
        rustls::NamedGroup::X25519
    } else {
        rustls::NamedGroup::secp384r1
    };
    provider.kx_groups.retain(|group| group.name() == requested);
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(server.resolver)
        .with_ech_keys(server.keys)
        .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = TlsAcceptor::from_rustls(Arc::new(config));
    let client = fixture.client(Some(&key), SUITES[0], b"h2");
    assert_eq!(
        exchange(&acceptor, client, INNER).await.unwrap(),
        rustls::HandshakeKind::FullWithHelloRetryRequest
    );
}

#[tokio::test]
async fn hot_certificate_update_and_plain_public_handshake() {
    let mut fixture = Fixture::new();
    let key = Key::new(1);
    let acceptor = fixture
        .server(&[key.entry(true)])
        .unwrap()
        .into_tcp(
            &[b"http/1.1".to_vec()],
            &[(INNER.into(), vec![b"h2".to_vec()])],
            false,
        )
        .unwrap();
    exchange(
        &acceptor,
        fixture.client(None, SUITES[0], b"http/1.1"),
        PUBLIC,
    )
    .await
    .unwrap();
    exchange(
        &acceptor,
        fixture.client(Some(&key), SUITES[0], b"h2"),
        INNER,
    )
    .await
    .unwrap();
    let old = fixture.client(Some(&key), SUITES[0], b"h2");
    fixture.inner = certificate(INNER);
    fixture.source.update(fixture.inner.0.clone());
    assert!(exchange(&acceptor, old, INNER).await.is_err());
    exchange(
        &acceptor,
        fixture.client(Some(&key), SUITES[0], b"h2"),
        INNER,
    )
    .await
    .unwrap();
}

#[test]
fn invalid_keys_and_names_fail_at_setup() {
    let fixture = Fixture::new();
    let key = Key::new(1);
    let other = Key::new(2);
    assert!(fixture.server(&[key.entry(false)]).is_err());
    assert!(
        fixture
            .server(&[key.entry(true), key.entry(false)])
            .is_err()
    );
    assert!(
        fixture
            .server(&[ServerKey {
                private_key: other.1.secret_bytes(),
                ..key.entry(true)
            }])
            .is_err()
    );
    assert!(
        ServerConfig::new(
            &[key.entry(true)],
            certificate(INNER),
            ServerCertificate::Static(certificate(INNER))
        )
        .is_err()
    );
    assert!(
        fixture
            .server(&[key.entry(true)])
            .unwrap()
            .into_quic(&[])
            .is_err()
    );
}

#[tokio::test]
async fn quic_versions_and_suites() {
    let fixture = Fixture::new();
    let key = Key::new(7);
    let alpn = b"h3".as_slice();
    for suite in SUITES {
        for v in [1, quinn::QUIC_V2] {
            tokio::time::timeout(Duration::from_secs(5), async {
                let sc = fixture
                    .server(&[key.entry(true)])
                    .unwrap()
                    .into_quic(&[alpn.to_vec()])
                    .unwrap();
                let c = fixture.client(Some(&key), suite, alpn);

                let cc = quinn::crypto::rustls::QuicClientConfig::try_from(c).unwrap();
                let mut cfg = quinn::ClientConfig::new(Arc::new(cc));
                cfg.version(v);
                let server = quinn::Endpoint::server(
                    quinn::ServerConfig::with_crypto(Arc::new(sc)),
                    "127.0.0.1:0".parse().unwrap(),
                )
                .unwrap();
                let client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
                let (cli, srv) = tokio::join!(
                    client
                        .connect_with(cfg, server.local_addr().unwrap(), INNER)
                        .unwrap(),
                    async { server.accept().await.unwrap().await }
                );
                let (cli, srv) = (cli.unwrap(), srv.unwrap());
                for conn in [&cli, &srv] {
                    let d = crate::quic::handshake_info(conn);
                    assert!(d.ech_accepted);
                    assert_eq!(d.alpn.as_deref(), Some(alpn));
                }
                assert_eq!(
                    crate::quic::handshake_info(&srv).server_name.as_deref(),
                    Some(INNER)
                );
                let mut x = [0; 32];
                let mut y = [0; 32];
                cli.export_keying_material(&mut x, LABEL, b"").unwrap();
                srv.export_keying_material(&mut y, LABEL, b"").unwrap();
                assert_eq!(x, y);
                let (mut tx, mut rx) = cli.open_bi().await.unwrap();
                tx.write_all(b"ping").await.unwrap();
                tx.finish().unwrap();
                let (mut st, mut sr) = srv.accept_bi().await.unwrap();
                assert_eq!(sr.read_to_end(4).await.unwrap(), b"ping");
                st.write_all(b"pong").await.unwrap();
                st.finish().unwrap();
                assert_eq!(rx.read_to_end(4).await.unwrap(), b"pong");
            })
            .await
            .unwrap();
        }
    }
}

#[cfg(all(feature = "ech", not(feature = "internal-boringssl")))]
mod native_client {
    use super::*;
    use crate::{Tls, TlsClient, ech::ClientConfig};

    #[tokio::test]
    async fn outer_hello_and_configuration_guards() {
        assert!(
            TlsClient::with_ech(&Tls {
                skip_cert_verify: true,
                ..Tls::default()
            })
            .is_err()
        );
        let wire = list(&Key::new(1).0);
        assert!(ClientConfig::from_wire(&wire, PUBLIC).is_err());
        assert!(ClientConfig::from_wire(&wire, "127.0.0.1").is_err());
        let attempt = ClientConfig::from_wire(&wire, INNER).unwrap().attempt(None);
        let client = TlsClient::with_ech(&Tls::default()).unwrap();
        let (c, mut s) = tokio::io::duplex(32 * 1024);
        let capture = async move {
            let mut header = [0; 5];
            s.read_exact(&mut header).await.unwrap();
            assert_eq!(header[0], 22);
            let mut hello = vec![0; u16::from_be_bytes([header[3], header[4]]) as usize];
            s.read_exact(&mut hello).await.unwrap();
            assert!(hello.windows(PUBLIC.len()).any(|w| w == PUBLIC.as_bytes()));
            assert!(!hello.windows(INNER.len()).any(|w| w == INNER.as_bytes()));
        };
        let (result, ()) = tokio::join!(
            client.connect_ech(INNER, Box::new(c), None, &attempt),
            capture
        );
        assert!(result.is_err());
        assert!(attempt.retry().is_none());
    }

    #[cfg(feature = "internal-test-roots")]
    #[tokio::test]
    async fn retry_authenticates_public_name_and_is_scoped_to_the_peer() {
        let fixture = Fixture::new();
        let active = Key::new(2);
        let stale = Key::new(1);
        let server = fixture
            .server(&[active.entry(true)])
            .unwrap()
            .into_tcp(&[b"h2".to_vec()], &[], true)
            .unwrap();
        let peer = "127.0.0.1:443".parse().unwrap();
        let config = ClientConfig::from_wire(&list(&stale.0), INNER).unwrap();
        let dial = async |attempt: &crate::ech::Attempt, verify: &str| {
            let client = TlsClient::with_ech(&Tls {
                verify_name: Some(verify.to_owned()),
                alpn: vec![b"h2".to_vec()],
                ..Tls::default()
            })
            .unwrap();
            let (c, s) = tokio::io::duplex(32 * 1024);
            tokio::join!(
                client.connect_ech(INNER, Box::new(c), Some(LABEL), attempt),
                server.accept(Box::new(s))
            )
        };

        // Neither an untrusted public cert nor a trusted cert for the wrong outer
        // name may authorize a retry, even when verifyName matches that cert.
        let untrusted = config.attempt(Some(peer));
        assert!(dial(&untrusted, INNER).await.0.is_err());
        assert!(untrusted.retry().is_none());
        for cert in [&fixture.inner, &fixture.public] {
            tls::register_test_root_der(cert.0.cert[0].as_ref());
        }
        let mut forged = list(&stale.0);
        let i = forged
            .windows(PUBLIC.len())
            .position(|w| w == PUBLIC.as_bytes())
            .unwrap();
        forged[i..i + 6].copy_from_slice(b"forged");
        let wrong = ClientConfig::from_wire(&forged, INNER)
            .unwrap()
            .attempt(Some(peer));
        assert!(dial(&wrong, PUBLIC).await.0.is_err());
        assert!(wrong.retry().is_none());

        let initial = config.attempt(Some(peer));
        assert!(dial(&initial, INNER).await.0.is_err());
        let retry = initial.retry().unwrap();
        assert!(initial.retry().is_none());
        assert!(dial(&retry, PUBLIC).await.0.is_err());
        assert!(retry.retry().is_none());
        let (client, accepted) = dial(&retry, INNER).await;
        let (client, accepted) = (client.unwrap(), accepted.unwrap());
        assert!(client.ech_accepted && accepted.ech_accepted());
        assert_eq!(accepted.server_name(), Some(INNER));
        assert_eq!(client.alpn.as_deref(), Some(b"h2".as_slice()));
        assert_eq!(
            client.binding,
            accepted.export_tls13_binding(LABEL).unwrap()
        );
        config.remember(&initial, &retry);
        assert!(dial(&config.attempt(Some(peer)), INNER).await.0.is_ok());
        let other = config.attempt(Some("127.0.0.1:444".parse().unwrap()));
        assert!(dial(&other, INNER).await.0.is_err());
        assert!(other.retry().is_some());
    }
}
