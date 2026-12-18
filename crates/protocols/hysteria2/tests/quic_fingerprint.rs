#![cfg(feature = "tls-fingerprint")]

use quinn::rustls::{self, crypto::ring::cipher_suite};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use transport::quic_fingerprint::{ClientConfig, HandshakeData};

#[derive(Clone, Default)]
struct ObservedHellos(Arc<Mutex<Vec<Vec<u8>>>>);

impl ObservedHellos {
    fn attach(&self, config: &mut quinn::ServerConfig) {
        let hellos = self.0.clone();
        config.observe_client_hello(move |_, hello| {
            hellos.lock().unwrap().push(hello.to_vec());
        });
    }

    fn assert_count(&self, expected: usize) {
        let hellos = self.0.lock().unwrap();
        assert_eq!(hellos.len(), expected);
        for hello in hellos.iter() {
            assert_eq!(hello[0], 1);
            let body_len = u32::from_be_bytes([0, hello[1], hello[2], hello[3]]);
            assert_eq!(hello.len(), 4 + body_len as usize);
        }
    }
}

#[tokio::test]
async fn retries_and_updates_keys_with_a_rustls_server() {
    for version in [1, quinn::QUIC_V2] {
        for suite in [
            cipher_suite::TLS13_AES_128_GCM_SHA256,
            cipher_suite::TLS13_AES_256_GCM_SHA384,
            cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        ] {
            retry_and_update(version, suite).await;
        }
    }
}

async fn retry_and_update(version: u32, suite: rustls::SupportedCipherSuite) {
    tokio::time::timeout(Duration::from_secs(5), async {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let key =
            quinn::rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
        let mut provider = rustls::crypto::ring::default_provider();
        provider.cipher_suites = vec![suite];
        let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&quinn::rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.cert.der().clone()], key.into())
            .unwrap();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let initial = cipher_suite::TLS13_AES_128_GCM_SHA256
            .tls13()
            .unwrap()
            .quic_suite()
            .unwrap();
        let crypto =
            quinn::crypto::rustls::QuicServerConfig::with_initial(Arc::new(tls), initial).unwrap();
        let hellos = ObservedHellos::default();
        let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        hellos.attach(&mut server_config);
        let server =
            quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
        let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let crypto = ClientConfig::new(&[b"h3".to_vec()], true).unwrap();
        let mut config = quinn::ClientConfig::new(Arc::new(crypto));
        config.version(version);
        let connect = endpoint
            .connect_with(config, server.local_addr().unwrap(), "localhost")
            .unwrap();
        let accept = async {
            let first = server.accept().await.unwrap();
            assert!(!first.remote_address_validated());
            first.retry().unwrap();
            let second = server.accept().await.unwrap();
            assert!(second.remote_address_validated());
            second.accept().unwrap().await.unwrap()
        };
        let (client, server) = tokio::join!(connect, accept);
        let client = client.unwrap();
        let negotiated = client
            .handshake_data()
            .unwrap()
            .downcast::<HandshakeData>()
            .unwrap();
        assert_eq!(negotiated.protocol.as_deref(), Some(b"h3".as_slice()));
        assert!(client.peer_identity().is_some());

        let mut client_key = [0; 32];
        let mut server_key = [0; 32];
        client
            .export_keying_material(&mut client_key, b"cage-test", b"ctx")
            .unwrap();
        server
            .export_keying_material(&mut server_key, b"cage-test", b"ctx")
            .unwrap();
        assert_eq!(client_key, server_key);

        client.force_key_update();
        let (mut client_send, mut client_recv) = client.open_bi().await.unwrap();
        client_send.write_all(b"ping").await.unwrap();
        client_send.finish().unwrap();
        let (mut server_send, mut server_recv) = server.accept_bi().await.unwrap();
        assert_eq!(server_recv.read_to_end(4).await.unwrap(), b"ping");
        server_send.write_all(b"pong").await.unwrap();
        server_send.finish().unwrap();
        assert_eq!(client_recv.read_to_end(4).await.unwrap(), b"pong");
        hellos.assert_count(1);
        assert!(hellos.0.lock().unwrap()[0].len() > 1200);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn fingerprint_profiles_resume_quic_and_handle_early_data_rejection() {
    for (profile, (version, accept_early_data)) in [
        "chrome",
        "firefox",
        "safari",
        "okhttp",
        "chrome_124",
        "edge_148",
        "opera_131",
        "firefox_android_135",
        "firefox_150",
        "safari_ios_17.2",
        "okhttp_3.9",
    ]
    .into_iter()
    .flat_map(|profile| {
        [
            (1, true),
            (1, false),
            (quinn::QUIC_V2, true),
            (quinn::QUIC_V2, false),
        ]
        .into_iter()
        .map(move |case| (profile, case))
    }) {
        tokio::time::timeout(Duration::from_secs(5), async {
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
            tls.max_early_data_size = u32::MAX;
            let hellos = ObservedHellos::default();
            let server_config = |tls: rustls::ServerConfig| {
                let mut config = quinn::ServerConfig::with_crypto(Arc::new(
                    quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap(),
                ));
                hellos.attach(&mut config);
                config
            };
            let server =
                quinn::Endpoint::server(server_config(tls.clone()), "127.0.0.1:0".parse().unwrap())
                    .unwrap();
            let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
            let mut config =
                transport::quic::client_config(&[b"h3".to_vec()], true, true, Some(profile), None)
                    .unwrap();
            config.version(version);
            let address = server.local_addr().unwrap();
            let accept = || async { server.accept().await.unwrap().await.unwrap() };
            let (first, peer) = tokio::join!(
                endpoint
                    .connect_with(config.clone(), address, "localhost")
                    .unwrap(),
                accept()
            );
            let first = first.unwrap();
            // The server queues session tickets before this application response.
            let mut ready = peer.open_uni().await.unwrap();
            ready.write_all(b"ready").await.unwrap();
            ready.finish().unwrap();
            assert_eq!(
                first
                    .accept_uni()
                    .await
                    .unwrap()
                    .read_to_end(5)
                    .await
                    .unwrap(),
                b"ready"
            );
            if !accept_early_data {
                tls.max_early_data_size = 0;
                server.set_server_config(Some(server_config(tls)));
            }
            let (client, accepted) = endpoint
                .connect_with(config, address, "localhost")
                .unwrap()
                .into_0rtt()
                .unwrap_or_else(|_| {
                    panic!("{profile}: 0-RTT keys unavailable for version {version:x}")
                });
            let mut early = client.open_uni().await.unwrap();
            early.write_all(b"early").await.unwrap();
            early.finish().unwrap();
            let (accepted, peer) = tokio::join!(accepted, accept());
            assert_eq!(accepted, accept_early_data);
            if accepted {
                assert_eq!(
                    peer.accept_uni()
                        .await
                        .unwrap()
                        .read_to_end(5)
                        .await
                        .unwrap(),
                    b"early"
                );
            } else {
                let mut replay = client.open_uni().await.unwrap();
                replay.write_all(b"retry").await.unwrap();
                replay.finish().unwrap();
                assert_eq!(
                    peer.accept_uni()
                        .await
                        .unwrap()
                        .read_to_end(5)
                        .await
                        .unwrap(),
                    b"retry"
                );
            }
            hellos.assert_count(2);
        })
        .await
        .unwrap();
    }
}
