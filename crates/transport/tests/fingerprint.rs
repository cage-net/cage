#![cfg(feature = "tls-fingerprint")]

use outbound::{Error, Exit, Target};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use tokio_rustls::{TlsAcceptor, rustls};
use transport::{Client, Tls, Transport};

#[path = "../../protocols/socks5/tests/support/mod.rs"]
mod dialer;

#[tokio::test]
async fn chrome_tls_negotiates_alpn_over_a_proxy_and_checks_certificates() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = Target {
            host: "127.0.0.1".into(),
            port: listener.local_addr().unwrap().port(),
        };
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert.der().clone()], key.into())
        .unwrap();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let peer = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            assert!(acceptor.accept(stream).await.is_err());

            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = acceptor.accept(stream).await.unwrap();
            assert_eq!(
                stream.get_ref().1.alpn_protocol(),
                Some(b"http/1.1".as_slice())
            );
            let mut payload = [0; 4];
            stream.read_exact(&mut payload).await.unwrap();
            stream.write_all(&payload).await.unwrap();
            stream.shutdown().await.unwrap();
        });

        let (upstream, seen) = dialer::proxy().await;
        let make_client = |skip_cert_verify| {
            Client::new(
                target.clone(),
                Some(Tls {
                    client_fingerprint: Some("chrome".into()),
                    server_name: Some("localhost".into()),
                    alpn: vec![b"http/1.1".to_vec()],
                    skip_cert_verify,
                    ..Tls::default()
                }),
                Transport::Tcp,
                Some(Arc::new(socks5::Client::new(upstream.clone()))),
            )
            .unwrap()
        };
        assert!(matches!(
            make_client(false).connect(Exit::default()).await,
            Err(Error::Protocol(_))
        ));
        let mut stream = make_client(true).connect(Exit::default()).await.unwrap();
        stream.write_all(b"ping").await.unwrap();
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"ping");
        assert_eq!(*seen.lock().unwrap(), vec![target.clone(), target]);
        peer.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn chrome_client_hello_advertises_grease_and_chrome_key_groups() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = Target {
            host: "127.0.0.1".into(),
            port: listener.local_addr().unwrap().port(),
        };
        let client = Client::new(
            target,
            Some(Tls {
                client_fingerprint: Some("chrome".into()),
                server_name: Some("localhost".into()),
                ..Tls::default()
            }),
            Transport::Tcp,
            None,
        )
        .unwrap();
        let task = tokio::spawn(async move { client.connect(Exit::default()).await });
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut header = [0; 5];
        stream.read_exact(&mut header).await.unwrap();
        assert_eq!(header[0], 22);
        let mut hello = vec![0; u16::from_be_bytes([header[3], header[4]]) as usize];
        stream.read_exact(&mut hello).await.unwrap();
        assert_eq!(hello[0], 1);

        // Skip the handshake header, version, random and legacy session ID.
        let mut hello = &hello[39 + usize::from(hello[38])..];
        let ciphers = take_vector(&mut hello);
        let grease = |bytes: &[u8]| bytes[0] == bytes[1] && bytes[0] & 0x0f == 0x0a;
        assert!(grease(ciphers));
        assert_eq!(&ciphers[2..8], &[0x13, 1, 0x13, 2, 0x13, 3]);
        hello = &hello[1 + usize::from(hello[0])..]; // Legacy compression methods.
        let mut extensions = take_vector(&mut hello);
        let mut has_grease_extension = false;
        let mut has_chrome_groups = false;
        while !extensions.is_empty() {
            let id = &extensions[..2];
            extensions = &extensions[2..];
            let data = take_vector(&mut extensions);
            has_grease_extension |= grease(id);
            if id == [0, 10] {
                // GREASE, X25519MLKEM768, X25519, P-256 and P-384.
                assert_eq!(&data[..2], &[0, 10]);
                assert!(grease(&data[2..]));
                assert_eq!(&data[4..], &[0x11, 0xec, 0, 29, 0, 23, 0, 24]);
                has_chrome_groups = true;
            }
        }
        assert!(has_grease_extension && has_chrome_groups);
        drop(stream);
        assert!(task.await.unwrap().is_err());
    })
    .await
    .unwrap();
}

fn take_vector<'a>(bytes: &mut &'a [u8]) -> &'a [u8] {
    let length = u16::from_be_bytes([bytes[0], bytes[1]]) as usize;
    let (value, rest) = bytes[2..].split_at(length);
    *bytes = rest;
    value
}
