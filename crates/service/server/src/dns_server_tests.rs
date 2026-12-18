use super::Node;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::{BufMut, Bytes};
use engine::ProxyConfig;
use http::{Method, Request, StatusCode, header};
use rustls::pki_types::{CertificateDer, ServerName};
use serde_json::{Value, json};
use std::{
    future::poll_fn,
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream},
    task::{JoinHandle, JoinSet},
    time::timeout,
};

struct Certificate {
    directory: PathBuf,
    der: CertificateDer<'static>,
}

impl Certificate {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let directory = std::env::temp_dir().join(format!(
            "cage-dns-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&directory).unwrap();
        let certificate = rcgen::generate_simple_self_signed(vec!["dns.test".into()]).unwrap();
        std::fs::write(directory.join("cert.pem"), certificate.cert.pem()).unwrap();
        std::fs::write(
            directory.join("key.pem"),
            certificate.signing_key.serialize_pem(),
        )
        .unwrap();
        Self {
            directory,
            der: certificate.cert.der().clone(),
        }
    }

    fn source(&self) -> Value {
        json!({"type":"file","certificate":self.directory.join("cert.pem"),"privateKey":self.directory.join("key.pem")})
    }

    fn client(&self, alpn: &[u8]) -> rustls::ClientConfig {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(self.der.clone()).unwrap();
        let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        config.alpn_protocols = vec![alpn.to_vec()];
        config
    }

    async fn tls(
        &self,
        address: SocketAddr,
        alpn: &[u8],
    ) -> tokio_rustls::client::TlsStream<TcpStream> {
        let socket = TcpStream::connect(address).await.unwrap();
        tokio_rustls::TlsConnector::from(Arc::new(self.client(alpn)))
            .connect(ServerName::try_from("dns.test").unwrap(), socket)
            .await
            .unwrap()
    }

    async fn quic(&self, address: SocketAddr, alpn: &[u8]) -> (quinn::Endpoint, quinn::Connection) {
        let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(self.client(alpn)).unwrap();
        let config = quinn::ClientConfig::new(Arc::new(crypto));
        let connection = endpoint
            .connect_with(config, address, "dns.test")
            .unwrap()
            .await
            .unwrap();
        (endpoint, connection)
    }
}

impl Drop for Certificate {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

fn free_address() -> SocketAddr {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

async fn upstream(ip: Ipv4Addr) -> (SocketAddr, JoinHandle<()>) {
    let listen = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listen.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut clients = JoinSet::new();
        loop {
            tokio::select! {
                _ = clients.join_next(), if !clients.is_empty() => {}
                client = listen.accept() => {
                    let (mut stream, _) = client.unwrap();
                    clients.spawn(async move {
                        while let Ok(Some(mut message)) = dns::read_frame(&mut stream).await {
                            let kind = message[message.len() - 4];
                            let kind = u16::from_be_bytes([kind, message[message.len() - 3]]);
                            message[2] |= 0x80;
                            message[3] = 0x80;
                            if message[12..].starts_with(b"\x07missing") {
                                message[3] |= 3;
                            } else {
                                message[7] = 1;
                                message.extend_from_slice(&[0xc0, 0x0c]);
                                message.extend_from_slice(&kind.to_be_bytes());
                                message.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
                                if kind == 16 {
                                    message.extend_from_slice(&723u16.to_be_bytes());
                                    for _ in 0..3 {
                                        message.push(240);
                                        message.extend_from_slice(&[b'x'; 240]);
                                    }
                                } else {
                                    message.extend_from_slice(&[0, 4]);
                                    message.extend_from_slice(&ip.octets());
                                }
                            }
                            if dns::write_frame(&mut stream, &message).await.is_err() {
                                break;
                            }
                        }
                    });
                }
            }
        }
    });
    (address, task)
}

fn config(certificate: &Certificate, upstream: SocketAddr) -> Value {
    json!({"dns":{"upstreams":[{"name":"local","type":"tcp","server":upstream.ip(),"port":upstream.port()}]},"rules":["MATCH,DIRECT"],"certs":{"dns":certificate.source()}})
}

fn listener(kind: &str, address: SocketAddr) -> Value {
    json!({"type":kind, "address":address, "cert":"dns"})
}

fn ingress(address: SocketAddr) -> Value {
    json!([{
        "name":"web", "listen":address, "h3":{}, "tls":{"cert":"dns"},
        "routes":[{"type":"http","host":"dns.test","path":{"type":"exact","value":"/shared-dns"},"target":{"type":"doh"}}]
    }])
}

async fn request_h2(
    client: &mut h2::client::SendRequest<Bytes>,
    method: Method,
    path: &str,
    wire: &[u8],
) -> (StatusCode, Vec<u8>) {
    let mut request = Request::builder()
        .method(&method)
        .uri(format!("https://dns.test{path}"));
    if method == Method::POST {
        request = request.header(header::CONTENT_TYPE, "application/dns-message");
    }
    let (response, mut body) = client
        .send_request(request.body(()).unwrap(), method != Method::POST)
        .unwrap();
    if method == Method::POST {
        body.send_data(Bytes::copy_from_slice(wire), true).unwrap();
    }
    let response = response.await.unwrap();
    let status = response.status();
    let mut body = response.into_body();
    let mut bytes = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.unwrap();
        body.flow_control().release_capacity(chunk.len()).unwrap();
        bytes.extend_from_slice(&chunk);
    }
    (status, bytes)
}

async fn request_do_q(connection: &quinn::Connection, wire: &[u8]) -> Vec<u8> {
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    dns::write_frame(&mut send, wire).await.unwrap();
    send.finish().unwrap();
    let reply = dns::read_frame(&mut recv).await.unwrap().unwrap();
    assert_eq!(recv.read(&mut [0]).await.unwrap(), None);
    reply
}

fn assert_address(reply: &[u8], expected: Ipv4Addr) {
    assert_eq!(
        dns::lookup::addresses(reply).unwrap(),
        [std::net::IpAddr::V4(expected)]
    );
}

#[tokio::test]
async fn encrypted_dns_serves_dot_doh_doq_and_shared_h3() {
    timeout(Duration::from_secs(15), async {
        let certificate = Certificate::new();
        let expected = Ipv4Addr::new(192, 0, 2, 1);
        let (upstream_address, upstream) = upstream(expected).await;
        let (tls, https, web) = (free_address(), free_address(), free_address());
        let mut config = config(&certificate, upstream_address);
        config["dns"]["listen"] = json!([
            listener("dot", tls),
            listener("doq", tls),
            listener("doh", https)
        ]);
        config["dns"]["listen"][1]["allowPublic"] = json!(true);
        config["ingress"] = ingress(web);
        let mut conflict = config.clone();
        conflict["ingress"][0]["listen"] = json!(tls);
        let conflict: ProxyConfig = serde_json::from_value(conflict).unwrap();
        assert!(conflict.validate().is_err());
        let config: ProxyConfig = serde_json::from_value(config).unwrap();
        let (ready, wait) = std::sync::mpsc::sync_channel(1);
        let stop = Arc::new(AtomicBool::new(false));
        let task = tokio::spawn(crate::serve(config, None, None, stop.clone(), Some(ready)));
        tokio::task::spawn_blocking(move || wait.recv())
            .await
            .unwrap()
            .unwrap();

        let query = dns::lookup::request("address.test", None).unwrap();
        let mut dot = certificate.tls(tls, b"dot").await;
        for _ in 0..2 {
            dns::write_frame(&mut dot, &query).await.unwrap();
            let reply = dns::read_frame(&mut dot).await.unwrap().unwrap();
            assert_eq!(reply[..2], query[..2]);
            assert_address(&reply, expected);
        }
        let stream = certificate.tls(https, b"h2").await;
        let (mut h2, driver) = h2::client::handshake(stream).await.unwrap();
        let driver = tokio::spawn(driver);
        let (status, reply) = request_h2(&mut h2, Method::POST, "/dns-query", &query).await;
        assert_eq!(status, StatusCode::OK);
        assert_address(&reply, expected);
        let path = format!("/dns-query?dns={}", URL_SAFE_NO_PAD.encode(&query));
        let (status, reply) = request_h2(&mut h2, Method::GET, &path, &[]).await;
        assert_eq!(status, StatusCode::OK);
        assert_address(&reply, expected);
        let missing = dns::lookup::request("missing.test", None).unwrap();
        let (status, reply) = request_h2(&mut h2, Method::POST, "/dns-query", &missing).await;
        assert_eq!((status, reply[3] & 15), (StatusCode::OK, 3));
        assert_eq!(
            request_h2(&mut h2, Method::GET, "/dns-query?dns=*", &[])
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            request_h2(&mut h2, Method::GET, "/unmatched", &[]).await.0,
            StatusCode::NOT_FOUND
        );

        let (_endpoint, connection) = certificate.quic(tls, b"doq").await;
        let mut doq_query = query.clone();
        doq_query[..2].fill(0);
        let mut txt = dns::lookup::request("large.test", Some("TXT")).unwrap();
        txt[..2].fill(0);
        let (address, large) = tokio::join!(
            request_do_q(&connection, &doq_query),
            request_do_q(&connection, &txt)
        );
        assert_address(&address, expected);
        assert_eq!(address[..2], [0, 0]);
        assert_eq!(large[2] & 2, 0);
        assert!(large.len() > 512);

        let (mut cancelled, mut recv) = connection.open_bi().await.unwrap();
        dns::write_frame(&mut cancelled, &doq_query).await.unwrap();
        cancelled.reset(3u32.into()).unwrap();
        let _ = recv.stop(3u32.into());
        assert_address(&request_do_q(&connection, &doq_query).await, expected);
        let (mut bad, _recv) = connection.open_bi().await.unwrap();
        doq_query[1] = 1;
        dns::write_frame(&mut bad, &doq_query).await.unwrap();
        bad.finish().unwrap();
        assert!(matches!(
            connection.closed().await,
            quinn::ConnectionError::ApplicationClosed(error) if error.error_code == 2u32.into()
        ));

        let (_endpoint, connection) = certificate.quic(web, b"h3").await;
        let (mut driver_h3, mut h3) = h3::client::new(h3_quinn::Connection::new(connection))
            .await
            .unwrap();
        let driver_h3 = tokio::spawn(async move { poll_fn(|cx| driver_h3.poll_close(cx)).await });
        let request = Request::builder()
            .uri(format!(
                "https://dns.test/shared-dns?dns={}",
                URL_SAFE_NO_PAD.encode(&query)
            ))
            .body(())
            .unwrap();
        let mut response = h3.send_request(request).await.unwrap();
        response.finish().await.unwrap();
        assert_eq!(
            response.recv_response().await.unwrap().status(),
            StatusCode::OK
        );
        let mut reply = Vec::new();
        while let Some(chunk) = response.recv_data().await.unwrap() {
            reply.put(chunk);
        }
        assert_address(&reply, expected);

        stop.store(true, Ordering::Release);
        task.await.unwrap().unwrap();
        upstream.abort();
        driver.abort();
        driver_h3.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn encrypted_dns_agent_updates_resolution_on_existing_doh_connection() {
    timeout(Duration::from_secs(10), async {
        let certificate = Certificate::new();
        let old_address = Ipv4Addr::new(192, 0, 2, 1);
        let new_address = Ipv4Addr::new(192, 0, 2, 2);
        let (old, old_task) = upstream(old_address).await;
        let (new, new_task) = upstream(new_address).await;
        let mut agent = Node::new();
        let web = free_address();
        let mut previous = config(&certificate, old);
        previous["ingress"] = ingress(web);
        let tls = free_address();
        previous["dns"]["listen"] = listener("dot", tls);
        agent.configure(&previous, 1).await.unwrap();
        let query = dns::lookup::request("update.test", None).unwrap();
        let mut dot = certificate.tls(tls, b"dot").await;
        dns::write_frame(&mut dot, &query).await.unwrap();
        assert_address(
            &dns::read_frame(&mut dot).await.unwrap().unwrap(),
            old_address,
        );
        let stream = certificate.tls(web, b"h2").await;
        let (mut h2, driver) = h2::client::handshake(stream).await.unwrap();
        let driver = tokio::spawn(driver);
        let (status, reply) = request_h2(&mut h2, Method::POST, "/shared-dns", &query).await;
        assert_eq!(status, StatusCode::OK);
        assert_address(&reply, old_address);

        let mut next = config(&certificate, new);
        next["ingress"] = ingress(web);
        agent.configure(&next, 2).await.unwrap();
        let (status, reply) = request_h2(&mut h2, Method::POST, "/shared-dns", &query).await;
        assert_eq!(status, StatusCode::OK);
        assert_address(&reply, new_address);
        assert!(TcpStream::connect(tls).await.is_err());
        agent.stop().await;
        old_task.abort();
        new_task.abort();
        driver.abort();
    })
    .await
    .unwrap();
}
