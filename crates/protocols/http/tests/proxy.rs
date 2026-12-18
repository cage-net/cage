use http_proxy::{Client, server};
use inbound::{Completion, Kind, Outcome};
use outbound::{Exit, Outbound, Target};
use std::{io, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, duplex},
    net::TcpListener,
};

#[tokio::test]
async fn connect_keeps_pipelined_bytes_and_uses_protocol_responder() {
    let (mut client, mut incoming) = duplex(1024);
    client
        .write_all(b"CONNECT [::1]:443 HTTP/1.1\r\nHost: ignored\r\n\r\nhello")
        .await
        .unwrap();
    let request = server::accept(&mut incoming).await.unwrap();
    assert_eq!(
        request.target,
        Target {
            host: "::1".into(),
            port: 443
        }
    );
    assert!(matches!(
        request.kind,
        Kind::Tcp {
            completion: Completion::Bidirectional,
            ..
        }
    ));
    let mut payload = [0; 5];
    incoming.read_exact(&mut payload).await.unwrap();
    assert_eq!(&payload, b"hello");
    assert!(
        tokio::time::timeout(Duration::from_millis(20), client.read_u8())
            .await
            .is_err()
    );
    request
        .responder
        .respond(&mut incoming, Outcome::Rejected)
        .await
        .unwrap();
    let mut response = [0; 24];
    client.read_exact(&mut response).await.unwrap();
    assert_eq!(&response, b"HTTP/1.1 403 Forbidden\r\n");
}

#[tokio::test]
async fn forward_rewrites_authority_and_removes_connection_named_fields() {
    let (mut client, mut incoming) = duplex(2048);
    client.write_all(b"POST http://example.com:8080/path?q=1 HTTP/1.1\r\nHost: wrong\r\nConnection: keep-alive, X-Internal\r\nX-Internal: private\r\nProxy-Authorization: secret\r\nProxy-Connection: keep-alive\r\nContent-Length: 4\r\nX-End: retained\r\n\r\nbody").await.unwrap();
    let request = server::accept(&mut incoming).await.unwrap();
    assert_eq!(
        request.target,
        Target {
            host: "example.com".into(),
            port: 8080
        }
    );
    let Kind::Tcp {
        initial_upload,
        completion,
    } = request.kind
    else {
        panic!()
    };
    assert!(completion == Completion::Response);
    let head = String::from_utf8(initial_upload).unwrap();
    assert!(head.starts_with("POST /path?q=1 HTTP/1.1\r\n"));
    assert!(head.contains("Host: example.com:8080\r\n"));
    assert!(head.contains("Content-Length: 4\r\n"));
    assert!(head.contains("X-End: retained\r\n"));
    assert!(!head.contains("private") && !head.contains("secret") && !head.contains("wrong"));
    let mut body = [0; 4];
    incoming.read_exact(&mut body).await.unwrap();
    assert_eq!(&body, b"body");
}

#[tokio::test]
async fn rejects_conflicting_framing_invalid_targets_and_headers() {
    for bytes in [
        "GET /relative HTTP/1.1\r\nHost: example.com\r\n\r\n",
        "GET https://example.com/ HTTP/1.1\r\n\r\n",
        "GET http://user@example.com/ HTTP/1.1\r\n\r\n",
        "CONNECT example.com HTTP/1.1\r\n\r\n",
        "CONNECT [::1]:0 HTTP/1.1\r\n\r\n",
        "GET http://example.com/#fragment HTTP/1.1\r\n\r\n",
        "POST http://example.com/ HTTP/1.1\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
        "POST http://example.com/ HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
        "POST http://example.com/ HTTP/1.1\r\nContent-Length: +1\r\n\r\n",
        "POST http://example.com/ HTTP/1.1\r\nConnection: content-length\r\nContent-Length: 1\r\n\r\n",
        "POST http://example.com/ HTTP/1.1\r\nTransfer-Encoding: gzip\r\n\r\n",
        "GET http://example.com/ HTTP/1.1\r\nBroken header\r\n\r\n",
    ] {
        let (mut client, mut incoming) = duplex(2048);
        client.write_all(bytes.as_bytes()).await.unwrap();
        assert!(server::accept(&mut incoming).await.is_err(), "{bytes}");
    }
}

#[tokio::test]
async fn limits_headers_and_accepts_chunked_body_without_consuming_it() {
    let (mut client, mut incoming) = duplex(1024);
    let sending = tokio::spawn(async move {
        let _ = client
            .write_all(&vec![b'A'; http_proxy::MAX_HEADER + 1])
            .await;
    });
    assert_eq!(
        server::accept(&mut incoming).await.err().unwrap().kind(),
        io::ErrorKind::InvalidData
    );
    sending.abort();
    let (mut client, mut incoming) = duplex(1024);
    client
        .write_all(
            b"POST http://example.com/ HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        )
        .await
        .unwrap();
    let request = server::accept(&mut incoming).await.unwrap();
    let Kind::Tcp { initial_upload, .. } = request.kind else {
        panic!()
    };
    assert!(
        String::from_utf8(initial_upload)
            .unwrap()
            .contains("Transfer-Encoding: chunked")
    );
    let mut body = [0; 5];
    incoming.read_exact(&mut body).await.unwrap();
    assert_eq!(&body, b"0\r\n\r\n");
}

async fn proxy_response(response: &'static [u8]) -> (Target, tokio::task::JoinHandle<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(stream.read_u8().await.unwrap());
        }
        stream.write_all(response).await.unwrap();
        head
    });
    (
        Target {
            host: address.ip().to_string(),
            port: address.port(),
        },
        task,
    )
}

#[tokio::test]
async fn client_handles_informational_response_and_preserves_tunnel_payload() {
    let (proxy, task) = proxy_response(
        b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\nhello",
    )
    .await;
    let mut tunnel = Client::new(proxy)
        .connect_tcp(
            &Target {
                host: "::1".into(),
                port: 443,
            },
            Exit::default(),
        )
        .await
        .unwrap();
    let mut payload = [0; 5];
    tunnel.read_exact(&mut payload).await.unwrap();
    assert_eq!(&payload, b"hello");
    assert!(
        String::from_utf8(task.await.unwrap())
            .unwrap()
            .starts_with("CONNECT [::1]:443 HTTP/1.1\r\n")
    );
}

#[tokio::test]
async fn client_rejects_proxy_failure_malformed_response_and_udp() {
    for reply in [
        b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n".as_slice(),
        b"bad\r\n\r\n".as_slice(),
    ] {
        let (proxy, task) = proxy_response(reply).await;
        let client = Client::new(proxy);
        assert!(matches!(
            client
                .connect_tcp(
                    &Target {
                        host: "example.com".into(),
                        port: 443
                    },
                    Exit::default()
                )
                .await,
            Err(outbound::Error::Protocol(_))
        ));
        task.await.unwrap();
        assert!(matches!(
            client.udp_session(Exit::default()).await,
            Err(outbound::Error::Unsupported)
        ));
    }
}

struct Unavailable;
impl Outbound for Unavailable {
    fn connect_tcp<'a>(&'a self, _: &'a Target, _: Exit) -> outbound::Connecting<'a> {
        Box::pin(async { Err(outbound::Error::Unsupported) })
    }
}

#[tokio::test]
async fn failed_upstream_never_falls_back_to_direct() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let client = Client::with_dialer(
        Target {
            host: address.ip().to_string(),
            port: address.port(),
        },
        Some(Arc::new(Unavailable)),
    );
    assert!(matches!(
        client
            .connect_tcp(
                &Target {
                    host: "example.com".into(),
                    port: 443
                },
                Exit::default()
            )
            .await,
        Err(outbound::Error::Unsupported)
    ));
    assert!(
        tokio::time::timeout(Duration::from_millis(20), listener.accept())
            .await
            .is_err()
    );
}
