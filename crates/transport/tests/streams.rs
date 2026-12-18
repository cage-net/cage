//! Standalone usage and listener lifecycle of the common transport layer without any proxy protocol.
use outbound::{Exit, Target};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
};
use transport::{
    Client, Transport,
    server::{Accepted, Listener},
};

#[tokio::test]
async fn carries_arbitrary_bytes_and_reopens_logical_streams() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let transports = vec![
            Transport::Tcp,
            Transport::WebSocket {
                path: "/stream".into(),
                host: Some("example.com".into()),
            },
            Transport::Grpc {
                service_name: "test".into(),
            },
        ];
        for transport in transports {
            let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let listener = Listener::new(socket, None, transport.clone()).unwrap();
            let address = listener.local_addr().unwrap();
            let grpc = matches!(transport, Transport::Grpc { .. });
            let client = Client::new(
                Target {
                    host: address.ip().to_string(),
                    port: address.port(),
                },
                None,
                transport,
                None,
            )
            .unwrap();
            let (tx, mut rx) = mpsc::channel::<Accepted>(1);
            let task = tokio::spawn(async move { listener.serve(tx).await });
            let mut first_peer = None;
            for _ in 0..2 {
                let mut stream = client.connect(Exit::default()).await.unwrap();
                let mut accepted = rx.recv().await.unwrap();
                assert_eq!(accepted.local, address);
                assert!(accepted.peer.ip().is_loopback());
                if grpc {
                    if let Some(peer) = first_peer {
                        assert_eq!(accepted.peer, peer);
                    }
                    first_peer = Some(accepted.peer);
                }

                let data: Vec<u8> = (0..if grpc { 1024 * 1024 } else { 40_000 })
                    .map(|index| (index % 251) as u8)
                    .collect();
                let expected = data.clone();
                let echo = tokio::spawn(async move {
                    let mut received = vec![0; expected.len()];
                    accepted.stream.read_exact(&mut received).await.unwrap();
                    assert_eq!(received, expected);
                    accepted.stream.write_all(&received).await.unwrap();
                    accepted.stream.flush().await.unwrap();
                    accepted.stream
                });
                stream.write_all(&data).await.unwrap();
                stream.flush().await.unwrap();
                let mut received = vec![0; data.len()];
                stream.read_exact(&mut received).await.unwrap();
                assert_eq!(received, data);
                drop(echo.await.unwrap());
            }
            drop(rx);
            task.await.unwrap().unwrap();
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn stopping_listener_cancels_unfinished_transport_handshakes() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listener = Listener::new(
            socket,
            None,
            Transport::WebSocket {
                path: "/stream".into(),
                host: None,
            },
        )
        .unwrap();
        let address = listener.local_addr().unwrap();
        let (tx, rx) = mpsc::channel::<Accepted>(1);
        let task = tokio::spawn(async move { listener.serve(tx).await });
        let mut peer = TcpStream::connect(address).await.unwrap();
        peer.write_all(b"GET /stream HTTP/1.1\r\n").await.unwrap();
        drop(rx);
        task.await.unwrap().unwrap();
        let mut byte = [0];
        match peer.read(&mut byte).await {
            Ok(count) => assert_eq!(count, 0),
            Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset),
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn handshake_limit_covers_streams_delivered_to_protocol_handlers() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listener = Listener::new(socket, None, Transport::Tcp).unwrap();
        let address = listener.local_addr().unwrap();
        let (tx, mut rx) = mpsc::channel::<Accepted>(1);
        let task = tokio::spawn(async move { listener.serve(tx).await });
        let mut peers = Vec::new();
        let mut pending = Vec::new();
        for _ in 0..128 {
            peers.push(TcpStream::connect(address).await.unwrap());
            pending.push(rx.recv().await.unwrap());
        }
        peers.push(TcpStream::connect(address).await.unwrap());
        assert!(
            tokio::time::timeout(Duration::from_millis(20), rx.recv())
                .await
                .is_err()
        );
        drop(pending.pop());
        pending.push(rx.recv().await.unwrap());
        drop(pending);
        drop(rx);
        task.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}
