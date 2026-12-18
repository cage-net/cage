use super::*;
use outbound::Datagrams;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn target(host: &str, port: u16) -> Target {
    Target {
        host: host.into(),
        port,
    }
}

#[tokio::test]
async fn official_wire_format_and_authentication() {
    // Known SHA-224("abc") test vector; request is constructed manually in official wire field order.
    let hash = *b"23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7";
    assert_eq!(password_hash("abc"), hash);
    let mut wire = hash.to_vec();
    wire.extend_from_slice(b"\r\n\x01\x03\x0bexample.com\x01\xbb\r\n");
    assert_eq!(
        codec::request(&hash, 1, &target("example.com", 443)).unwrap(),
        wire
    );
    let (mut client, mut server) = tokio::io::duplex(256);
    client.write_all(&wire).await.unwrap();
    let request = server::accept(&mut server, &[password_hash("other"), hash])
        .await
        .unwrap();
    assert_eq!(request.target, target("example.com", 443));
    assert!(matches!(request.kind, inbound::Kind::Tcp { .. }));
    for index in [0, 56, 58, wire.len() - 1] {
        let mut malformed = wire.clone();
        malformed[index] = 255;
        let (mut client, mut server) = tokio::io::duplex(256);
        client.write_all(&malformed).await.unwrap();
        client.shutdown().await.unwrap();
        assert!(server::accept(&mut server, &[hash]).await.is_err());
    }
}

#[tokio::test]
async fn prefix_survives_partial_writes_and_read_before_write() {
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        let (client, mut peer) = tokio::io::duplex(3);
        let mut stream = stream::TrojanStream::new(client, b"HEADER".to_vec());
        let peer = tokio::spawn(async move {
            let mut data = Vec::new();
            peer.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, b"HEADERpayload");
            peer.write_all(b"reply").await.unwrap();
        });
        stream.write_all(b"payload").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"reply");
        peer.await.unwrap();

        let (client, mut peer) = tokio::io::duplex(3);
        let mut stream = stream::TrojanStream::new(client, b"HEADER".to_vec());
        let peer = tokio::spawn(async move {
            let mut header = [0; 6];
            peer.read_exact(&mut header).await.unwrap();
            assert_eq!(&header, b"HEADER");
            peer.write_all(b"greeting").await.unwrap();
        });
        let mut greeting = Vec::new();
        stream.read_to_end(&mut greeting).await.unwrap();
        assert_eq!(greeting, b"greeting");
        peer.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn udp_addresses_boundaries_and_cancelled_receive() {
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        let (client, mut peer) = tokio::io::duplex(4096);
        let udp = udp::Udp::new(Box::new(client));
        // Hand-crafted frame: IPv4, port 53, length 3, CRLF, payload.
        let wire = b"\x01\x7f\x00\x00\x01\x00\x35\x00\x03\r\nabc";
        peer.write_all(&wire[..9]).await.unwrap();
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(10), udp.recv_from())
                .await
                .is_err()
        );
        peer.write_all(&wire[9..]).await.unwrap();
        assert_eq!(
            udp.recv_from().await.unwrap(),
            (target("127.0.0.1", 53), b"abc".to_vec())
        );
        for destination in [
            target("example.com", 53),
            target("127.0.0.1", 80),
            target("::1", 443),
        ] {
            udp.send_to(&destination, b"").await.unwrap();
            let mut bytes = vec![0; codec::address(&destination).unwrap().len() + 4];
            peer.read_exact(&mut bytes).await.unwrap();
            peer.write_all(&bytes).await.unwrap();
            assert_eq!(udp.recv_from().await.unwrap(), (destination, Vec::new()));
        }
        udp.send_to(&target("127.0.0.1", 53), &vec![0; 65536])
            .await
            .unwrap();
        udp.send_to(&target("", 53), b"invalid").await.unwrap();
        udp.send_to(&target("127.0.0.1", 53), b"abc").await.unwrap();
        let mut received = vec![0; wire.len()];
        peer.read_exact(&mut received).await.unwrap();
        assert_eq!(received, wire);
        let mut bad = wire.to_vec();
        bad[9] = b'x';
        peer.write_all(&bad).await.unwrap();
        assert!(udp.recv_from().await.is_err());
    })
    .await
    .unwrap();
}
