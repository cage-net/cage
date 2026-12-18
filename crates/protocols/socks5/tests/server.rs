use outbound::{Datagrams, Target};
use socks5::server::{self, Command, Reply, UdpAssociation};
use std::{io, net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, duplex},
    net::{TcpListener, TcpStream, UdpSocket},
};

#[tokio::test]
async fn parses_all_address_families_without_consuming_pipelined_payload() {
    for host in ["127.0.0.1", "::1", "example.com"] {
        let (mut client, mut incoming) = duplex(1024);
        let mut bytes = vec![5, 1, 0];
        bytes.extend(socks5::connect_request(host, 443).unwrap());
        bytes.extend_from_slice(b"payload");
        client.write_all(&bytes).await.unwrap();
        let request = server::accept(&mut incoming).await.unwrap();
        assert_eq!(request.command, Command::Connect);
        assert_eq!(
            request.target,
            Target {
                host: host.into(),
                port: 443
            }
        );
        let mut payload = [0; 7];
        incoming.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"payload");
        let mut greeting = [0; 2];
        client.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 0]);
        // Must not report success before the target connection is established.
        assert!(
            tokio::time::timeout(Duration::from_millis(20), client.read_u8())
                .await
                .is_err()
        );
        server::reply(
            &mut incoming,
            Reply::Succeeded,
            Some("[::1]:1234".parse().unwrap()),
        )
        .await
        .unwrap();
        let mut reply = [0; 22];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply[..4], &[5, 0, 0, 4]);
        assert_eq!(&reply[20..], &1234u16.to_be_bytes());
    }
}

#[tokio::test]
async fn rejects_methods_commands_and_address_types_with_wire_replies() {
    for (bytes, expected) in [
        (vec![5, 1, 2], vec![5, 255]),
        (vec![5, 0], vec![5, 255]),
        (
            vec![5, 1, 0, 5, 4, 0, 1],
            vec![5, 0, 5, 7, 0, 1, 0, 0, 0, 0, 0, 0],
        ),
        (
            vec![5, 1, 0, 5, 1, 0, 9],
            vec![5, 0, 5, 8, 0, 1, 0, 0, 0, 0, 0, 0],
        ),
    ] {
        let (mut client, mut incoming) = duplex(1024);
        client.write_all(&bytes).await.unwrap();
        assert!(server::accept(&mut incoming).await.is_err());
        let mut response = vec![0; expected.len()];
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(response, expected);
    }
}

#[tokio::test]
async fn password_authentication_never_falls_back_to_no_auth() {
    let (mut client, mut incoming) = duplex(1024);
    client.write_all(&[5, 1, 0]).await.unwrap();
    let authenticate = |_: &[u8], _: &[u8]| unreachable!();
    assert!(
        server::accept_with_auth(&mut incoming, Some(&authenticate))
            .await
            .is_err()
    );
    assert_eq!(client.read_u16().await.unwrap().to_be_bytes(), [5, 0xff]);
}

#[tokio::test]
async fn rejects_malformed_targets_and_truncated_handshakes() {
    for request in [
        vec![5, 1, 0, 5, 1, 1, 1],                     // Non-zero RSV byte
        vec![5, 1, 0, 5, 1, 0, 3, 0],                  // Empty domain name
        vec![5, 1, 0, 5, 1, 0, 3, 1, 255, 0, 80],      // Non-UTF-8
        vec![5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, 0, 0], // Zero port for CONNECT
        vec![5, 1, 0, 5, 1, 0, 4, 0],                  // Truncated address
    ] {
        let (mut client, mut incoming) = duplex(1024);
        client.write_all(&request).await.unwrap();
        client.shutdown().await.unwrap();
        assert!(server::accept(&mut incoming).await.is_err());
    }
}

async fn controls() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (server, _) = listener.accept().await.unwrap();
    (client, server)
}

#[tokio::test]
async fn udp_filters_fragments_and_foreign_ports_then_ends_with_control() {
    tokio::time::timeout(Duration::from_secs(2), async {
        let (mut control, incoming) = controls().await;
        let association = UdpAssociation::bind(
            incoming,
            "127.0.0.1:0".parse().unwrap(),
            &Target {
                host: "0.0.0.0".into(),
                port: 0,
            },
        )
        .await
        .unwrap();
        let mut response = [0; 10];
        control.read_exact(&mut response).await.unwrap();
        assert_eq!(&response[..4], &[5, 0, 0, 1]);
        let address = SocketAddr::new(
            std::net::Ipv4Addr::LOCALHOST.into(),
            u16::from_be_bytes([response[8], response[9]]),
        );
        assert_eq!(address, association.local_addr().unwrap());
        let attacker = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = Target {
            host: "192.0.2.1".into(),
            port: 53,
        };
        let mut packet = socks5::udp_header(&target.host, target.port).unwrap();
        packet.extend_from_slice(b"dns");
        let mut fragment = packet.clone();
        fragment[2] = 1;
        attacker.send_to(&fragment, address).await.unwrap();
        client.send_to(&packet, address).await.unwrap();
        assert_eq!(
            association.recv_from().await.unwrap(),
            (target.clone(), b"dns".to_vec())
        );
        assert_eq!(
            association.client_addr(),
            Some(client.local_addr().unwrap())
        );
        // Once bound by the first valid packet, reject other UDP ports from the same IP.
        attacker.send_to(&packet, address).await.unwrap();
        client.send_to(&packet, address).await.unwrap();
        assert_eq!(association.recv_from().await.unwrap().1, b"dns");
        association.send_to(&target, b"reply").await.unwrap();
        let mut buffer = [0; 100];
        let (count, _) = client.recv_from(&mut buffer).await.unwrap();
        let (source, offset) = socks5::parse_udp(&buffer[..count]).unwrap();
        assert_eq!(source.host, target.host);
        assert_eq!(&buffer[offset..count], b"reply");
        drop(control);
        assert_eq!(
            association.recv_from().await.unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn udp_rejects_a_declared_address_different_from_tcp_peer() {
    let (mut client, incoming) = controls().await;
    let result = UdpAssociation::bind(
        incoming,
        "127.0.0.1:0".parse().unwrap(),
        &Target {
            host: "192.0.2.1".into(),
            port: 0,
        },
    )
    .await;
    assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::PermissionDenied));
    let mut response = [0; 10];
    client.read_exact(&mut response).await.unwrap();
    assert_eq!(&response[..4], &[5, 2, 0, 1]);
}

#[tokio::test]
async fn buffered_server_flushes_handshake_replies() {
    tokio::time::timeout(Duration::from_secs(1), async {
        let (mut client, incoming) = duplex(1024);
        let task = tokio::spawn(async move {
            let mut incoming = tokio::io::BufStream::new(incoming);
            let request = server::accept(&mut incoming).await.unwrap();
            server::reply(&mut incoming, Reply::Succeeded, None)
                .await
                .unwrap();
            request
        });
        socks5::connect(&mut client, "example.com", 443)
            .await
            .unwrap();
        assert_eq!(task.await.unwrap().target.host, "example.com");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn ipv6_udp_declared_port_and_empty_payload_round_trip() {
    tokio::time::timeout(Duration::from_secs(2), async {
        let listener = TcpListener::bind("[::1]:0").await.unwrap();
        let mut control = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (incoming, _) = listener.accept().await.unwrap();
        let client = UdpSocket::bind("[::1]:0").await.unwrap();
        let other = UdpSocket::bind("[::1]:0").await.unwrap();
        let association = UdpAssociation::bind(
            incoming,
            "[::]:0".parse().unwrap(),
            &Target {
                host: "::".into(),
                port: client.local_addr().unwrap().port(),
            },
        )
        .await
        .unwrap();
        let mut reply = [0; 22];
        control.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply[..4], &[5, 0, 0, 4]);
        let ip = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&reply[4..20]).unwrap());
        assert_eq!(ip, std::net::Ipv6Addr::LOCALHOST);
        let address = SocketAddr::new(ip.into(), u16::from_be_bytes([reply[20], reply[21]]));
        let packet = socks5::udp_header("example.com", 53).unwrap();
        other.send_to(&packet, address).await.unwrap();
        client.send_to(&packet, address).await.unwrap();
        let (target, payload) = association.recv_from().await.unwrap();
        assert_eq!(
            target,
            Target {
                host: "example.com".into(),
                port: 53
            }
        );
        assert!(payload.is_empty());
        association
            .send_to(
                &Target {
                    host: "::1".into(),
                    port: 53,
                },
                &[],
            )
            .await
            .unwrap();
        let mut buffer = [0; 100];
        let (count, _) = client.recv_from(&mut buffer).await.unwrap();
        let (source, offset) = socks5::parse_udp(&buffer[..count]).unwrap();
        assert_eq!(source.host, "::1");
        assert_eq!(offset, count);
    })
    .await
    .unwrap();
}
