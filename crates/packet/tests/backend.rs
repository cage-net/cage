use std::{
    net::{Ipv4Addr, Ipv6Addr},
    time::Duration,
};

use packet::{PacketBackend, Session};
use weft::runtime::{Config, Stack};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    task::JoinSet,
};

fn setup() -> (Stack, PacketBackend, JoinSet<()>) {
    setup_with_budget(32 << 20)
}

#[tokio::test]
async fn device_pool_reuses_input_and_generated_tcp_reply() {
    use weft::packet::{Control, Segment, TcpPacket, decode_tcp, encode_tcp};

    let (_io, defaults) = PacketBackend::new(1500).unwrap();
    assert!(defaults.packet_pool().is_none());
    let (mut io, backend) = PacketBackend::with_packet_pool_capacity(1500, 16).unwrap();
    let pool = backend.packet_pool().unwrap();
    let syn = TcpPacket {
        source: "192.0.2.1:40000".parse().unwrap(),
        destination: "203.0.113.5:443".parse().unwrap(),
        segment: Segment {
            sequence: 41,
            control: Control::Syn,
            window: 8192,
            ..Default::default()
        },
    };
    let input = pool.copy_from_slice(&encode_tcp(&syn, 1500).unwrap());
    io.input.send(input).await.unwrap();
    let output = tokio::time::timeout(Duration::from_secs(2), io.output.recv())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let reply = decode_tcp(&output).unwrap();
    assert_eq!(reply.segment.control, Control::Syn);
    assert_eq!(reply.segment.acknowledgement, Some(42));
    pool.recycle(output);
    assert!(pool.statistics().returned >= 2);
    let hits = pool.statistics().hits;
    let _next = pool.acquire(80);
    assert_eq!(pool.statistics().hits, hits + 1);
}

fn setup_with_budget(bytes: usize) -> (Stack, PacketBackend, JoinSet<()>) {
    let config = Config {
        ipv4: Some(Ipv4Addr::new(192, 0, 2, 1)),
        ipv6: Some(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
        packet_queue: 4,
        ..Default::default()
    };
    let (client, io) = Stack::new(config).unwrap();
    let (backend_io, backend) = PacketBackend::with_udp_budget(1280, true, bytes).unwrap();
    let mut output = io.outgoing;
    let input = backend_io.input;
    let mut tasks = JoinSet::new();
    tasks.spawn(async move {
        while let Some(packet) = output.recv().await {
            if input.send(packet).await.is_err() {
                break;
            }
        }
    });
    let mut output = backend_io.output;
    let input = io.incoming;
    tasks.spawn(async move {
        while let Some(Ok(packet)) = output.recv().await {
            if input.send(packet).await.is_err() {
                break;
            }
        }
    });
    (client, backend, tasks)
}

#[tokio::test]
async fn transparent_udp_errors_follow_session_owner_and_preserve_data() {
    use weft::{
        icmp::{self, ErrorKind, FeedbackKind},
        udp::{self, Datagram},
    };
    for v6 in [false, true] {
        let (mut packets, mut backend) = PacketBackend::new(1500).unwrap();
        let data = Datagram {
            source: if v6 {
                "[2001:db8::1]:40000"
            } else {
                "192.0.2.1:40000"
            }
            .parse()
            .unwrap(),
            destination: if v6 {
                "[2001:db8:1::5]:53"
            } else {
                "203.0.113.5:53"
            }
            .parse()
            .unwrap(),
            payload: b"request".to_vec().into(),
        };
        let request = udp::encode(&data, 1500).unwrap();
        packets.input.send(request.clone()).await.unwrap();
        let Session::Udp(mut session) = backend.accept().await.unwrap() else {
            panic!("UDP expected")
        };
        assert_eq!(session.recv().await.unwrap(), b"request");
        session.send(vec![7; 1400]).await.unwrap();
        let sent = packets.output.recv().await.unwrap().unwrap();
        let error = icmp::error_reply(&sent, ErrorKind::PacketTooBig { mtu: 1280 }, 1280, None)
            .unwrap()
            .unwrap();
        packets.input.send(error).await.unwrap();
        let feedback = tokio::time::timeout(Duration::from_secs(1), session.recv_error())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(feedback.kind, FeedbackKind::PacketTooBig { mtu: 1280 });
        assert_eq!(feedback.local, data.destination);
        assert_eq!(feedback.remote, data.source);
        assert!(session.take_error().unwrap().is_none());
        session.send(vec![9; 4000]).await.unwrap();
        let mut reassembly = weft::ip::Reassembler::new(Default::default());
        loop {
            let fragment = packets.output.recv().await.unwrap().unwrap();
            assert!(fragment.len() <= 1280);
            if let Some(packet) = reassembly.ingest(Duration::ZERO, &fragment).unwrap() {
                assert_eq!(udp::decode(&packet).unwrap().payload.as_ref(), &[9; 4000]);
                break;
            }
        }
        drop(session);
        packets.input.send(request).await.unwrap();
        let Session::Udp(mut reopened) = backend.accept().await.unwrap() else {
            panic!("UDP expected")
        };
        assert_eq!(reopened.recv().await.unwrap(), b"request");
        // The old session's token, path state, and notifications are reclaimed; reusing the 4-tuple does not inherit stale feedback.
        let stale = icmp::error_reply(&sent, ErrorKind::PortUnreachable, 1280, None)
            .unwrap()
            .unwrap();
        packets.input.send(stale).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(10), reopened.recv_error())
                .await
                .is_err()
        );
        reopened.send(vec![7; 1400]).await.unwrap();
        let packet = packets.output.recv().await.unwrap().unwrap();
        assert!(packet.len() > 1280);
        let error = icmp::error_reply(&packet, ErrorKind::PortUnreachable, 1280, None)
            .unwrap()
            .unwrap();
        packets.input.send(error).await.unwrap();
        assert!(matches!(
            reopened.recv_error().await.unwrap().kind,
            FeedbackKind::Unreachable { .. }
        ));
    }
}

#[tokio::test]
async fn tcp_sessions_keep_original_destination_and_support_half_close() {
    for target in ["203.0.113.5:443", "[2001:db8:1::5]:443"] {
        let (client, mut backend, _tasks) = setup();
        let target = target.parse().unwrap();
        let accepting = tokio::spawn(async move {
            let Session::Tcp {
                source,
                destination,
                mut stream,
            } = backend.accept().await.unwrap()
            else {
                panic!("TCP expected")
            };
            assert_eq!(destination, target);
            assert_eq!(source.is_ipv4(), target.is_ipv4());
            let mut actual = Vec::new();
            stream.read_to_end(&mut actual).await.unwrap();
            assert_eq!(actual, vec![0x5a; 65536]);
            stream
                .write_all(b"response after half close")
                .await
                .unwrap();
            stream.shutdown().await.unwrap();
            // Keep the backend alive until the FIN is reliably sent and the peer finishes reading.
            (backend, stream)
        });
        let mut stream = client.connect(target).await.unwrap();
        stream.write_all(&[0x5a; 65536]).await.unwrap();
        stream.shutdown().await.unwrap();
        let mut actual = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut actual))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(actual, b"response after half close");
        let _guard = accepting.await.unwrap();
    }
}

#[tokio::test]
async fn udp_session_boundaries_empty_payload_and_reply_addresses() {
    for target in ["203.0.113.5:53", "[2001:db8:1::5]:53"] {
        let (client, mut backend, _tasks) = setup();
        let target = target.parse().unwrap();
        let socket = client.udp_socket().unwrap();
        socket.send_to(b"", target).await.unwrap();
        let Session::Udp(mut session) = backend.accept().await.unwrap() else {
            panic!("UDP expected")
        };
        assert_eq!(session.destination, target);
        assert_eq!(session.recv().await, Some(Vec::new()));
        session.send(Vec::new()).await.unwrap();
        assert_eq!(socket.recv_from().await.unwrap(), (Vec::new(), target));
        socket.send_to(b"next", target).await.unwrap();
        assert_eq!(session.recv().await, Some(b"next".to_vec()));
        session.replier().send(b"reply".to_vec()).await.unwrap();
        assert_eq!(
            socket.recv_from().await.unwrap(),
            (b"reply".to_vec(), target)
        );
        // A single oversized invalid datagram must not terminate the reply task for all sessions.
        assert_eq!(
            session.send(vec![0; 65536]).await.unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
        session.send(b"still alive".to_vec()).await.unwrap();
        assert_eq!(
            socket.recv_from().await.unwrap(),
            (b"still alive".to_vec(), target)
        );
    }
}

#[tokio::test]
async fn dropping_backend_terminates_external_stream_handles() {
    let (client, mut backend, _tasks) = setup();
    let target = "203.0.113.5:443".parse().unwrap();
    let (stream, session) = tokio::join!(client.connect(target), backend.accept());
    let _client = stream.unwrap();
    let Session::Tcp { mut stream, .. } = session.unwrap() else {
        panic!("TCP expected")
    };
    drop(backend);
    let error = stream.read_u8().await.unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
}

#[tokio::test]
async fn udp_large_datagrams_are_fragmented_and_reassembled_both_ways() {
    for target in ["203.0.113.5:53", "[2001:db8:1::5]:53"] {
        let (client, mut backend, _tasks) = setup();
        let target = target.parse().unwrap();
        let socket = client.udp_socket().unwrap();
        let expected: Vec<u8> = (0..64000).map(|i| (i * 13 + i / 127) as u8).collect();
        socket.send_to(&expected, target).await.unwrap();
        let Session::Udp(mut session) =
            tokio::time::timeout(Duration::from_secs(2), backend.accept())
                .await
                .unwrap()
                .unwrap()
        else {
            panic!("UDP expected")
        };
        assert_eq!(session.recv().await.unwrap(), expected);
        session.send(expected.clone()).await.unwrap();
        let (reply, source) = tokio::time::timeout(Duration::from_secs(2), socket.recv_from())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(source, target);
        assert_eq!(reply, expected);
    }
}

#[tokio::test]
async fn udp_global_queue_budget_is_released_by_receive_and_session_drop() {
    let (client, mut backend, _tasks) = setup_with_budget(4);
    let socket = client.udp_socket().unwrap();
    socket
        .send_to(b"abc", "203.0.113.5:51".parse().unwrap())
        .await
        .unwrap();
    let Session::Udp(mut one) = backend.accept().await.unwrap() else {
        panic!("UDP expected")
    };
    socket
        .send_to(b"def", "203.0.113.5:52".parse().unwrap())
        .await
        .unwrap();
    socket
        .send_to(b"", "203.0.113.5:52".parse().unwrap())
        .await
        .unwrap();
    let Session::Udp(mut two) = backend.accept().await.unwrap() else {
        panic!("UDP expected")
    };
    assert_eq!(two.recv().await, Some(Vec::new()));
    assert_eq!(one.recv().await, Some(b"abc".to_vec()));
    socket
        .send_to(b"def", "203.0.113.5:52".parse().unwrap())
        .await
        .unwrap();
    assert_eq!(two.recv().await, Some(b"def".to_vec()));
    socket
        .send_to(b"ghi", "203.0.113.5:53".parse().unwrap())
        .await
        .unwrap();
    let Session::Udp(three) = backend.accept().await.unwrap() else {
        panic!("UDP expected")
    };
    drop(three);
    socket
        .send_to(b"jkl", "203.0.113.5:54".parse().unwrap())
        .await
        .unwrap();
    let Session::Udp(mut four) = backend.accept().await.unwrap() else {
        panic!("UDP expected")
    };
    assert_eq!(four.recv().await, Some(b"jkl".to_vec()));
}
