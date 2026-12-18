mod common;

use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use bytes::Bytes;
use weft::{
    runtime::{Config, PacketIo, Stack},
    udp::{self, Datagram},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    task::JoinSet,
};

fn config(host: u8, queue: usize) -> Config {
    let mut config = Config {
        ipv4: Some(Ipv4Addr::new(192, 0, 2, host)),
        ipv6: Some(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, host as u16)),
        packet_queue: queue,
        ..Config::default()
    };
    config.tcp.send_capacity = 8192;
    config.tcp.receive_capacity = 8192;
    config.tcp.keep_alive = None;
    config
}

#[tokio::test(start_paused = true)]
async fn queued_tcp_segments_merge_cumulative_ack_but_keep_gap_feedback() {
    use weft::packet::{self, Control, Segment, TcpPacket};

    // Consecutive full-sized segments coalesce into one cumulative ACK at batch end, flushing early on the 16th segment merge cap;
    // immediate-ACK mode and out-of-order feedback still emit per segment.
    for (delay, gap, count, expected) in [
        (0, false, 4, vec![2001, 3001, 4001, 5001]),
        (40, false, 20, vec![17001, 21001]),
        (40, true, 4, vec![1001; 4]),
    ] {
        let mut cfg = config(1, 32);
        cfg.tcp.ack_delay = Duration::from_millis(delay);
        cfg.tcp.receive_capacity = 64 << 10;
        let (stack, mut device) = Stack::new(cfg).unwrap();
        let local = "192.0.2.1:443".parse().unwrap();
        stack.listen(local).unwrap();
        let mut peer = TcpPacket {
            source: "192.0.2.2:40000".parse().unwrap(),
            destination: local,
            segment: Segment {
                sequence: 1000,
                control: Control::Syn,
                window: 65535,
                ..Segment::default()
            },
        };
        device
            .incoming
            .send(packet::encode_tcp(&peer, 1280).unwrap())
            .await
            .unwrap();
        let syn_ack = packet::decode_tcp(&device.outgoing.recv().await.unwrap()).unwrap();
        peer.segment.control = Control::None;
        peer.segment.sequence = 1001;
        peer.segment.acknowledgement = Some(syn_ack.segment.sequence.wrapping_add(1));
        device
            .incoming
            .send(packet::encode_tcp(&peer, 1280).unwrap())
            .await
            .unwrap();
        let _stream = stack.accept().await.unwrap();

        // Enqueue the entire burst from the same task so the driver cannot process packets one by one across task yields.
        for index in 0..count {
            peer.segment.sequence = 1001 + (index + u32::from(gap)) * 1000;
            peer.segment.payload = Bytes::from(vec![7; 1000]);
            device
                .incoming
                .try_send(packet::encode_tcp(&peer, 1280).unwrap())
                .unwrap();
        }
        tokio::task::yield_now().await;
        let mut acknowledgements = Vec::new();
        while let Ok(bytes) = device.outgoing.try_recv() {
            let reply = packet::decode_tcp(&bytes).unwrap();
            acknowledgements.push(reply.segment.acknowledgement.unwrap());
        }
        assert_eq!(acknowledgements, expected, "delay={delay}, gap={gap}");
        stack.close();
    }
}

#[tokio::test(start_paused = true)]
async fn pacing_and_delayed_ack_deadlines_drive_without_manual_wakes() {
    let mut one = config(1, 1);
    one.tcp.pacing = true;
    one.tcp.ack_delay = Duration::from_millis(40);
    let mut two = config(2, 1);
    two.tcp.pacing = true;
    two.tcp.ack_delay = Duration::from_millis(40);
    let pair = Pair::new(one, two);
    let target = "192.0.2.2:443".parse().unwrap();
    pair.two.listen(target).unwrap();
    let (client, server) = tokio::join!(pair.one.connect(target), pair.two.accept());
    let mut client = client.unwrap();
    let mut server = server.unwrap();
    client.write_all(&[1]).await.unwrap();
    while pair.two.diagnostics().buffered_bytes == 0 {
        tokio::task::yield_now().await;
    }
    tokio::time::advance(Duration::from_millis(39)).await;
    tokio::task::yield_now().await;
    assert_eq!(pair.one.diagnostics().buffered_bytes, 1);
    tokio::time::advance(Duration::from_millis(2)).await;
    tokio::time::timeout(Duration::from_millis(10), async {
        while pair.one.diagnostics().buffered_bytes != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let serving = tokio::spawn(async move {
        let mut actual = Vec::new();
        server.read_to_end(&mut actual).await.unwrap();
        assert_eq!(actual.len(), 8193);
        assert_eq!(actual[0], 1);
        assert_eq!(&actual[1..], &[7; 8192]);
        server.write_all(b"done").await.unwrap();
        server.shutdown().await.unwrap();
    });
    tokio::time::timeout(Duration::from_secs(3), async {
        client.write_all(&[7; 8192]).await.unwrap();
        client.shutdown().await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, b"done");
        serving.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn ipv4_prefix_context_delivers_broadcast_udp_without_error_or_echo_replies() {
    let mut cfg = config(1, 8);
    cfg.ipv4_prefixes = vec![("192.0.2.0".parse().unwrap(), 24)];
    let (stack, mut device) = Stack::new(cfg).unwrap();
    let socket = stack.bind_udp("0.0.0.0:53".parse().unwrap()).unwrap();
    let datagram = Datagram {
        source: "192.0.2.2:40000".parse().unwrap(),
        destination: "192.0.2.255:53".parse().unwrap(),
        payload: Bytes::from_static(b"broadcast"),
    };
    device
        .incoming
        .send(udp::encode(&datagram, 1280).unwrap())
        .await
        .unwrap();
    assert_eq!(
        socket.recv_from().await.unwrap(),
        (b"broadcast".to_vec(), datagram.source)
    );
    let mut unbound = datagram.clone();
    unbound.destination.set_port(54);
    device
        .incoming
        .send(udp::encode(&unbound, 1280).unwrap())
        .await
        .unwrap();
    let mut spoofed = datagram;
    spoofed.source.set_ip("192.0.2.255".parse().unwrap());
    spoofed.destination = "192.0.2.1:54".parse().unwrap();
    device
        .incoming
        .send(udp::encode(&spoofed, 1280).unwrap())
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(10), device.outgoing.recv())
            .await
            .is_err()
    );
    assert_eq!(
        stack
            .connect("192.0.2.255:443".parse().unwrap())
            .await
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::AddrNotAvailable
    );
    let mut bad = config(1, 8);
    bad.ipv4_prefixes = vec![(Ipv4Addr::UNSPECIFIED, 33)];
    assert!(Stack::new(bad).is_err());
    // Point-to-point /31 and host /32 prefixes must not misclassify valid endpoint addresses as broadcast.
    for prefix in [31, 32] {
        let mut cfg = config(1, 8);
        cfg.ipv4_prefixes = vec![("192.0.2.0".parse().unwrap(), prefix)];
        let (other, _) = Stack::new(cfg).unwrap();
        assert!(other.bind_udp("192.0.2.1:53".parse().unwrap()).is_ok());
        other.close();
    }
    stack.close();
}

#[tokio::test(start_paused = true)]
async fn ipv6_malformed_option_and_incomplete_first_header_emit_parameter_errors() {
    for mode in 0..5 {
        let first_fragment = matches!(mode, 1 | 3 | 4);
        let (stack, mut device) = Stack::new(config(1, 8)).unwrap();
        let datagram = Datagram {
            source: "[2001:db8::2]:40000".parse().unwrap(),
            destination: "[2001:db8::1]:53".parse().unwrap(),
            payload: Bytes::from(vec![7; 4000]),
        };
        let mut original = if first_fragment {
            let mut packet = udp::encode_fragments(&datagram, 1280, 42)
                .unwrap()
                .remove(0);
            if mode == 1 {
                packet.truncate(56);
                packet[40] = 6;
            } else if mode == 3 {
                packet.truncate(56);
                packet[40] = 60;
                packet[48..56].copy_from_slice(&[17, 3, 0, 0, 0, 0, 0, 0]);
            } else {
                packet[40] = 60;
                packet.splice(48..48, [17, 0, 0x22, 20, 0, 0, 0, 0]);
            }
            packet
        } else {
            let mut packet = udp::encode(&datagram, 65575).unwrap();
            packet[6] = 60;
            if mode == 2 {
                packet.truncate(40);
                packet.extend_from_slice(&[17, 3, 0, 0, 0, 0, 0, 0]);
            } else {
                packet.splice(40..40, [17, 0, 0x22, 20, 0, 0, 0, 0]);
            }
            packet
        };
        let length = (original.len() - 40) as u16;
        original[4..6].copy_from_slice(&length.to_be_bytes());
        device.incoming.send(original.clone()).await.unwrap();
        let reply = device.outgoing.recv().await.unwrap();
        let (code, pointer) = match mode {
            1 | 3 => (3, 0u32),
            2 => (0, 41),
            4 => (0, 51),
            _ => (0, 43),
        };
        assert_eq!(&reply[40..42], &[4, code]);
        assert_eq!(&reply[44..48], &pointer.to_be_bytes());
        assert_eq!(&reply[48..], &original[..reply.len() - 48]);
        assert_eq!(stack.ip_diagnostics().bytes, 0);
        stack.close();
    }
}

#[tokio::test(start_paused = true)]
async fn transparent_sender_shares_socket_limit_and_does_not_steal_receive_binding() {
    let mut cfg = config(1, 8);
    cfg.transparent = true;
    cfg.udp_sockets = 2;
    let (stack, mut device) = Stack::new(cfg).unwrap();
    let local = "192.0.2.1:53".parse().unwrap();
    let peer = "192.0.2.2:40000".parse().unwrap();
    let bound = stack.bind_udp(local).unwrap();
    let sender = stack.datagram_sender(local, peer).unwrap();
    assert!(stack.datagram_sender(local, peer).is_err());
    sender.send(b"reply").await.unwrap();
    assert_eq!(
        udp::decode(&device.outgoing.recv().await.unwrap())
            .unwrap()
            .source,
        local
    );
    drop(sender);
    let _reused = stack.datagram_sender(local, peer).unwrap();
    device
        .incoming
        .send(
            udp::encode(
                &Datagram {
                    source: peer,
                    destination: local,
                    payload: Bytes::from_static(b"bound"),
                },
                1280,
            )
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bound.recv_from().await.unwrap(), (b"bound".to_vec(), peer));
    stack.close();
}

#[tokio::test(start_paused = true)]
async fn ipv4_bad_options_return_parameter_problem_with_error_suppression() {
    use weft::icmp::{self, FeedbackKind};
    for mode in 0..7 {
        let mut cfg = config(1, 8);
        cfg.transparent = true;
        cfg.icmp_errors = mode != 1;
        let (stack, mut device) = Stack::new(cfg).unwrap();
        let datagram = Datagram {
            source: "192.0.2.2:40000".parse().unwrap(),
            destination: "192.0.2.1:53".parse().unwrap(),
            payload: Bytes::from_static(b"quoted bytes"),
        };
        let mut original = udp::encode(&datagram, 1280).unwrap();
        original.splice(20..20, [0x82, 1, 0, 0]);
        if mode == 6 {
            original[24] = 3;
        }
        let length = original.len() as u16;
        original[0] = 0x46;
        original[2..4].copy_from_slice(&length.to_be_bytes());
        match mode {
            3 => {
                original[6..8].copy_from_slice(&1u16.to_be_bytes());
            }
            4 => original[16..20].copy_from_slice(&Ipv4Addr::BROADCAST.octets()),
            5 => original[12..16].copy_from_slice(&Ipv4Addr::UNSPECIFIED.octets()),
            6 => original[9] = 1,
            _ => (),
        }
        common::ipv4(&mut original);
        if mode == 2 {
            original[10] ^= 1;
        }
        device.incoming.send(original.clone()).await.unwrap();
        tokio::task::yield_now().await;
        if mode == 0 {
            let reply = device.outgoing.recv().await.unwrap();
            assert_eq!(
                icmp::decode_error(&reply).unwrap().unwrap().kind,
                FeedbackKind::ParameterProblem {
                    code: 0,
                    pointer: 21
                }
            );
            assert_eq!(&reply[28..], original);
        }
        assert!(device.outgoing.try_recv().is_err(), "mode {mode}");
        stack.close();
    }
}

#[tokio::test(start_paused = true)]
async fn tcp_soft_error_wait_is_independent_cancel_safe_and_wakes_on_stop_or_reset() {
    use std::{future::Future, task::Poll};
    use weft::{
        icmp::{self, ErrorKind, FeedbackKind},
        packet::{self, Control, Segment, TcpPacket},
    };
    for v6 in [false, true] {
        for reset in [false, true] {
            let (stack, mut device) = Stack::new(config(1, 8)).unwrap();
            let target = if v6 {
                "[2001:db8::2]:443"
            } else {
                "192.0.2.2:443"
            }
            .parse()
            .unwrap();
            let dialing = stack.clone();
            let connecting = tokio::spawn(async move { dialing.connect(target).await.unwrap() });
            let syn = packet::decode_tcp(&device.outgoing.recv().await.unwrap()).unwrap();
            let mut peer = TcpPacket {
                source: syn.destination,
                destination: syn.source,
                segment: Segment {
                    sequence: 1000,
                    acknowledgement: Some(syn.segment.sequence.wrapping_add(1)),
                    control: Control::Syn,
                    window: 65535,
                    ..Segment::default()
                },
            };
            device
                .incoming
                .send(packet::encode_tcp(&peer, 1280).unwrap())
                .await
                .unwrap();
            let mut stream = connecting.await.unwrap();
            let ack = device.outgoing.recv().await.unwrap();
            assert!(packet::decode_tcp(&ack).unwrap().segment.payload.is_empty());
            stream.write_all(b"reliable bytes").await.unwrap();
            let data = device.outgoing.recv().await.unwrap();
            // After cancelling a registered waiter, the error remains readable by the next wait.
            let mut cancelled = Box::pin(stream.recv_error());
            std::future::poll_fn(|cx| {
                assert!(cancelled.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            drop(cancelled);
            let first = icmp::error_reply(&data, ErrorKind::ReassemblyTimeExceeded, 1280, None)
                .unwrap()
                .unwrap();
            let later = icmp::error_reply(&data, ErrorKind::PortUnreachable, 1280, None)
                .unwrap()
                .unwrap();
            device.incoming.send(first).await.unwrap();
            device.incoming.send(later).await.unwrap();
            let feedback = stream.recv_error().await.unwrap();
            assert_eq!(feedback.kind, FeedbackKind::TimeExceeded { code: 1 });
            assert_eq!(feedback.remote, target);
            assert!(stream.take_error().unwrap().is_none());
            // Normal ACKs and replies are still delivered; reading data does not consume error notifications, and errors do not fail reads/writes.
            let sent = packet::decode_tcp(&data).unwrap();
            peer.segment.control = Control::None;
            peer.segment.sequence = 1001;
            peer.segment.acknowledgement = Some(
                sent.segment
                    .sequence
                    .wrapping_add(sent.segment.payload.len() as u32),
            );
            peer.segment.payload = Bytes::from_static(b"reply");
            device
                .incoming
                .send(packet::encode_tcp(&peer, 1280).unwrap())
                .await
                .unwrap();
            let mut bytes = [0; 5];
            stream.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"reply");
            let mut waiting = Box::pin(stream.recv_error());
            let mut another_waiter = Box::pin(stream.recv_error());
            std::future::poll_fn(|cx| {
                assert!(waiting.as_mut().poll(cx).is_pending());
                assert!(another_waiter.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            if reset {
                peer.segment.sequence = 1006;
                peer.segment.control = Control::Rst;
                peer.segment.payload = Bytes::new();
                device
                    .incoming
                    .send(packet::encode_tcp(&peer, 1280).unwrap())
                    .await
                    .unwrap();
            } else {
                stack.close();
            }
            let error = tokio::time::timeout(Duration::from_secs(1), waiting)
                .await
                .unwrap()
                .unwrap_err();
            let another_error = tokio::time::timeout(Duration::from_secs(1), another_waiter)
                .await
                .unwrap()
                .unwrap_err();
            assert_eq!(another_error.kind(), error.kind());
            if reset {
                assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
            }
            stack.close();
        }
    }
}

#[tokio::test(start_paused = true)]
async fn udp_feedback_updates_next_datagram_fragments_expires_and_preserves_data_api() {
    use weft::{
        icmp::{self, ErrorKind, FeedbackKind},
        ip,
    };
    for v6 in [false, true] {
        let mut cfg = config(1, 1);
        cfg.tcp.mtu = 1500;
        let (stack, mut device) = Stack::new(cfg).unwrap();
        let local: SocketAddr = if v6 {
            "[2001:db8::1]:2000"
        } else {
            "192.0.2.1:2000"
        }
        .parse()
        .unwrap();
        let remote: SocketAddr = if v6 {
            "[2001:db8::2]:53"
        } else {
            "192.0.2.2:53"
        }
        .parse()
        .unwrap();
        let socket = stack.bind_udp(local).unwrap();
        socket.send_to(&[7; 1400], remote).await.unwrap();
        let original = device.outgoing.recv().await.unwrap();
        let error = icmp::error_reply(&original, ErrorKind::PacketTooBig { mtu: 1280 }, 1280, None)
            .unwrap()
            .unwrap();
        device.incoming.send(error).await.unwrap();
        let feedback = socket.recv_error().await.unwrap();
        assert_eq!(feedback.kind, FeedbackKind::PacketTooBig { mtu: 1280 });
        assert_eq!(feedback.remote, remote);
        assert_eq!(socket.path_mtu(remote).unwrap(), 1280);
        assert!(socket.take_error().unwrap().is_none());
        socket.send_to(&[9; 4000], remote).await.unwrap();
        let mut reassembler = ip::Reassembler::new(ip::Limits::default());
        loop {
            let packet = device.outgoing.recv().await.unwrap();
            assert!(packet.len() <= 1280);
            if let Some(assembled) = reassembler.ingest(Duration::ZERO, &packet).unwrap() {
                let data = udp::decode(&assembled).unwrap();
                assert_eq!(data.payload.as_ref(), &[9; 4000]);
                break;
            }
        }
        // Errors are independent of the data path; subsequent ordinary ingress packets remain readable.
        device
            .incoming
            .send(
                udp::encode(
                    &Datagram {
                        source: remote,
                        destination: local,
                        payload: Bytes::from_static(b"reply"),
                    },
                    1500,
                )
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            socket.recv_from().await.unwrap(),
            (b"reply".to_vec(), remote)
        );
        tokio::time::advance(Duration::from_secs(600)).await;
        assert_eq!(socket.path_mtu(remote).unwrap(), 1500);
        stack.close();
    }
}

#[tokio::test]
async fn udp_feedback_ignores_unsent_queue_cancelled_sends_and_closed_socket_receipts() {
    use weft::icmp::{self, ErrorKind};
    let mut cfg = config(1, 1);
    cfg.udp_send_packets = 1;
    let (stack, mut device) = Stack::new(cfg).unwrap();
    let local = "192.0.2.1:2000".parse().unwrap();
    let remote = "192.0.2.2:53".parse().unwrap();
    let socket = stack.bind_udp(local).unwrap();
    socket.send_to(b"first", remote).await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while device.outgoing.is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    socket.send_to(b"queued", remote).await.unwrap();
    assert!(
        tokio::time::timeout(
            Duration::from_millis(10),
            socket.send_to(b"cancelled", remote)
        )
        .await
        .is_err()
    );
    for payload in [b"queued".as_slice(), b"cancelled".as_slice()] {
        let original = udp::encode(
            &Datagram {
                source: local,
                destination: remote,
                payload: Bytes::copy_from_slice(payload),
            },
            1280,
        )
        .unwrap();
        device
            .incoming
            .send(
                icmp::error_reply(&original, ErrorKind::PortUnreachable, 1280, None)
                    .unwrap()
                    .unwrap(),
            )
            .await
            .unwrap();
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(10), socket.recv_error())
            .await
            .is_err()
    );
    let first = device.outgoing.recv().await.unwrap();
    let second = device.outgoing.recv().await.unwrap();
    assert_eq!(udp::decode(&second).unwrap().payload.as_ref(), b"queued");
    let error = icmp::error_reply(&first, ErrorKind::PortUnreachable, 1280, None)
        .unwrap()
        .unwrap();
    device.incoming.send(error.clone()).await.unwrap();
    assert_eq!(socket.recv_error().await.unwrap().remote, remote);
    // Receipts from a closed socket must not affect a later socket reusing the same address.
    let stale = icmp::error_reply(&second, ErrorKind::PortUnreachable, 1280, None)
        .unwrap()
        .unwrap();
    drop(socket);
    let socket = stack.bind_udp(local).unwrap();
    device.incoming.send(stale).await.unwrap();
    device.incoming.send(error).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(10), socket.recv_error())
            .await
            .is_err()
    );
    stack.close();
    assert_eq!(
        socket.recv_error().await.unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
}

#[tokio::test]
async fn udp_first_fragment_feedback_changes_next_fragment_batch() {
    use weft::icmp::{self, ErrorKind};
    for v6 in [false, true] {
        let mut cfg = config(1, 16);
        cfg.tcp.mtu = 1500;
        let (stack, mut device) = Stack::new(cfg).unwrap();
        let local = if v6 {
            "[2001:db8::1]:2000"
        } else {
            "192.0.2.1:2000"
        }
        .parse()
        .unwrap();
        let remote = if v6 {
            "[2001:db8::2]:53"
        } else {
            "192.0.2.2:53"
        }
        .parse()
        .unwrap();
        let socket = stack.bind_udp(local).unwrap();
        socket.send_to(&[6; 4000], remote).await.unwrap();
        let first = device.outgoing.recv().await.unwrap();
        for _ in 0..2 {
            device.outgoing.recv().await.unwrap();
        }
        let error = icmp::error_reply(&first, ErrorKind::PacketTooBig { mtu: 1280 }, 1280, None)
            .unwrap()
            .unwrap();
        device.incoming.send(error).await.unwrap();
        socket.recv_error().await.unwrap();
        socket.send_to(&[8; 1400], remote).await.unwrap();
        for _ in 0..2 {
            assert!(device.outgoing.recv().await.unwrap().len() <= 1280);
        }
        stack.close();
    }
}

#[tokio::test]
async fn udp_error_slot_preserves_first_error_and_notifies_after_cancelled_wait() {
    use weft::icmp::{self, ErrorKind};
    let (stack, mut device) = Stack::new(config(1, 16)).unwrap();
    let socket = stack.bind_udp("192.0.2.1:2000".parse().unwrap()).unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(1), socket.recv_error())
            .await
            .is_err()
    );
    let mut errors = Vec::new();
    for port in [50, 51, 52] {
        let remote = SocketAddr::new("192.0.2.2".parse().unwrap(), port);
        socket.send_to(b"probe", remote).await.unwrap();
        let sent = device.outgoing.recv().await.unwrap();
        errors.push(
            icmp::error_reply(&sent, ErrorKind::PortUnreachable, 1280, None)
                .unwrap()
                .unwrap(),
        );
    }
    for error in &errors {
        device.incoming.send(error.clone()).await.unwrap();
    }
    // Use a data packet on the same ingress queue as a barrier confirming the three preceding errors were processed.
    device
        .incoming
        .send(
            udp::encode(
                &Datagram {
                    source: "192.0.2.2:53".parse().unwrap(),
                    destination: "192.0.2.1:2000".parse().unwrap(),
                    payload: Bytes::new(),
                },
                1280,
            )
            .unwrap(),
        )
        .await
        .unwrap();
    socket.recv_from().await.unwrap();
    assert_eq!(socket.take_error().unwrap().unwrap().remote.port(), 50);
    assert!(socket.take_error().unwrap().is_none());
    // Notifications dropped due to a full slot still consume their receipt so duplicate quotes cannot reappear after draining.
    device.incoming.send(errors[1].clone()).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(10), socket.recv_error())
            .await
            .is_err()
    );
    stack.close();
}

#[tokio::test]
async fn transparent_udp_feedback_changes_reply_path_without_bound_socket() {
    use weft::icmp::{self, ErrorKind};
    let mut cfg = config(1, 8);
    cfg.transparent = true;
    cfg.capture_udp = true;
    cfg.tcp.mtu = 1500;
    let (stack, mut device) = Stack::new(cfg).unwrap();
    let reply = Datagram {
        source: "203.0.113.99:53".parse().unwrap(),
        destination: "198.51.100.7:1000".parse().unwrap(),
        payload: Bytes::from(vec![7; 1400]),
    };
    stack.send_datagram(&reply).await.unwrap();
    let original = device.outgoing.recv().await.unwrap();
    device
        .incoming
        .send(
            icmp::error_reply(&original, ErrorKind::PacketTooBig { mtu: 1000 }, 1280, None)
                .unwrap()
                .unwrap(),
        )
        .await
        .unwrap();
    // Captured data for the original target acts as a barrier confirming the error was processed without creating another socket.
    let probe = Datagram {
        source: reply.destination,
        destination: reply.source,
        payload: Bytes::new(),
    };
    device
        .incoming
        .send(udp::encode(&probe, 1500).unwrap())
        .await
        .unwrap();
    device.datagrams.as_mut().unwrap().recv().await.unwrap();
    stack.send_datagram(&reply).await.unwrap();
    assert!(device.outgoing.recv().await.unwrap().len() <= 1000);
    assert!(device.outgoing.recv().await.unwrap().len() <= 1000);
    stack.close();
}

#[tokio::test]
async fn pmtu_feedback_repairs_both_directions_through_single_packet_devices_and_metadata_credit() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use weft::{
        icmp::{self, ErrorKind},
        tcp::Congestion,
    };
    for v6 in [false, true] {
        for cc in [Congestion::Reno, Congestion::Cubic] {
            let mut first = config(1, 1);
            first.tcp.mtu = 1500;
            first.tcp.congestion = cc;
            first.limits.transmission_records = 1;
            let mut second = config(2, 1);
            second.tcp.mtu = 1500;
            second.tcp.congestion = cc;
            second.limits.transmission_records = 1;
            let (one, one_io) = Stack::new(first).unwrap();
            let (two, two_io) = Stack::new(second).unwrap();
            let dropped = Arc::new(AtomicUsize::new(0));
            let mut links = JoinSet::new();
            for (mut output, input, feedback) in [
                (
                    one_io.outgoing,
                    two_io.incoming.clone(),
                    one_io.incoming.clone(),
                ),
                (two_io.outgoing, one_io.incoming, two_io.incoming),
            ] {
                let dropped = dropped.clone();
                links.spawn(async move {
                    while let Some(packet) = output.recv().await {
                        if packet.len() > 1280 {
                            dropped.fetch_add(1, Ordering::Relaxed);
                            let error = icmp::error_reply(
                                &packet,
                                ErrorKind::PacketTooBig { mtu: 1280 },
                                1280,
                                None,
                            )
                            .unwrap()
                            .unwrap();
                            if feedback.send(error).await.is_err() {
                                return;
                            }
                        } else if input.send(packet).await.is_err() {
                            return;
                        }
                    }
                });
            }
            let address = if v6 {
                "[2001:db8::2]:443"
            } else {
                "192.0.2.2:443"
            }
            .parse()
            .unwrap();
            two.listen(address).unwrap();
            let serving = two.clone();
            let server = tokio::spawn(async move {
                let mut stream = serving.accept().await.unwrap();
                let mut actual = Vec::new();
                stream.read_to_end(&mut actual).await.unwrap();
                assert_eq!(actual, vec![7; 32768]);
                stream.write_all(&vec![9; 32768]).await.unwrap();
                stream.shutdown().await.unwrap();
            });
            tokio::time::timeout(Duration::from_secs(3), async {
                let mut stream = one.connect(address).await.unwrap();
                stream.write_all(&vec![7; 32768]).await.unwrap();
                stream.shutdown().await.unwrap();
                let mut actual = Vec::new();
                stream.read_to_end(&mut actual).await.unwrap();
                assert_eq!(actual, vec![9; 32768]);
                server.await.unwrap();
            })
            .await
            .unwrap();
            assert!(dropped.load(Ordering::Relaxed) >= 2);
            assert_eq!(
                one.recovery_statistics().rto + two.recovery_statistics().rto,
                0
            );
            one.close();
            two.close();
            links.abort_all();
            while links.join_next().await.is_some() {}
        }
    }
}

#[tokio::test]
async fn matching_icmp_refusal_wakes_tcp_connect_but_wrong_syn_sequence_does_not() {
    for v6 in [false, true] {
        let (stack, mut io) = Stack::new(config(1, 8)).unwrap();
        let target = if v6 {
            "[2001:db8::2]:443"
        } else {
            "192.0.2.2:443"
        }
        .parse()
        .unwrap();
        let mut connecting = {
            let stack = stack.clone();
            tokio::spawn(async move { stack.connect(target).await })
        };
        let syn = io.outgoing.recv().await.unwrap();
        let mut wrong = weft::packet::decode_tcp(&syn).unwrap();
        wrong.segment.sequence = wrong.segment.sequence.wrapping_add(1);
        let wrong = weft::packet::encode_tcp(&wrong, 1280).unwrap();
        let error = weft::icmp::error_reply(
            &wrong,
            weft::icmp::ErrorKind::PortUnreachable,
            1280,
            None,
        )
        .unwrap()
        .unwrap();
        io.incoming.send(error).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(10), &mut connecting)
                .await
                .is_err()
        );
        let error = weft::icmp::error_reply(
            &syn,
            weft::icmp::ErrorKind::PortUnreachable,
            1280,
            None,
        )
        .unwrap()
        .unwrap();
        io.incoming.send(error).await.unwrap();
        let result = tokio::time::timeout(Duration::from_secs(1), connecting)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            result.err().unwrap().kind(),
            io::ErrorKind::ConnectionRefused
        );
        assert_eq!(stack.diagnostics().buffered_bytes, 0);
        assert_eq!(stack.diagnostics().transmission_records, 0);
        stack.close();
    }
}

#[tokio::test(start_paused = true)]
async fn transparent_multicast_udp_keeps_original_capture_contract() {
    let mut settings = config(2, 8);
    settings.transparent = true;
    settings.capture_udp = true;
    let (stack, mut io) = Stack::new(settings).unwrap();
    for (source, destination) in [
        ("192.0.2.1:40000", "224.0.0.251:5353"),
        ("[2001:db8::1]:40000", "[ff02::fb]:5353"),
    ] {
        let datagram = Datagram {
            source: source.parse().unwrap(),
            destination: destination.parse().unwrap(),
            payload: Bytes::from_static(b"multicast capture"),
        };
        io.incoming
            .send(udp::encode(&datagram, 1280).unwrap())
            .await
            .unwrap();
        assert_eq!(
            io.datagrams.as_mut().unwrap().recv().await.unwrap(),
            datagram
        );
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(1), io.outgoing.recv())
            .await
            .is_err()
    );
    stack.close();
}

#[tokio::test(start_paused = true)]
async fn unknown_protocol_reports_original_ipv4_protocol_or_ipv6_pointer() {
    for (v6, protocol) in [(false, 99), (false, 59), (false, 58), (true, 99)] {
        let (stack, mut io) = Stack::new(config(2, 8)).unwrap();
        let datagram = Datagram {
            source: if v6 {
                "[2001:db8::1]:40000"
            } else {
                "192.0.2.1:40000"
            }
            .parse()
            .unwrap(),
            destination: if v6 {
                "[2001:db8::2]:44999"
            } else {
                "192.0.2.2:44999"
            }
            .parse()
            .unwrap(),
            payload: Bytes::from_static(b"protocol"),
        };
        let mut packet = udp::encode(&datagram, 1280).unwrap();
        if v6 {
            packet[6] = protocol;
        } else {
            packet[9] = protocol;
            common::ipv4(&mut packet[..]);
        }
        io.incoming.send(packet.clone()).await.unwrap();
        let reply = io.outgoing.recv().await.unwrap();
        let header = if v6 { 40 } else { 20 };
        assert_eq!(
            &reply[header..header + 2],
            if v6 { &[4, 1] } else { &[3, 2] }
        );
        assert_eq!(&reply[header + 8..], packet);
        if v6 {
            assert_eq!(&reply[44..48], &6u32.to_be_bytes());
        }
        stack.close();
    }
}

#[tokio::test(start_paused = true)]
async fn oversized_error_does_not_spend_output_credit_or_stop_udp() {
    let mut settings = config(2, 1);
    settings.udp_send_bytes = 64;
    let (stack, mut io) = Stack::new(settings).unwrap();
    let datagram = Datagram {
        source: "192.0.2.1:40000".parse().unwrap(),
        destination: "192.0.2.2:44999".parse().unwrap(),
        payload: Bytes::from(vec![7; 1000]),
    };
    io.incoming
        .send(udp::encode(&datagram, 1280).unwrap())
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(1), io.outgoing.recv())
            .await
            .is_err()
    );
    let socket = stack.udp_socket().unwrap();
    socket.send_to(b"live", datagram.source).await.unwrap();
    let packet = io.outgoing.recv().await.unwrap();
    assert_eq!(udp::decode(&packet).unwrap().payload.as_ref(), b"live");
    stack.close();
}

#[tokio::test(start_paused = true)]
async fn unreachable_feedback_is_independent_of_echo_and_rate_limited() {
    let mut settings = config(2, 128);
    settings.icmp_echo = false;
    let (stack, mut io) = Stack::new(settings).unwrap();
    let datagram = Datagram {
        source: "192.0.2.1:40000".parse().unwrap(),
        destination: "192.0.2.2:44999".parse().unwrap(),
        payload: Bytes::from_static(b"closed"),
    };
    let packet = udp::encode(&datagram, 1280).unwrap();
    for _ in 0..100 {
        io.incoming.send(packet.clone()).await.unwrap();
    }
    for _ in 0..64 {
        let reply = io.outgoing.recv().await.unwrap();
        assert_eq!(&reply[20..22], &[3, 3]);
        assert_eq!(&reply[28..], packet);
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(1), io.outgoing.recv())
            .await
            .is_err()
    );
    tokio::time::advance(Duration::from_secs(1)).await;
    io.incoming.send(packet).await.unwrap();
    assert_eq!(&io.outgoing.recv().await.unwrap()[20..22], &[3, 3]);
    stack.close();
}

#[tokio::test(start_paused = true)]
async fn transparent_capture_and_disabled_errors_do_not_send_port_unreachable() {
    for capture in [false, true] {
        let mut settings = config(2, 8);
        settings.capture_udp = capture;
        settings.icmp_errors = capture;
        let (stack, mut io) = Stack::new(settings).unwrap();
        let datagram = Datagram {
            source: "192.0.2.1:40000".parse().unwrap(),
            destination: "192.0.2.2:44999".parse().unwrap(),
            payload: Bytes::from_static(b"capture"),
        };
        io.incoming
            .send(udp::encode(&datagram, 1280).unwrap())
            .await
            .unwrap();
        if capture {
            assert_eq!(
                io.datagrams.as_mut().unwrap().recv().await.unwrap(),
                datagram
            );
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(1), io.outgoing.recv())
                .await
                .is_err()
        );
        stack.close();
    }
}

#[tokio::test(start_paused = true)]
async fn ipv6_option_error_uses_original_pointer_and_multicast_exception() {
    for (option, multicast, responds) in [
        (0x80, true, true),
        (0xc0, true, false),
        (0xc0, false, true),
        (0x40, false, false),
    ] {
        let (stack, mut io) = Stack::new(config(2, 8)).unwrap();
        let datagram = Datagram {
            source: "[2001:db8::1]:40000".parse().unwrap(),
            destination: if multicast {
                "[ff02::1]:53"
            } else {
                "[2001:db8::2]:53"
            }
            .parse()
            .unwrap(),
            payload: Bytes::from_static(b"option"),
        };
        let mut packet = udp::encode(&datagram, 1280).unwrap();
        packet[6] = 0;
        packet.splice(40..40, [17, 0, option, 0, 0, 0, 0, 0]);
        let length = (packet.len() - 40) as u16;
        packet[4..6].copy_from_slice(&length.to_be_bytes());
        io.incoming.send(packet.clone()).await.unwrap();
        let reply = tokio::time::timeout(Duration::from_millis(1), io.outgoing.recv()).await;
        if responds {
            let reply = reply.unwrap().unwrap();
            assert_eq!(&reply[40..42], &[4, 2]);
            assert_eq!(&reply[44..48], &42u32.to_be_bytes());
            assert_eq!(&reply[48..], packet);
            assert_eq!(
                &reply[8..24],
                &"2001:db8::2".parse::<Ipv6Addr>().unwrap().octets()
            );
        } else {
            assert!(reply.is_err());
        }
        stack.close();
    }
}

#[tokio::test]
async fn concurrent_streams_reuse_single_global_metadata_credit_in_both_directions() {
    let mut first = config(1, 1);
    first.limits.transmission_records = 1;
    let mut second = config(2, 1);
    second.limits.transmission_records = 1;
    let pair = Pair::new(first, second);
    let address = "192.0.2.2:443".parse().unwrap();
    pair.two.listen(address).unwrap();
    let server = pair.two.clone();
    let server_task = tokio::spawn(async move {
        let mut jobs = JoinSet::new();
        for _ in 0..4 {
            let mut stream = server.accept().await.unwrap();
            jobs.spawn(async move {
                let mut data = Vec::new();
                stream.read_to_end(&mut data).await.unwrap();
                assert_eq!(data.len(), 16384);
                assert!(data.iter().all(|byte| *byte == data[0]));
                stream.write_all(&data[..4096]).await.unwrap();
                stream.shutdown().await.unwrap();
            });
        }
        while let Some(result) = jobs.join_next().await {
            result.unwrap();
        }
    });
    let mut clients = JoinSet::new();
    for id in 0..4u8 {
        let stack = pair.one.clone();
        clients.spawn(async move {
            let mut stream = stack.connect(address).await.unwrap();
            stream.write_all(&vec![id; 16384]).await.unwrap();
            stream.shutdown().await.unwrap();
            let mut response = Vec::new();
            stream.read_to_end(&mut response).await.unwrap();
            assert_eq!(response, vec![id; 4096]);
            assert!(stack.diagnostics().transmission_records <= 1);
        });
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(result) = clients.join_next().await {
            result.unwrap();
        }
        server_task.await.unwrap();
    })
    .await
    .unwrap();
    for stack in [&pair.one, &pair.two] {
        assert_eq!(stack.diagnostics().transmission_records, 0);
        assert_eq!(stack.diagnostics().metadata_waiters, 0);
    }
}

async fn transfer_with_first_payload_dropped(
    payload: Vec<u8>,
) -> (Duration, weft::tcp::Statistics) {
    use std::sync::atomic::{AtomicBool, Ordering};
    let (one, io1) = Stack::new(config(1, 1)).unwrap();
    let (two, io2) = Stack::new(config(2, 1)).unwrap();
    let address = "192.0.2.2:443".parse().unwrap();
    two.listen(address).unwrap();
    let mut tasks = JoinSet::new();
    let dropped = Arc::new(AtomicBool::new(false));
    let drop_flag = dropped.clone();
    tasks.spawn(async move {
        let mut output = io1.outgoing;
        while let Some(packet) = output.recv().await {
            if weft::packet::decode_tcp(&packet)
                .is_ok_and(|p| !p.segment.payload.is_empty())
                && !drop_flag.swap(true, Ordering::Relaxed)
            {
                continue;
            }
            if io2.incoming.send(packet).await.is_err() {
                break;
            }
        }
    });
    tasks.spawn(async move {
        let mut output = io2.outgoing;
        while let Some(packet) = output.recv().await {
            if io1.incoming.send(packet).await.is_err() {
                break;
            }
        }
    });
    let server = two.clone();
    let expected = payload.clone();
    let server_task = tokio::spawn(async move {
        let mut stream = server.accept().await.unwrap();
        let mut data = Vec::new();
        stream.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, expected);
        stream.shutdown().await.unwrap();
    });
    let mut stream = one.connect(address).await.unwrap();
    let start = tokio::time::Instant::now();
    stream.write_all(&payload).await.unwrap();
    stream.shutdown().await.unwrap();
    stream.read_to_end(&mut Vec::new()).await.unwrap();
    server_task.await.unwrap();
    assert!(dropped.load(Ordering::Relaxed));
    let elapsed = start.elapsed();
    let statistics = one.recovery_statistics();
    one.close();
    two.close();
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    (elapsed, statistics)
}

#[tokio::test(start_paused = true)]
async fn tail_probe_timer_recovers_lost_payload_through_single_packet_device_channels() {
    let (elapsed, statistics) = transfer_with_first_payload_dropped(b"tail".to_vec()).await;
    assert!(elapsed >= Duration::from_millis(200));
    assert!(
        elapsed < Duration::from_secs(1),
        "expected recovery via PTO rather than 1s RTO: {elapsed:?}"
    );
    assert_eq!(statistics.probes, 1);
    assert_eq!(statistics.rto, 0);
}

#[tokio::test(start_paused = true)]
async fn rack_timer_repairs_gap_with_fewer_than_three_sacked_segments() {
    // First of three segments is dropped; the remaining two are below 2 full MSS, insufficient for classic SACK fast recovery.
    let (elapsed, statistics) = transfer_with_first_payload_dropped(vec![7; 3000]).await;
    assert!(elapsed < Duration::from_secs(1));
    assert_eq!(statistics.rto, 0);
    assert_eq!(statistics.probes, 0);
    assert!(statistics.fast_responses > 0);
}

struct Pair {
    one: Stack,
    two: Stack,
    tasks: JoinSet<()>,
}

impl Pair {
    fn new(mut one: Config, mut two: Config) -> Self {
        one.udp_packets_per_socket = 1024;
        two.udp_packets_per_socket = 1024;
        let (one, io1) = Stack::new(one).unwrap();
        let (two, io2) = Stack::new(two).unwrap();
        let PacketIo {
            incoming: input1,
            outgoing: mut output1,
            ..
        } = io1;
        let PacketIo {
            incoming: input2,
            outgoing: mut output2,
            ..
        } = io2;
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            while let Some(packet) = output1.recv().await {
                if input2.send(packet).await.is_err() {
                    break;
                }
            }
        });
        tasks.spawn(async move {
            while let Some(packet) = output2.recv().await {
                if input1.send(packet).await.is_err() {
                    break;
                }
            }
        });
        Self { one, two, tasks }
    }
}

fn payload(length: usize) -> Vec<u8> {
    (0..length).map(|i| (i * 13 + i / 127) as u8).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pooled_tcp_reuses_raw_buffers_between_drivers() {
    for target in ["192.0.2.2:443", "[2001:db8::2]:443"] {
        let mut one = config(1, 32);
        let mut two = config(2, 32);
        one.packet_pool_capacity = 128;
        two.packet_pool_capacity = 128;
        let pair = Pair::new(one, two);
        let target = target.parse().unwrap();
        pair.two.listen(target).unwrap();
        let server = pair.two.clone();
        let data = payload(512 << 10);
        let expected = data.clone();
        let serving = tokio::spawn(async move {
            let mut stream = server.accept().await.unwrap();
            let mut received = Vec::new();
            stream.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, expected);
            stream.write_all(&received).await.unwrap();
            stream.shutdown().await.unwrap();
        });
        let mut stream = pair.one.connect(target).await.unwrap();
        stream.write_all(&data).await.unwrap();
        stream.shutdown().await.unwrap();
        let mut received = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received, data);
        serving.await.unwrap();
        for stack in [&pair.one, &pair.two] {
            let stats = stack.packet_pool().unwrap().statistics();
            assert!(stats.hits > 0 && stats.returned > 0, "{stats:?}");
            assert!(stats.retained_packets <= 128);
            assert!(stats.retained_bytes <= 128 * stack.mtu());
        }
    }
}

#[tokio::test]
async fn device_can_recycle_udp_output_without_changing_vec_channel_contract() {
    let mut cfg = config(1, 1);
    cfg.packet_pool_capacity = 8;
    let (stack, mut device) = Stack::new(cfg).unwrap();
    let pool = stack.packet_pool().unwrap();
    let socket = stack.udp_socket().unwrap();
    let target = "192.0.2.2:53".parse().unwrap();
    let data = payload(1000);
    socket.send_to(&data, target).await.unwrap();
    let first = device.outgoing.recv().await.unwrap();
    assert_eq!(udp::decode(&first).unwrap().payload.as_ref(), &data);
    let allocation = first.as_ptr() as usize;
    pool.recycle(first);
    socket.send_to(&data, target).await.unwrap();
    let second = device.outgoing.recv().await.unwrap();
    assert_eq!(second.as_ptr() as usize, allocation);
    assert_eq!(udp::decode(&second).unwrap().payload.as_ref(), &data);
    assert_eq!(pool.statistics().hits, 1);
}

#[tokio::test]
async fn tcp_stream_backpressure_half_close_and_reverse_transfer() {
    for v6 in [false, true] {
        let pair = Pair::new(config(1, 1), config(2, 1));
        let target: SocketAddr = if v6 {
            "[2001:db8::2]:443"
        } else {
            "192.0.2.2:443"
        }
        .parse()
        .unwrap();
        pair.two.listen(target).unwrap();
        let request = payload(256 << 10);
        let response = payload(128 << 10);
        let expected_request = request.clone();
        let expected_response = response.clone();
        let server = pair.two.clone();
        let serving = tokio::spawn(async move {
            let mut socket = server.accept().await.unwrap();
            let mut actual = Vec::new();
            socket.read_to_end(&mut actual).await.unwrap();
            assert_eq!(actual, expected_request);
            socket.write_all(&response).await.unwrap();
            socket.shutdown().await.unwrap();
        });
        let mut socket = pair.one.connect(target).await.unwrap();
        socket.write_all(&request).await.unwrap();
        socket.shutdown().await.unwrap();
        let mut actual = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), socket.read_to_end(&mut actual))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(actual, expected_response);
        serving.await.unwrap();
    }
}

#[tokio::test]
async fn tcp_write_wakes_when_global_budget_is_released() {
    let mut one = config(1, 2);
    let mut two = config(2, 2);
    one.limits.buffer_bytes = 512;
    two.limits.buffer_bytes = 512;
    let pair = Pair::new(one, two);
    let target = "192.0.2.2:443".parse().unwrap();
    pair.two.listen(target).unwrap();
    let server = pair.two.clone();
    let serving = tokio::spawn(async move {
        let mut stream = server.accept().await.unwrap();
        let mut data = Vec::new();
        stream.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, payload(32768));
        stream.shutdown().await.unwrap();
    });
    let mut stream = pair.one.connect(target).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), stream.write_all(&payload(32768)))
        .await
        .unwrap()
        .unwrap();
    stream.shutdown().await.unwrap();
    let mut tail = Vec::new();
    stream.read_to_end(&mut tail).await.unwrap();
    serving.await.unwrap();
    assert!(pair.one.diagnostics().buffered_bytes <= 512);
    assert!(pair.two.diagnostics().buffered_bytes <= 512);
}

#[tokio::test]
async fn udp_dual_family_empty_datagrams_and_more_than_one_driver_batch() {
    let pair = Pair::new(config(1, 256), config(2, 256));
    let source = pair.one.udp_socket().unwrap();
    let destination = pair.two.udp_socket().unwrap();
    let local: Vec<_> = destination.local_addrs().collect();
    assert_eq!(local.len(), 2);
    assert_eq!(local[0].port(), local[1].port());
    for endpoint in local {
        for i in 0..128_u8 {
            let byte = [i];
            source
                .send_to(if i == 0 { b"" } else { &byte }, endpoint)
                .await
                .unwrap();
        }
        for i in 0..128_u8 {
            let (data, remote) =
                tokio::time::timeout(Duration::from_secs(2), destination.recv_from())
                    .await
                    .unwrap()
                    .unwrap();
            let byte = [i];
            assert_eq!(data.as_slice(), if i == 0 { b"".as_slice() } else { &byte });
            assert_eq!(remote.is_ipv6(), endpoint.is_ipv6());
        }
    }
}

#[tokio::test]
async fn cancelled_udp_waiter_does_not_steal_wakeup_from_another_receiver() {
    let pair = Pair::new(config(1, 4), config(2, 4));
    let sender = pair.one.udp_socket().unwrap();
    let receiver = Arc::new(pair.two.udp_socket().unwrap());
    let target = receiver.local_addrs().next().unwrap();
    let live = receiver.clone();
    let live = tokio::spawn(async move { live.recv_from().await });
    let cancelled = receiver.clone();
    let cancelled = tokio::spawn(async move { cancelled.recv_from().await });
    tokio::task::yield_now().await;
    cancelled.abort();
    let _ = cancelled.await;
    sender.send_to(b"retained", target).await.unwrap();
    let (actual, _) = tokio::time::timeout(Duration::from_secs(2), live)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(actual, b"retained");
}

#[tokio::test]
async fn cancelled_accept_does_not_steal_wakeup() {
    let pair = Pair::new(config(1, 2), config(2, 2));
    let target = "192.0.2.2:443".parse().unwrap();
    pair.two.listen(target).unwrap();
    let server = pair.two.clone();
    let live = tokio::spawn(async move { server.accept().await });
    let server = pair.two.clone();
    let cancelled = tokio::spawn(async move { server.accept().await });
    tokio::task::yield_now().await;
    cancelled.abort();
    let _ = cancelled.await;
    let _client = pair.one.connect(target).await.unwrap();
    let _server = tokio::time::timeout(Duration::from_secs(2), live)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn peer_reset_wakes_blocked_reader() {
    let pair = Pair::new(config(1, 2), config(2, 2));
    let target = "192.0.2.2:443".parse().unwrap();
    pair.two.listen(target).unwrap();
    let (client, server) = tokio::join!(pair.one.connect(target), pair.two.accept());
    let mut client = client.unwrap();
    let mut server = server.unwrap();
    client.write_all(b"xy").await.unwrap();
    server.read_exact(&mut [0; 1]).await.unwrap();
    drop(server); // Remaining unread bytes trigger RST.
    let error = tokio::time::timeout(Duration::from_secs(2), client.read_u8())
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
}

#[tokio::test]
async fn closed_transport_wakes_tcp_udp_and_accept_waiters() {
    let mut pair = Pair::new(config(1, 2), config(2, 2));
    let target = "192.0.2.2:443".parse().unwrap();
    pair.two.listen(target).unwrap();
    let (client, server) = tokio::join!(pair.one.connect(target), pair.two.accept());
    let mut client = client.unwrap();
    let _server = server.unwrap();
    let udp = pair.one.udp_socket().unwrap();
    pair.tasks.abort_all();
    let (read, datagram, accept) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(client.read_u8(), udp.recv_from(), pair.one.accept())
    })
    .await
    .unwrap();
    assert!(read.is_err());
    assert!(datagram.is_err());
    assert!(accept.is_err());
}

#[tokio::test]
async fn connect_cancellation_releases_half_open_connection() {
    let (stack, mut io) = Stack::new(config(1, 4)).unwrap();
    let mut connecting = Box::pin(stack.connect("192.0.2.2:443".parse().unwrap()));
    std::future::poll_fn(|cx| {
        assert!(connecting.as_mut().poll(cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    assert_eq!(stack.diagnostics().half_open, 1);
    drop(connecting);
    tokio::task::yield_now().await;
    while io.outgoing.try_recv().is_ok() {}
    tokio::task::yield_now().await;
    assert_eq!(stack.diagnostics().connections, 0);
}

#[tokio::test]
async fn transparent_udp_capture_and_reply_keep_original_addresses() {
    let (stack, mut io) = Stack::new(Config {
        transparent: true,
        capture_udp: true,
        ..Config::default()
    })
    .unwrap();
    let datagram = Datagram {
        source: "192.0.2.1:40000".parse().unwrap(),
        destination: "203.0.113.5:53".parse().unwrap(),
        payload: Bytes::new(),
    };
    io.incoming
        .send(udp::encode(&datagram, 1280).unwrap())
        .await
        .unwrap();
    let actual = io.datagrams.as_mut().unwrap().recv().await.unwrap();
    assert_eq!(actual, datagram);
    let reply = Datagram {
        source: actual.destination,
        destination: actual.source,
        payload: Bytes::from_static(b"reply"),
    };
    stack.send_datagram(&reply).await.unwrap();
    assert_eq!(udp::decode(&io.outgoing.recv().await.unwrap()), Ok(reply));
}

#[tokio::test]
async fn udp_output_credit_resumes_automatically_and_cancelled_send_is_not_enqueued() {
    let mut config = config(1, 1);
    config.udp_send_packets = 1;
    let (stack, mut io) = Stack::new(config).unwrap();
    let socket = stack.udp_socket().unwrap();
    let target = "192.0.2.2:53".parse().unwrap();
    socket.send_to(b"one", target).await.unwrap();
    tokio::task::yield_now().await; // First packet fills the output channel.
    socket.send_to(b"two", target).await.unwrap(); // Second packet fills the internal send queue.
    let mut cancelled = Box::pin(socket.send_to(b"cancelled", target));
    std::future::poll_fn(|cx| {
        assert!(cancelled.as_mut().poll(cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    drop(cancelled);
    assert_eq!(
        udp::decode(&io.outgoing.recv().await.unwrap())
            .unwrap()
            .payload
            .as_ref(),
        b"one"
    );
    assert_eq!(
        udp::decode(&io.outgoing.recv().await.unwrap())
            .unwrap()
            .payload
            .as_ref(),
        b"two"
    );
    socket.send_to(b"three", target).await.unwrap();
    assert_eq!(
        udp::decode(&io.outgoing.recv().await.unwrap())
            .unwrap()
            .payload
            .as_ref(),
        b"three"
    );
}

#[tokio::test]
async fn closing_full_output_wakes_blocked_udp_send() {
    let mut config = config(1, 1);
    config.udp_send_packets = 1;
    let (stack, io) = Stack::new(config).unwrap();
    let socket = stack.udp_socket().unwrap();
    let target = "192.0.2.2:53".parse().unwrap();
    socket.send_to(b"one", target).await.unwrap();
    tokio::task::yield_now().await;
    socket.send_to(b"two", target).await.unwrap();
    let mut blocked = Box::pin(socket.send_to(b"three", target));
    std::future::poll_fn(|cx| {
        assert!(blocked.as_mut().poll(cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    drop(io.outgoing);
    let error = tokio::time::timeout(Duration::from_secs(2), blocked)
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
}

async fn mock_tcp_connection(
    stack: &Stack,
    io: &mut PacketIo,
    target: &str,
) -> (weft::runtime::TcpStream, weft::packet::TcpPacket) {
    use weft::packet::{self, Control, Segment, TcpPacket};
    let target = target.parse().unwrap();
    let mut connecting = Box::pin(stack.connect(target));
    std::future::poll_fn(|cx| {
        assert!(connecting.as_mut().poll(cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    let syn = loop {
        let packet = packet::decode_tcp(&io.outgoing.recv().await.unwrap()).unwrap();
        if packet.destination == target && packet.segment.control == Control::Syn {
            break packet;
        }
    };
    let peer = TcpPacket {
        source: syn.destination,
        destination: syn.source,
        segment: Segment {
            sequence: 1000,
            acknowledgement: Some(syn.segment.sequence.wrapping_add(1)),
            control: Control::Syn,
            window: 65535,
            ..Segment::default()
        },
    };
    io.incoming
        .send(packet::encode_tcp(&peer, 1280).unwrap())
        .await
        .unwrap();
    (connecting.await.unwrap(), peer)
}

#[tokio::test]
async fn reset_reclaims_own_budget_and_wakes_writer_even_when_another_flow_keeps_budget_full() {
    use weft::packet::{self, Control};
    for other_flow in [false, true] {
        let mut config = config(1, 4);
        config.limits.buffer_bytes = 8;
        let (stack, mut io) = Stack::new(config).unwrap();
        let (mut stream, mut peer) = mock_tcp_connection(&stack, &mut io, "192.0.2.2:443").await;
        let _holder = if other_flow {
            let (mut holder, _) = mock_tcp_connection(&stack, &mut io, "192.0.2.3:443").await;
            holder.write_all(b"12345678").await.unwrap();
            Some(holder)
        } else {
            stream.write_all(b"12345678").await.unwrap();
            None
        };
        let mut blocked = Box::pin(stream.write_all(b"blocked"));
        std::future::poll_fn(|cx| {
            assert!(blocked.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        peer.segment.sequence = 1001;
        peer.segment.control = Control::Rst;
        peer.segment.acknowledgement = None;
        io.incoming
            .send(packet::encode_tcp(&peer, 1280).unwrap())
            .await
            .unwrap();
        let error = tokio::time::timeout(Duration::from_secs(2), blocked)
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
        assert_eq!(
            stack.diagnostics().buffered_bytes,
            if other_flow { 8 } else { 0 }
        );
        if !other_flow {
            assert_eq!(stack.diagnostics().transmission_records, 0);
        }
    }
}

#[tokio::test]
async fn stack_uses_configured_queue_capacity_and_packet_pool() {
    let mut cfg = config(1, 8);
    cfg.packet_pool_capacity = 4;
    let (stack, io) = Stack::new(cfg).unwrap();
    assert_eq!(io.incoming.max_capacity(), 8);
    assert_eq!(io.outgoing.max_capacity(), 8);
    assert!(stack.packet_pool().is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_accept_and_connect_progress_across_runtime_threads() {
    let one = config(1, 8);
    let two = config(2, 8);
    let pair = Pair::new(one, two);
    let v4 = "192.0.2.2:443".parse().unwrap();
    let v6 = "[2001:db8::2]:443".parse().unwrap();
    for address in ["0.0.0.0:443", "[::]:443"] {
        let address = address.parse().unwrap();
        pair.two.listen(address).unwrap();
        assert_eq!(
            pair.two.listen(address).unwrap_err().kind(),
            io::ErrorKind::AddrInUse
        );
    }
    let mut clients = JoinSet::new();
    let mut servers = JoinSet::new();
    for index in 0..16_u8 {
        let server = pair.two.clone();
        servers.spawn(async move {
            let mut stream = server.accept().await.unwrap();
            let mut bytes = Vec::new();
            stream.read_to_end(&mut bytes).await.unwrap();
            stream.write_all(&bytes).await.unwrap();
            stream.shutdown().await.unwrap();
        });
        let client = pair.one.clone();
        let target = if index % 2 == 0 { v4 } else { v6 };
        clients.spawn(async move {
            let mut stream = client.connect(target).await.unwrap();
            let expected = vec![index; 4096];
            stream.write_all(&expected).await.unwrap();
            stream.shutdown().await.unwrap();
            let mut actual = Vec::new();
            stream.read_to_end(&mut actual).await.unwrap();
            assert_eq!(actual, expected);
        });
    }
    tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(result) = clients.join_next().await {
            result.unwrap();
        }
        while let Some(result) = servers.join_next().await {
            result.unwrap();
        }
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn half_open_connections_expire_even_while_output_is_full() {
    use weft::packet::{self, Control, Segment, TcpPacket};
    let mut config = config(1, 1);
    config.transparent = true;
    config.tcp.connect_timeout = Duration::from_secs(1);
    let (stack, mut io) = Stack::new(config).unwrap();
    for port in [40000, 40001] {
        let incoming = TcpPacket {
            source: format!("192.0.2.2:{port}").parse().unwrap(),
            destination: "203.0.113.5:443".parse().unwrap(),
            segment: Segment {
                sequence: 100,
                control: Control::Syn,
                window: 4096,
                ..Segment::default()
            },
        };
        io.incoming
            .send(packet::encode_tcp(&incoming, 1280).unwrap())
            .await
            .unwrap();
    }
    tokio::task::yield_now().await;
    assert_eq!(stack.diagnostics().half_open, 2);
    tokio::time::advance(Duration::from_secs(2)).await;
    tokio::task::yield_now().await;
    assert_eq!(stack.diagnostics().connections, 0);
    assert!(io.outgoing.try_recv().is_ok()); // Output still held the first SYN-ACK without consumption triggering reclamation.
}

#[tokio::test(start_paused = true)]
async fn idle_timeout_wakes_budget_blocked_writer_without_output_capacity() {
    use weft::packet::{self, Control, Segment, TcpPacket};
    let mut config = config(1, 1);
    config.limits.buffer_bytes = 8;
    config.tcp.idle_timeout = Duration::from_secs(1);
    let (stack, mut io) = Stack::new(config).unwrap();
    let mut connecting = Box::pin(stack.connect("192.0.2.2:443".parse().unwrap()));
    std::future::poll_fn(|cx| {
        assert!(connecting.as_mut().poll(cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    let syn = packet::decode_tcp(&io.outgoing.recv().await.unwrap()).unwrap();
    let reply = TcpPacket {
        source: syn.destination,
        destination: syn.source,
        segment: Segment {
            sequence: 1000,
            acknowledgement: Some(syn.segment.sequence.wrapping_add(1)),
            control: Control::Syn,
            window: 65535,
            ..Segment::default()
        },
    };
    io.incoming
        .send(packet::encode_tcp(&reply, 1280).unwrap())
        .await
        .unwrap();
    let mut stream = connecting.await.unwrap();
    stream.write_all(b"12345678").await.unwrap();
    let mut blocked = Box::pin(stream.write_all(b"blocked"));
    std::future::poll_fn(|cx| {
        assert!(blocked.as_mut().poll(cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    tokio::time::advance(Duration::from_secs(2)).await;
    let error = tokio::time::timeout(Duration::from_secs(1), blocked)
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(io.outgoing.try_recv().is_ok());
    drop(stream);
    assert_eq!(stack.diagnostics().buffered_bytes, 0);
    assert_eq!(stack.diagnostics().connections, 0);
}

#[tokio::test]
async fn invalid_syn_addresses_do_not_terminate_the_driver() {
    use weft::packet::{self, Control, Segment, TcpPacket};
    let mut config = config(1, 4);
    config.transparent = true;
    let (stack, mut io) = Stack::new(config).unwrap();
    for source in [
        "0.0.0.0:40000",
        "224.0.0.1:40000",
        "255.255.255.255:40000",
        "192.0.2.2:40000",
    ] {
        let packet = TcpPacket {
            source: source.parse().unwrap(),
            destination: "203.0.113.5:443".parse().unwrap(),
            segment: Segment {
                sequence: 100,
                control: Control::Syn,
                window: 4096,
                ..Segment::default()
            },
        };
        io.incoming
            .send(packet::encode_tcp(&packet, 1280).unwrap())
            .await
            .unwrap();
    }
    let reply = tokio::time::timeout(Duration::from_secs(1), io.outgoing.recv())
        .await
        .unwrap()
        .unwrap();
    let reply = packet::decode_tcp(&reply).unwrap();
    assert_eq!(reply.destination, "192.0.2.2:40000".parse().unwrap());
    assert_eq!(reply.segment.control, Control::Syn);
    assert_eq!(stack.diagnostics().half_open, 1);
}

#[tokio::test]
async fn maximum_udp_datagrams_survive_single_packet_backpressure_both_ways() {
    let pair = Pair::new(config(1, 1), config(2, 1));
    let one = pair.one.udp_socket().unwrap();
    let two = pair.two.udp_socket().unwrap();
    for target in two.local_addrs() {
        let expected = payload(if target.is_ipv4() { 65507 } else { 65527 });
        one.send_to(&expected, target).await.unwrap();
        let (received, source) = tokio::time::timeout(Duration::from_secs(3), two.recv_from())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received, expected);
        two.send_to(&received, source).await.unwrap();
        let (reply, remote) = tokio::time::timeout(Duration::from_secs(3), one.recv_from())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, expected);
        assert_eq!(remote, target);
        assert_eq!(pair.one.ip_diagnostics().bytes, 0);
        assert_eq!(pair.two.ip_diagnostics().bytes, 0);
    }
}

#[tokio::test(start_paused = true)]
async fn fragment_reassembly_expires_without_input_or_output_capacity() {
    let mut config = config(1, 1);
    config.ip.timeout = Duration::from_secs(1);
    let (stack, mut io) = Stack::new(config).unwrap();
    let datagram = Datagram {
        source: "192.0.2.2:40000".parse().unwrap(),
        destination: "192.0.2.1:53".parse().unwrap(),
        payload: payload(4096).into(),
    };
    let frames = udp::encode_fragments(&datagram, 1280, 77).unwrap();
    io.incoming.send(frames[0].clone()).await.unwrap();
    let socket = stack.udp_socket().unwrap();
    socket.send_to(b"block", datagram.source).await.unwrap();
    tokio::task::yield_now().await;
    assert!(stack.ip_diagnostics().bytes > 0);
    tokio::time::advance(Duration::from_secs(2)).await;
    tokio::task::yield_now().await;
    assert_eq!(stack.ip_diagnostics().bytes, 0);
    assert_eq!(stack.ip_diagnostics().timers, 0);
    assert!(io.outgoing.try_recv().is_ok());
    let error = io.outgoing.recv().await.unwrap();
    let feedback = weft::icmp::decode_error(&error).unwrap().unwrap();
    assert_eq!(
        feedback.kind,
        weft::icmp::FeedbackKind::TimeExceeded { code: 1 }
    );
    assert_eq!(&error[28..], &frames[0][..error.len() - 28]);
}

#[tokio::test(start_paused = true)]
async fn reassembly_timeout_quotes_first_fragment_and_uses_shared_error_rate_limit() {
    use weft::icmp::{self, FeedbackKind};
    for v6 in [false, true] {
        let mut cfg = config(1, 256);
        cfg.icmp_echo = false;
        let (stack, mut io) = Stack::new(cfg).unwrap();
        let datagram = Datagram {
            source: if v6 {
                "[2001:db8::2]:40000"
            } else {
                "192.0.2.2:40000"
            }
            .parse()
            .unwrap(),
            destination: if v6 {
                "[2001:db8::1]:53"
            } else {
                "192.0.2.1:53"
            }
            .parse()
            .unwrap(),
            payload: Bytes::from(vec![7; 4096]),
        };
        for id in 0..100 {
            let frames = udp::encode_fragments(&datagram, 1280, id).unwrap();
            io.incoming.send(frames[0].clone()).await.unwrap();
        }
        while stack.ip_diagnostics().datagrams < 100 {
            tokio::task::yield_now().await;
        }
        tokio::time::advance(Duration::from_secs(60)).await;
        tokio::task::yield_now().await;
        assert_eq!(stack.ip_diagnostics().datagrams, 0);
        assert_eq!(stack.ip_diagnostics().bytes, 0);
        for _ in 0..64 {
            let error = io.outgoing.recv().await.unwrap();
            let feedback = icmp::decode_error(&error).unwrap().unwrap();
            assert_eq!(feedback.kind, FeedbackKind::TimeExceeded { code: 1 });
            assert_eq!(feedback.local, datagram.source);
            assert_eq!(feedback.remote, datagram.destination);
            let outer = if v6 { 40 } else { 20 };
            let quoted = &error[outer + 8..];
            assert_eq!(quoted[0] >> 4, if v6 { 6 } else { 4 });
            if v6 {
                assert_eq!(quoted[6], 44);
            }
        }
        assert!(io.outgoing.try_recv().is_err());
        stack.close();
    }
}

#[tokio::test(start_paused = true)]
async fn reassembly_timeout_suppression_and_full_queue_still_reclaim_resources() {
    for v6 in [false, true] {
        // Missing first fragment, overlap/conflict, disabled errors, error recursion, multicast/broadcast, full queue, and exhausted byte budget all suppress replies.
        for mode in 0..7 {
            let mut cfg = config(1, 8);
            cfg.ip.timeout = Duration::from_secs(1);
            cfg.transparent = true;
            if mode == 2 {
                cfg.icmp_errors = false;
            }
            if mode == 5 {
                cfg.udp_send_packets = 1;
                cfg.packet_queue = 1;
            }
            if mode == 6 {
                cfg.udp_send_bytes = 28;
            }
            let (stack, mut io) = Stack::new(cfg).unwrap();
            let local = if v6 {
                "[2001:db8::1]:53"
            } else {
                "192.0.2.1:53"
            }
            .parse()
            .unwrap();
            let remote = if v6 {
                "[2001:db8::2]:40000"
            } else {
                "192.0.2.2:40000"
            }
            .parse()
            .unwrap();
            let mut datagram = Datagram {
                source: remote,
                destination: local,
                payload: Bytes::from(vec![7; 4096]),
            };
            if mode == 4 {
                datagram.destination.set_ip(
                    if v6 { "ff02::1" } else { "255.255.255.255" }
                        .parse()
                        .unwrap(),
                );
            }
            let frames = if mode == 3 {
                let original = udp::encode(
                    &Datagram {
                        source: local,
                        destination: remote,
                        payload: datagram.payload.clone(),
                    },
                    65535,
                )
                .unwrap();
                let mut error = weft::icmp::error_reply(
                    &original,
                    weft::icmp::ErrorKind::PortUnreachable,
                    1280,
                    None,
                )
                .unwrap()
                .unwrap();
                if !v6 {
                    error[6] &= !0x40;
                    common::ipv4(&mut error);
                }
                weft::ip::fragment(error, 256, 123).unwrap()
            } else {
                udp::encode_fragments(&datagram, 1280, 123).unwrap()
            };
            io.incoming
                .send(frames[usize::from(mode == 0)].clone())
                .await
                .unwrap();
            if mode == 1 {
                let mut overlap = frames[0].clone();
                *overlap.last_mut().unwrap() ^= 1;
                io.incoming.send(overlap).await.unwrap();
            }
            let mut blocked = None;
            if mode == 5 {
                let socket = stack.udp_socket().unwrap();
                socket.send_to(b"first", remote).await.unwrap();
                while io.outgoing.is_empty() {
                    tokio::task::yield_now().await;
                }
                socket.send_to(b"queued", remote).await.unwrap();
                blocked = Some(socket);
            }
            while stack.ip_diagnostics().datagrams == 0 {
                tokio::task::yield_now().await;
            }
            tokio::time::advance(Duration::from_secs(2)).await;
            tokio::task::yield_now().await;
            assert_eq!(stack.ip_diagnostics().bytes, 0, "mode {mode}");
            assert_eq!(stack.ip_diagnostics().timers, 0, "mode {mode}");
            if mode == 5 {
                for _ in 0..2 {
                    assert!(udp::decode(&io.outgoing.recv().await.unwrap()).is_ok());
                }
            }
            assert!(io.outgoing.try_recv().is_err(), "mode {mode}");
            stack.close();
            drop(blocked);
        }
    }
}

#[tokio::test]
async fn fragmented_datagram_reserves_all_queue_credit_before_enqueue() {
    let mut config = config(1, 1);
    config.udp_send_packets = 2;
    let (stack, mut io) = Stack::new(config).unwrap();
    let socket = stack.udp_socket().unwrap();
    let target = "192.0.2.2:53".parse().unwrap();
    socket.send_to(b"one", target).await.unwrap();
    tokio::task::yield_now().await;
    socket.send_to(b"two", target).await.unwrap();
    let cancelled_payload = vec![0x33; 2500];
    let mut cancelled = Box::pin(socket.send_to(&cancelled_payload, target));
    std::future::poll_fn(|cx| {
        assert!(cancelled.as_mut().poll(cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    drop(cancelled);
    assert_eq!(
        udp::decode(&io.outgoing.recv().await.unwrap())
            .unwrap()
            .payload
            .as_ref(),
        b"one"
    );
    assert_eq!(
        udp::decode(&io.outgoing.recv().await.unwrap())
            .unwrap()
            .payload
            .as_ref(),
        b"two"
    );
    let expected = vec![0x44; 2500];
    socket.send_to(&expected, target).await.unwrap();
    let mut rx = weft::ip::Reassembler::new(Default::default());
    let mut actual = None;
    for _ in 0..2 {
        let frame = io.outgoing.recv().await.unwrap();
        if let Some(packet) = rx.ingest(Duration::ZERO, &frame).unwrap() {
            actual = Some(udp::decode(&packet).unwrap());
        }
    }
    assert_eq!(actual.unwrap().payload.as_ref(), expected.as_slice());
}

#[tokio::test]
async fn foreign_fragmented_addresses_do_not_allocate_reassembly_state() {
    let (stack, io) = Stack::new(config(1, 4)).unwrap();
    let datagram = Datagram {
        source: "192.0.2.2:40000".parse().unwrap(),
        destination: "203.0.113.5:53".parse().unwrap(),
        payload: payload(4096).into(),
    };
    let frames = udp::encode_fragments(&datagram, 1280, 77).unwrap();
    io.incoming.send(frames[0].clone()).await.unwrap();
    tokio::task::yield_now().await;
    assert_eq!(stack.ip_diagnostics().datagrams, 0);
}
