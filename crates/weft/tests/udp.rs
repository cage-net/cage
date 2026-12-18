use std::net::SocketAddr;

use bytes::Bytes;
use weft::udp::{self, Datagram, UdpError, UdpTable};

fn addr(value: &str) -> SocketAddr {
    value.parse().unwrap()
}

fn datagram(v6: bool, payload: &[u8]) -> Datagram {
    Datagram {
        source: addr(if v6 {
            "[2001:db8::1]:40000"
        } else {
            "192.0.2.1:40000"
        }),
        destination: addr(if v6 {
            "[2001:db8::2]:53"
        } else {
            "192.0.2.2:53"
        }),
        payload: Bytes::copy_from_slice(payload),
    }
}

#[test]
fn ipv4_ipv6_empty_and_nonempty_datagrams_roundtrip() {
    for v6 in [false, true] {
        for payload in [b"".as_slice(), b"hello", &[0; 1200]] {
            let data = datagram(v6, payload);
            let packet = udp::encode(&data, 1280).unwrap();
            assert_eq!(udp::decode(&packet).unwrap(), data);
            // Independent parser verifies generated packet headers, lengths, payload, and transport checksum.
            let parsed = etherparse::SlicedPacket::from_ip(&packet).unwrap();
            let Some(etherparse::TransportSlice::Udp(transport)) = parsed.transport else {
                panic!("UDP expected")
            };
            assert_eq!(transport.payload(), payload);
            let checksum = match parsed.net.unwrap() {
                etherparse::NetSlice::Ipv4(ip) => transport
                    .to_header()
                    .calc_checksum_ipv4(&ip.header().to_header(), payload),
                etherparse::NetSlice::Ipv6(ip) => transport
                    .to_header()
                    .calc_checksum_ipv6(&ip.header().to_header(), payload),
            }
            .unwrap();
            assert_eq!(transport.checksum(), checksum);
        }
    }
}

#[test]
fn owned_decode_shares_validated_payload_and_excludes_trailing_padding() {
    for v6 in [false, true] {
        for payload in [b"".as_slice(), b"hello", &[7; 1200]] {
            let expected = datagram(v6, payload);
            let mut encoded = udp::encode(&expected, 1280).unwrap();
            encoded.reserve_exact(40);
            encoded.extend_from_slice(&[99; 40]);
            let pointer = encoded.as_ptr() as usize + if v6 { 48 } else { 28 };
            let decoded = udp::decode_owned(encoded).unwrap();
            assert_eq!(decoded, expected);
            if !payload.is_empty() {
                assert_eq!(decoded.payload.as_ptr() as usize, pointer);
            }
        }
        let mut corrupt = udp::encode(&datagram(v6, b"checksum"), 1280).unwrap();
        *corrupt.last_mut().unwrap() ^= 1;
        assert_eq!(udp::decode_owned(corrupt), Err(UdpError::InvalidPacket));
    }
}

#[test]
fn owned_decode_does_not_pin_oversized_input_allocations() {
    for v6 in [false, true] {
        let expected = datagram(v6, b"tiny");
        let mut encoded = udp::encode(&expected, 1280).unwrap();
        encoded.reserve_exact(65536);
        let pointer = encoded.as_ptr() as usize + if v6 { 48 } else { 28 };
        let decoded = udp::decode_owned(encoded).unwrap();
        assert_eq!(decoded, expected);
        assert_ne!(decoded.payload.as_ptr() as usize, pointer);
    }
}

#[test]
fn decode_accepts_independently_generated_packets() {
    for v6 in [false, true] {
        let data = datagram(v6, b"independent encoder");
        let builder = match (data.source, data.destination) {
            (SocketAddr::V4(src), SocketAddr::V4(dst)) => {
                etherparse::PacketBuilder::ipv4(src.ip().octets(), dst.ip().octets(), 64)
                    .udp(src.port(), dst.port())
            }
            (SocketAddr::V6(src), SocketAddr::V6(dst)) => {
                etherparse::PacketBuilder::ipv6(src.ip().octets(), dst.ip().octets(), 64)
                    .udp(src.port(), dst.port())
            }
            _ => unreachable!(),
        };
        let mut packet = Vec::new();
        builder.write(&mut packet, &data.payload).unwrap();
        assert_eq!(udp::decode(&packet).unwrap(), data);
    }
}

#[test]
fn bad_checksums_truncation_and_invalid_lengths_are_rejected() {
    for v6 in [false, true] {
        let data = datagram(v6, b"hello");
        let packet = udp::encode(&data, 1280).unwrap();
        for length in 0..packet.len() {
            assert!(
                udp::decode(&packet[..length]).is_err(),
                "truncated at {length}"
            );
        }
        let mut corrupted = packet.clone();
        *corrupted.last_mut().unwrap() ^= 1;
        assert_eq!(udp::decode(&corrupted), Err(UdpError::InvalidPacket));
        let offset = if v6 { 40 } else { 20 };
        let mut corrupted = packet.clone();
        corrupted[offset + 4..offset + 6].copy_from_slice(&7_u16.to_be_bytes());
        assert_eq!(udp::decode(&corrupted), Err(UdpError::InvalidPacket));
        let mut omitted_checksum = packet;
        omitted_checksum[offset + 6..offset + 8].fill(0);
        if v6 {
            assert_eq!(udp::decode(&omitted_checksum), Err(UdpError::InvalidPacket));
        } else {
            assert_eq!(udp::decode(&omitted_checksum).unwrap(), data);
        }
    }
}

#[test]
fn packet_size_and_address_constraints_prevent_truncation() {
    let mut data = datagram(false, &[0; 1200]);
    assert!(udp::encode(&data, 1228).is_ok());
    assert_eq!(udp::encode(&data, 1227), Err(UdpError::MessageTooLarge));
    data.payload = Bytes::from(vec![0; 65508]);
    assert_eq!(udp::encode(&data, 100000), Err(UdpError::MessageTooLarge));
    data.destination = addr("[::1]:53");
    assert_eq!(udp::encode(&data, 100000), Err(UdpError::AddressFamily));
}

#[test]
fn queues_preserve_empty_datagrams_and_isolate_slow_sockets() {
    let mut table = UdpTable::new(4, 2, 5);
    let one = datagram(false, b"");
    let id = table.bind(one.destination).unwrap();
    assert_eq!(
        table.receive_packet(&udp::encode(&one, 1280).unwrap()),
        Ok(id)
    );
    table.deliver(one.clone()).unwrap();
    assert_eq!(table.deliver(one.clone()), Err(UdpError::QueueFull));
    assert_eq!(table.recv(id).unwrap().unwrap().payload.len(), 0);
    table.recv(id).unwrap();
    let mut full = one.clone();
    full.payload = Bytes::from_static(b"12345");
    table.deliver(full).unwrap();
    let mut extra = one.clone();
    extra.payload = Bytes::from_static(b"6");
    assert_eq!(table.deliver(extra), Err(UdpError::QueueFull));
    let mut two = one;
    two.destination.set_port(54);
    let id2 = table.bind(two.destination).unwrap();
    assert_eq!(table.deliver(two.clone()), Ok(id2));
    assert_eq!(table.recv(id2).unwrap(), Some(two));
}

#[test]
fn exact_bind_precedes_wildcard_and_ipv6_is_separate() {
    let mut table = UdpTable::new(4, 4, 128);
    let wildcard = table.bind(addr("0.0.0.0:53")).unwrap();
    let v6 = table.bind(addr("[::]:53")).unwrap();
    let exact = table.bind(addr("192.0.2.2:53")).unwrap();
    assert_eq!(table.deliver(datagram(false, b"a")), Ok(exact));
    assert_eq!(table.deliver(datagram(true, b"a")), Ok(v6));
    let mut other = datagram(false, b"b");
    other.destination = addr("192.0.2.3:53");
    assert_eq!(table.deliver(other), Ok(wildcard));
    assert_eq!(
        table.bind(addr("192.0.2.2:53")),
        Err(UdpError::AddressInUse)
    );
}

#[test]
fn connected_filter_and_stale_socket_ids() {
    let mut table = UdpTable::new(1, 4, 128);
    let data = datagram(false, b"a");
    let id = table.bind(data.destination).unwrap();
    table.deliver(data.clone()).unwrap();
    table.connect(id, Some(addr("192.0.2.5:1234"))).unwrap();
    assert_eq!(table.recv(id).unwrap(), None);
    assert_eq!(table.deliver(data.clone()), Err(UdpError::NoSocket));
    table.connect(id, Some(data.source)).unwrap();
    assert_eq!(table.deliver(data.clone()), Ok(id));
    assert_eq!(table.bind(addr("192.0.2.2:54")), Err(UdpError::SocketLimit));
    table.close(id).unwrap();
    let new_id = table.bind(data.destination).unwrap();
    assert_ne!(new_id, id);
    assert_eq!(table.recv(id), Err(UdpError::InvalidSocket));
    assert_eq!(table.recv(new_id), Ok(None));
}

#[test]
fn malformed_input_stress_does_not_panic() {
    let mut rng = 0x9123_abcd_u32;
    for n in 0..20000 {
        let mut packet = vec![0; n % 200];
        for byte in &mut packet {
            rng = rng.wrapping_mul(1664525).wrapping_add(1013904223);
            *byte = (rng >> 24) as u8;
        }
        let _ = udp::decode(&packet);
    }
}

#[test]
fn global_receive_budget_is_reclaimed_on_read_close_and_peer_filter() {
    let mut table = UdpTable::new(2, 8, 16).with_global_limit(4);
    let one = datagram(false, b"1234");
    let id = table.bind(one.destination).unwrap();
    let mut two = one.clone();
    two.destination.set_port(54);
    let second = table.bind(two.destination).unwrap();
    table.deliver(one.clone()).unwrap();
    assert_eq!(table.buffered_bytes(), 4);
    assert_eq!(table.deliver(two.clone()), Err(UdpError::QueueFull));
    table.connect(id, Some(addr("192.0.2.3:60000"))).unwrap();
    assert_eq!(table.buffered_bytes(), 0);
    table.deliver(two.clone()).unwrap();
    table.recv(second).unwrap();
    assert_eq!(table.buffered_bytes(), 0);
    table.deliver(two).unwrap();
    table = table.with_global_limit(0);
    assert_eq!(table.deliver(one), Err(UdpError::NoSocket)); // Original socket still enforces peer filtering.
    let mut other = datagram(false, b"overflow");
    other.destination.set_port(54);
    assert_eq!(table.deliver(other), Err(UdpError::QueueFull));
    table.close(second).unwrap();
    assert_eq!(table.buffered_bytes(), 0);
}

#[test]
fn wire_encoding_matches_reference_and_preserves_checksum_edge_cases() {
    use etherparse::PacketBuilder;
    for (source, destination) in [
        ("192.0.2.1:0", "198.51.100.2:65535"),
        ("[2001:db8::1]:65535", "[2001:db8::2]:53"),
    ] {
        let source: std::net::SocketAddr = source.parse().unwrap();
        let destination: std::net::SocketAddr = destination.parse().unwrap();
        let header = if source.is_ipv4() { 20 } else { 40 };
        let reference_udp = |payload: &[u8]| {
            let builder = match (source, destination) {
                (std::net::SocketAddr::V4(src), std::net::SocketAddr::V4(dst)) => {
                    PacketBuilder::ipv4(src.ip().octets(), dst.ip().octets(), 64)
                }
                (std::net::SocketAddr::V6(src), std::net::SocketAddr::V6(dst)) => {
                    PacketBuilder::ipv6(src.ip().octets(), dst.ip().octets(), 64)
                }
                _ => unreachable!(),
            };
            let mut packet = Vec::new();
            builder
                .udp(source.port(), destination.port())
                .write(&mut packet, payload)
                .unwrap();
            packet
        };
        for length in [
            0,
            1,
            2,
            3,
            255,
            1271,
            1272,
            if header == 20 { 65507 } else { 65527 },
        ] {
            let datagram = weft::udp::Datagram {
                source,
                destination,
                payload: bytes::Bytes::from(
                    (0..length).map(|i| (i * 37) as u8).collect::<Vec<_>>(),
                ),
            };
            let encoded = weft::udp::encode(&datagram, 65575).unwrap();
            assert_eq!(
                &encoded[header..],
                &reference_udp(&datagram.payload)[header..]
            );
            let mut padded = encoded.clone();
            padded.extend_from_slice(&[0xff; 19]);
            assert_eq!(weft::udp::decode(&padded).unwrap(), datagram);
            for truncated in [0, 1, header - 1, header + 7, encoded.len() - 1] {
                assert!(weft::udp::decode(&encoded[..truncated]).is_err());
            }
            let mut missing_checksum = encoded;
            missing_checksum[header + 6..header + 8].fill(0);
            assert_eq!(weft::udp::decode(&missing_checksum).is_ok(), header == 20);
        }
        // Deliberately pick a payload yielding a zero one's-complement checksum; UDP must encode it as 0xffff on the wire.
        let mut payload = [0u8; 2];
        let reference = reference_udp(&payload);
        payload.copy_from_slice(&reference[header + 6..header + 8]);
        let datagram = weft::udp::Datagram {
            source,
            destination,
            payload: bytes::Bytes::copy_from_slice(&payload),
        };
        let encoded = weft::udp::encode(&datagram, 1280).unwrap();
        assert_eq!(&encoded[header + 6..header + 8], &[0xff, 0xff]);
        assert_eq!(weft::udp::decode(&encoded).unwrap(), datagram);
    }
}
