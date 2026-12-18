use bytes::Bytes;
use weft::packet::{self, Control, PacketError, Segment, TcpPacket, Timestamp};

fn packet(v6: bool) -> TcpPacket {
    TcpPacket {
        source: if v6 {
            "[2001:db8::1]:40000"
        } else {
            "192.0.2.1:40000"
        }
        .parse()
        .unwrap(),
        destination: if v6 {
            "[2001:db8::2]:443"
        } else {
            "192.0.2.2:443"
        }
        .parse()
        .unwrap(),
        segment: Segment {
            sequence: 0xffff_fffe,
            acknowledgement: Some(500),
            window: 5000,
            timestamp: Some(Timestamp {
                value: 123,
                echo: 45,
            }),
            payload: Bytes::from_static(b"tcp payload"),
            ..Segment::default()
        },
    }
}

#[test]
fn independently_verify_ipv4_ipv6_tcp_headers_payload_and_checksum() {
    for v6 in [false, true] {
        let mut expected = packet(v6);
        expected.segment.sacks = [Some((10, 20)), Some((30, 40)), Some((50, 60))];
        let wire = packet::encode_tcp(&expected, 1280).unwrap();
        let sliced = etherparse::SlicedPacket::from_ip(&wire).unwrap();
        let Some(etherparse::TransportSlice::Tcp(tcp)) = sliced.transport else {
            panic!("TCP expected")
        };
        assert_eq!(tcp.source_port(), expected.source.port());
        assert_eq!(tcp.destination_port(), expected.destination.port());
        assert_eq!(tcp.sequence_number(), expected.segment.sequence);
        assert_eq!(tcp.acknowledgment_number(), 500);
        assert!(tcp.ack());
        assert_eq!(tcp.payload(), expected.segment.payload.as_ref());
        let checksum = match sliced.net.unwrap() {
            etherparse::NetSlice::Ipv4(ip) => tcp
                .to_header()
                .calc_checksum_ipv4(&ip.header().to_header(), tcp.payload()),
            etherparse::NetSlice::Ipv6(ip) => tcp
                .to_header()
                .calc_checksum_ipv6(&ip.header().to_header(), tcp.payload()),
        }
        .unwrap();
        assert_eq!(tcp.checksum(), checksum);
        assert_eq!(packet::decode_tcp(&wire), Ok(expected));
    }
}

#[test]
fn decode_independent_syn_with_all_negotiation_options() {
    for v6 in [false, true] {
        let expected = packet(v6);
        let builder = match (expected.source, expected.destination) {
            (std::net::SocketAddr::V4(src), std::net::SocketAddr::V4(dst)) => {
                etherparse::PacketBuilder::ipv4(src.ip().octets(), dst.ip().octets(), 64)
            }
            (std::net::SocketAddr::V6(src), std::net::SocketAddr::V6(dst)) => {
                etherparse::PacketBuilder::ipv6(src.ip().octets(), dst.ip().octets(), 64)
            }
            _ => unreachable!(),
        };
        let builder = builder
            .tcp(40000, 443, 0xffff_fffe, 5000)
            .syn()
            .ack(500)
            .options(&[
                etherparse::TcpOptionElement::MaximumSegmentSize(1200),
                etherparse::TcpOptionElement::WindowScale(7),
                etherparse::TcpOptionElement::SelectiveAcknowledgementPermitted,
                etherparse::TcpOptionElement::Timestamp(123, 45),
            ])
            .unwrap();
        let mut wire = Vec::new();
        builder.write(&mut wire, b"").unwrap();
        let actual = packet::decode_tcp(&wire).unwrap();
        assert_eq!(actual.segment.control, Control::Syn);
        assert_eq!(actual.segment.max_segment_size, Some(1200));
        assert_eq!(actual.segment.window_scale, Some(7));
        assert!(actual.segment.sack_permitted);
        assert_eq!(actual.segment.timestamp, expected.segment.timestamp);
    }
}

#[test]
fn reject_truncation_checksum_damage_and_impossible_control_flags() {
    for v6 in [false, true] {
        let expected = packet(v6);
        let wire = packet::encode_tcp(&expected, 1280).unwrap();
        for size in 0..wire.len() {
            assert!(packet::decode_tcp(&wire[..size]).is_err());
        }
        let mut damaged = wire;
        *damaged.last_mut().unwrap() ^= 1;
        assert_eq!(packet::decode_tcp(&damaged), Err(PacketError::Malformed));
        let mut header = etherparse::TcpHeader::new(40000, 443, 5, 4096);
        header.syn = true;
        header.rst = true;
        let builder = match (expected.source, expected.destination) {
            (std::net::SocketAddr::V4(src), std::net::SocketAddr::V4(dst)) => {
                etherparse::PacketBuilder::ipv4(src.ip().octets(), dst.ip().octets(), 64)
            }
            (std::net::SocketAddr::V6(src), std::net::SocketAddr::V6(dst)) => {
                etherparse::PacketBuilder::ipv6(src.ip().octets(), dst.ip().octets(), 64)
            }
            _ => unreachable!(),
        };
        let mut wire = Vec::new();
        builder.tcp_header(header).write(&mut wire, b"").unwrap();
        assert_eq!(packet::decode_tcp(&wire), Err(PacketError::Malformed));
    }
}

#[test]
fn serialization_checks_mtu_lengths_and_address_family() {
    let mut expected = packet(false);
    assert_eq!(
        packet::encode_tcp(&expected, 40),
        Err(PacketError::TooLarge)
    );
    expected.segment.payload = Bytes::from(vec![0; 65536]);
    assert_eq!(
        packet::encode_tcp(&expected, 100000),
        Err(PacketError::TooLarge)
    );
    expected.destination = "[::1]:443".parse().unwrap();
    assert_eq!(
        packet::encode_tcp(&expected, 100000),
        Err(PacketError::AddressFamily)
    );
}

#[test]
fn tcp_parser_malformed_input_stress() {
    let mut random = 0xab53_147c_u32;
    for n in 0..20000 {
        let mut wire = vec![0; n % 250];
        for byte in &mut wire {
            random = random.wrapping_mul(1664525).wrapping_add(1013904223);
            *byte = (random >> 24) as u8;
        }
        let _ = packet::decode_tcp(&wire);
    }
}
