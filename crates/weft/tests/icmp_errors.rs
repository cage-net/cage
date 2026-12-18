mod common;

use bytes::Bytes;
use std::net::IpAddr;
use weft::{
    icmp::{self, ErrorKind},
    udp::{self, Datagram},
};

fn datagram(v6: bool, length: usize) -> Datagram {
    Datagram {
        source: if v6 {
            "[2001:db8::1]:40000"
        } else {
            "192.0.2.1:40000"
        }
        .parse()
        .unwrap(),
        destination: if v6 {
            "[2001:db8::2]:53"
        } else {
            "192.0.2.2:53"
        }
        .parse()
        .unwrap(),
        payload: Bytes::from(vec![7; length]),
    }
}

fn checksum(bytes: &[u8]) -> u16 {
    let mut sum: u32 = bytes
        .chunks(2)
        .map(|c| u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)])))
        .sum();
    while sum > 65535 {
        sum = (sum & 65535) + (sum >> 16);
    }
    !(sum as u16)
}

fn verify(reply: &[u8], v6: bool) {
    etherparse::SlicedPacket::from_ip(reply).unwrap();
    if v6 {
        assert_eq!(
            reply.len(),
            40 + usize::from(u16::from_be_bytes(reply[4..6].try_into().unwrap()))
        );
        let mut pseudo = reply[8..40].to_vec();
        pseudo.extend_from_slice(&((reply.len() - 40) as u32).to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, 58]);
        pseudo.extend_from_slice(&reply[40..]);
        assert_eq!(checksum(&pseudo), 0);
    } else {
        assert_eq!(
            reply.len(),
            usize::from(u16::from_be_bytes(reply[2..4].try_into().unwrap()))
        );
        assert_eq!(checksum(&reply[..20]), 0);
        assert_eq!(checksum(&reply[20..]), 0);
    }
}

#[test]
fn port_errors_reverse_addresses_and_quote_original_with_protocol_and_device_bounds() {
    for v6 in [false, true] {
        let original = udp::encode(&datagram(v6, 4096), 65575).unwrap();
        let header = if v6 { 40 } else { 20 };
        for mtu in [128, 576, 1280, 1500] {
            let reply = icmp::error_reply(&original, ErrorKind::PortUnreachable, mtu, None)
                .unwrap()
                .unwrap();
            verify(&reply, v6);
            assert_eq!(reply.len(), mtu.min(if v6 { 1280 } else { 576 }));
            assert_eq!(
                &reply[header..header + 2],
                if v6 { &[1, 4] } else { &[3, 3] }
            );
            assert_eq!(&reply[header + 8..], &original[..reply.len() - header - 8]);
            if v6 {
                assert_eq!(&reply[8..24], &original[24..40]);
                assert_eq!(&reply[24..40], &original[8..24]);
            } else {
                assert_eq!(&reply[12..16], &original[16..20]);
                assert_eq!(&reply[16..20], &original[12..16]);
            }
        }
    }
}

#[test]
fn errors_do_not_answer_errors_noninitial_fragments_or_invalid_sources() {
    for v6 in [false, true] {
        let original = udp::encode(&datagram(v6, 100), 1280).unwrap();
        let error = icmp::error_reply(&original, ErrorKind::PortUnreachable, 1280, None)
            .unwrap()
            .unwrap();
        assert!(
            icmp::error_reply(&error, ErrorKind::PortUnreachable, 1280, None)
                .unwrap()
                .is_none()
        );
        let fragments = udp::encode_fragments(&datagram(v6, 3000), 1280, 42).unwrap();
        assert!(
            icmp::error_reply(&fragments[1], ErrorKind::PortUnreachable, 1280, None)
                .unwrap()
                .is_none()
        );
        let mut invalid = datagram(v6, 10);
        invalid
            .source
            .set_ip(if v6 { "ff02::1" } else { "224.0.0.1" }.parse().unwrap());
        let original = udp::encode(&invalid, 1280).unwrap();
        assert!(
            icmp::error_reply(&original, ErrorKind::PortUnreachable, 1280, None)
                .unwrap()
                .is_none()
        );
    }
}

#[test]
fn ipv6_multicast_exceptions_require_a_unicast_interface_source() {
    let mut datagram = datagram(true, 100);
    datagram.destination.set_ip("ff02::1".parse().unwrap());
    let original = udp::encode(&datagram, 1280).unwrap();
    let local: IpAddr = "2001:db8::2".parse().unwrap();
    for kind in [
        ErrorKind::PacketTooBig { mtu: 1280 },
        ErrorKind::ParameterProblem {
            code: 2,
            pointer: 42,
            allow_multicast: true,
        },
    ] {
        assert!(
            icmp::error_reply(&original, kind, 1280, None)
                .unwrap()
                .is_none()
        );
        let reply = icmp::error_reply(&original, kind, 1280, Some(local))
            .unwrap()
            .unwrap();
        verify(&reply, true);
        assert_eq!(
            &reply[8..24],
            &"2001:db8::2"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets()
        );
    }
    for kind in [
        ErrorKind::PortUnreachable,
        ErrorKind::ProtocolUnreachable,
        ErrorKind::ParameterProblem {
            code: 2,
            pointer: 42,
            allow_multicast: false,
        },
    ] {
        assert!(
            icmp::error_reply(&original, kind, 1280, Some(local))
                .unwrap()
                .is_none()
        );
    }
}

#[test]
fn ipv6_extension_protocol_pointer_and_error_recursion_follow_original_headers() {
    let mut packet = udp::encode(&datagram(true, 100), 1280).unwrap();
    packet[6] = 60;
    packet.splice(40..40, [99, 0, 0, 0, 0, 0, 0, 0]);
    let len = (packet.len() - 40) as u16;
    packet[4..6].copy_from_slice(&len.to_be_bytes());
    let reply = icmp::error_reply(&packet, ErrorKind::ProtocolUnreachable, 1280, None)
        .unwrap()
        .unwrap();
    verify(&reply, true);
    assert_eq!(&reply[40..42], &[4, 1]);
    assert_eq!(&reply[44..48], &40u32.to_be_bytes());
    packet[40] = 58;
    packet[48] = 1;
    assert!(
        icmp::error_reply(&packet, ErrorKind::ProtocolUnreachable, 1280, None)
            .unwrap()
            .is_none()
    );
}

#[test]
fn mtu_and_timeout_errors_encode_fields_without_patching_quote() {
    for v6 in [false, true] {
        let original = udp::encode(&datagram(v6, 100), 1280).unwrap();
        let header = if v6 { 40 } else { 20 };
        for (kind, ty, code, value) in [
            (
                ErrorKind::PacketTooBig { mtu: 1400 },
                if v6 { 2 } else { 3 },
                if v6 { 0 } else { 4 },
                1400u32,
            ),
            (
                ErrorKind::ReassemblyTimeExceeded,
                if v6 { 3 } else { 11 },
                1,
                0,
            ),
        ] {
            let reply = icmp::error_reply(&original, kind, 1280, None)
                .unwrap()
                .unwrap();
            verify(&reply, v6);
            assert_eq!(&reply[header..header + 2], &[ty, code]);
            assert_eq!(&reply[header + 4..header + 8], &value.to_be_bytes());
            assert_eq!(&reply[header + 8..], original);
        }
    }
}

#[test]
fn ipv4_parameter_problem_encodes_header_pointer_and_preserves_option_quote() {
    let mut original = udp::encode(&datagram(false, 64), 1280).unwrap();
    original.splice(20..20, [0x82, 1, 0, 0]);
    let length = original.len() as u16;
    original[0] = 0x46;
    original[2..4].copy_from_slice(&length.to_be_bytes());
    common::ipv4(&mut original);
    let kind = ErrorKind::ParameterProblem {
        code: 0,
        pointer: 21,
        allow_multicast: false,
    };
    let reply = icmp::error_reply(&original, kind, 1280, None)
        .unwrap()
        .unwrap();
    verify(&reply, false);
    assert_eq!(&reply[20..22], &[12, 0]);
    assert_eq!(&reply[24..28], &[21, 0, 0, 0]);
    assert_eq!(&reply[28..], original);
    assert_eq!(
        icmp::decode_error(&reply).unwrap().unwrap().kind,
        icmp::FeedbackKind::ParameterProblem {
            code: 0,
            pointer: 21
        }
    );
    let invalid = ErrorKind::ParameterProblem {
        code: 0,
        pointer: 24,
        allow_multicast: false,
    };
    assert!(icmp::error_reply(&original, invalid, 1280, None).is_err());
}

#[test]
fn short_ipv4_unknown_protocol_quotes_all_available_bytes() {
    for length in 0..8 {
        let mut original = udp::encode(&datagram(false, 0), 1280).unwrap();
        original.truncate(20 + length);
        original[9] = 99;
        original[2..4].copy_from_slice(&((20 + length) as u16).to_be_bytes());
        common::ipv4(&mut original);
        let reply = icmp::error_reply(&original, ErrorKind::ProtocolUnreachable, 1280, None)
            .unwrap()
            .unwrap();
        verify(&reply, false);
        assert_eq!(&reply[28..], original);
    }
}

fn repair_icmp(bytes: &mut [u8], initial: etherparse::checksum::Sum16BitWords) {
    bytes[2..4].fill(0);
    let checksum = initial.add_slice(bytes).ones_complement();
    bytes[2..4].copy_from_slice(&checksum.to_ne_bytes());
}

fn repair_reply(reply: &mut [u8], v6: bool) {
    if v6 {
        let length = (reply.len() - 40) as u16;
        reply[4..6].copy_from_slice(&length.to_be_bytes());
        let pseudo = etherparse::checksum::Sum16BitWords::new()
            .add_slice(&reply[8..40])
            .add_2bytes(length.to_be_bytes())
            .add_2bytes([0, 58]);
        repair_icmp(&mut reply[40..], pseudo);
    } else {
        let length = reply.len() as u16;
        reply[2..4].copy_from_slice(&length.to_be_bytes());
        common::ipv4(reply);
        repair_icmp(&mut reply[20..], etherparse::checksum::Sum16BitWords::new());
    }
}

#[test]
fn incoming_error_accepts_truncated_original_and_keeps_udp_validation_signature() {
    for v6 in [false, true] {
        let data = datagram(v6, 4000);
        let original = udp::encode(&data, 65575).unwrap();
        let header = if v6 { 40 } else { 20 };
        for mtu in [0, 1280, 1400] {
            let kind = ErrorKind::PacketTooBig {
                mtu: if mtu == 0 { 1280 } else { mtu },
            };
            let mut reply = icmp::error_reply(&original, kind, 1280, None)
                .unwrap()
                .unwrap();
            if mtu == 0 {
                reply[header + 4..header + 8].fill(0);
            }
            reply.truncate(header + 8 + header + 8);
            repair_reply(&mut reply, v6);
            let feedback = icmp::decode_error(&reply).unwrap().unwrap();
            assert_eq!(feedback.local, data.source);
            assert_eq!(feedback.remote, data.destination);
            assert_eq!(feedback.quoted_len, original.len());
            assert_eq!(feedback.kind, icmp::FeedbackKind::PacketTooBig { mtu });
            assert_eq!(
                feedback.transport,
                icmp::QuotedTransport::Udp {
                    length: 4008,
                    checksum: u16::from_be_bytes(
                        original[header + 6..header + 8].try_into().unwrap()
                    )
                }
            );
        }
    }
}

#[test]
fn incoming_error_accepts_udp_first_fragment_but_not_missing_fragment_marker() {
    for v6 in [false, true] {
        let data = datagram(v6, 4000);
        let fragments = udp::encode_fragments(&data, 1500, 77).unwrap();
        let first = &fragments[0];
        let header = if v6 { 40 } else { 20 };
        let upper = if v6 { 48 } else { 20 };
        let mut reply = icmp::error_reply(first, ErrorKind::PacketTooBig { mtu: 1280 }, 1280, None)
            .unwrap()
            .unwrap();
        reply.truncate(header + 8 + upper + 8);
        repair_reply(&mut reply, v6);
        let feedback = icmp::decode_error(&reply).unwrap().unwrap();
        assert_eq!(feedback.quoted_len, first.len());
        assert_eq!(feedback.local, data.source);
        assert_eq!(feedback.remote, data.destination);
        assert!(matches!(
            feedback.transport,
            icmp::QuotedTransport::Udp { length: 4008, .. }
        ));

        let quote = header + 8;
        if v6 {
            reply[quote + 43] &= !1; // An atomic fragment cannot quote missing trailing payload.
        } else {
            reply[quote + 6] &= !0x20;
            common::ipv4(&mut reply[quote..]);
        }
        repair_reply(&mut reply, v6);
        assert!(icmp::decode_error(&reply).is_err());
        assert!(
            icmp::error_reply(
                &fragments[1],
                ErrorKind::PacketTooBig { mtu: 1280 },
                1280,
                None
            )
            .unwrap()
            .is_none()
        );
    }
}

#[test]
fn incoming_error_rejects_bad_checksum_spliced_source_and_wrong_quote_family() {
    for v6 in [false, true] {
        let original = udp::encode(&datagram(v6, 100), 1280).unwrap();
        let reply = icmp::error_reply(&original, ErrorKind::PortUnreachable, 1280, None)
            .unwrap()
            .unwrap();
        let header = if v6 { 40 } else { 20 };
        let mut bad = reply.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(icmp::decode_error(&bad).is_err());
        let mut spliced = reply.clone();
        spliced[header + 8 + if v6 { 8 } else { 12 }] ^= 1;
        if !v6 {
            common::ipv4(&mut spliced[header + 8..]);
        }
        repair_reply(&mut spliced, v6);
        assert!(icmp::decode_error(&spliced).unwrap().is_none());
        let mut wrong = reply.clone();
        wrong[header + 8] = if v6 { 0x45 } else { 0x60 };
        repair_reply(&mut wrong, v6);
        assert!(icmp::decode_error(&wrong).is_err());
        for length in 0..header + 8 + header + 8 {
            let mut truncated = reply[..length].to_vec();
            if length >= header + 8 {
                repair_reply(&mut truncated, v6);
            }
            assert!(!matches!(icmp::decode_error(&truncated), Ok(Some(_))));
        }
    }
}
