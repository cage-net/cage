mod common;

use bytes::Bytes;
use common::ipv4 as v4_checksum;
use std::{borrow::Cow, time::Duration};
use weft::{
    ip::{self, Error, Limits, Reassembler},
    udp::{self, Datagram},
};

fn data(v6: bool, length: usize) -> Datagram {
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
        payload: Bytes::from(
            (0..length)
                .map(|n| (n * 13 + n / 127) as u8)
                .collect::<Vec<_>>(),
        ),
    }
}
fn now(seconds: u64) -> Duration {
    Duration::from_secs(seconds)
}
fn assembler() -> Reassembler {
    Reassembler::new(Limits::default())
}
fn resize_ip(packet: &mut [u8]) {
    if packet[0] >> 4 == 4 {
        let len = packet.len() as u16;
        packet[2..4].copy_from_slice(&len.to_be_bytes());
        v4_checksum(packet);
    } else {
        let len = (packet.len() - 40) as u16;
        packet[4..6].copy_from_slice(&len.to_be_bytes());
    }
}
fn fragment_offset(packet: &mut [u8], bytes: usize) {
    if packet[0] >> 4 == 4 {
        let field = (u16::from_be_bytes([packet[6], packet[7]]) & 0xe000) | (bytes / 8) as u16;
        packet[6..8].copy_from_slice(&field.to_be_bytes());
        v4_checksum(packet);
    } else {
        let field = (bytes as u16 & !7) | u16::from(packet[43] & 7);
        packet[42..44].copy_from_slice(&field.to_be_bytes());
    }
}
fn ecn(packet: &mut [u8], value: u8) {
    if packet[0] >> 4 == 4 {
        packet[1] = (packet[1] & !3) | value;
        v4_checksum(packet);
    } else {
        packet[1] = (packet[1] & !0x30) | (value << 4);
    }
}

#[test]
fn ipv4_bad_option_lengths_report_the_original_header_byte_after_checksum_validation() {
    for (options, pointer) in [
        ([0x82, 0, 0, 0], 21),
        ([0x82, 1, 0, 0], 21),
        ([1, 0x82, 4, 0], 22),
        ([1, 1, 1, 0x82], 23),
    ] {
        let mut packet = udp::encode(&data(false, 8), 1280).unwrap();
        packet.splice(20..20, options);
        packet[0] = 0x46;
        resize_ip(&mut packet);
        let mut rx = assembler();
        assert_eq!(
            rx.ingest(now(0), &packet),
            Err(Error::ParameterProblem {
                code: 0,
                pointer,
                allow_multicast: false
            })
        );
        assert_eq!(rx.diagnostics().datagrams, 0);
        packet[10] ^= 1;
        assert_eq!(rx.ingest(now(0), &packet), Err(Error::Malformed));
    }
}

#[test]
fn ordinary_packets_are_borrowed_and_trailing_padding_is_removed() {
    for v6 in [false, true] {
        let expected = data(v6, 1200);
        let packet = udp::encode(&expected, 1280).unwrap();
        let mut padded = packet.clone();
        padded.extend_from_slice(&[0; 30]);
        let mut rx = assembler();
        let actual = rx.ingest(now(0), &padded).unwrap().unwrap();
        assert!(matches!(actual, Cow::Borrowed(_)));
        assert_eq!(actual.as_ref(), packet);
        assert_eq!(rx.diagnostics().datagrams, 0);
    }
}

#[test]
fn reverse_order_exact_duplicates_and_maximum_datagrams_reassemble() {
    for (v6, length) in [(false, 4096), (true, 4096), (false, 65507), (true, 65527)] {
        let expected = data(v6, length);
        let frames = udp::encode_fragments(&expected, 1280, 123).unwrap();
        let layout = udp::send_layout(length, v6, 1280).unwrap();
        assert_eq!(layout.packets, frames.len());
        assert_eq!(layout.bytes, frames.iter().map(Vec::len).sum::<usize>());
        let mut rx = assembler();
        let mut result = None;
        for (i, frame) in frames.iter().rev().enumerate() {
            assert!(frame.len() <= 1280);
            let out = rx.ingest(now(0), frame).unwrap();
            if i == 0 {
                assert!(rx.ingest(now(0), frame).unwrap().is_none());
            }
            if out.is_some() {
                result = out.map(Cow::into_owned);
            }
        }
        assert_eq!(udp::decode(&result.unwrap()), Ok(expected));
        let stats = rx.diagnostics();
        assert_eq!(
            (stats.datagrams, stats.fragments, stats.bytes, stats.timers),
            (0, 0, 0, 0)
        );
    }
}

#[test]
fn overlap_rejects_the_whole_datagram_until_original_deadline() {
    for v6 in [false, true] {
        let frames = udp::encode_fragments(&data(v6, 4096), 1280, 77).unwrap();
        let mut rx = assembler();
        rx.ingest(now(0), &frames[0]).unwrap();
        let mut overlap = frames[1].clone();
        fragment_offset(&mut overlap, 8);
        assert_eq!(rx.ingest(now(1), &overlap), Err(Error::Overlap));
        assert_eq!(rx.diagnostics().bytes, 0);
        assert_eq!(rx.diagnostics().fragments, 0);
        assert_eq!(rx.diagnostics().datagrams, 1);
        assert_eq!(rx.ingest(now(59), &frames[0]), Err(Error::Rejected));
        rx.expire(now(60)).unwrap();
        assert_eq!(rx.diagnostics().datagrams, 0);
        assert!(rx.ingest(now(60), &frames[0]).unwrap().is_none());
    }
}

fn atomic(mut packet: Vec<u8>, identification: u32) -> Vec<u8> {
    let protocol = packet[6];
    packet[6] = 44;
    packet.splice(40..40, [protocol, 0, 0, 0, 0, 0, 0, 0]);
    packet[44..48].copy_from_slice(&identification.to_be_bytes());
    resize_ip(&mut packet);
    packet
}

#[test]
fn ipv6_atomic_fragment_is_independent_of_pending_and_rejected_groups() {
    let frames = udp::encode_fragments(&data(true, 4096), 1280, 77).unwrap();
    let expected = data(true, 10);
    let small = atomic(udp::encode(&expected, 1280).unwrap(), 77);
    let mut rx = assembler();
    rx.ingest(now(0), &frames[0]).unwrap();
    let before = rx.diagnostics().bytes;
    let complete = rx.ingest(now(0), &small).unwrap().unwrap();
    assert_eq!(udp::decode(&complete), Ok(expected.clone()));
    assert_eq!(rx.diagnostics().bytes, before);
    let mut overlap = frames[1].clone();
    fragment_offset(&mut overlap, 8);
    assert_eq!(rx.ingest(now(0), &overlap), Err(Error::Overlap));
    let complete = rx.ingest(now(0), &small).unwrap().unwrap();
    assert_eq!(udp::decode(&complete), Ok(expected));
    assert_eq!(rx.diagnostics().datagrams, 1);
}

#[test]
fn timeout_is_fixed_and_reclaims_header_payload_and_timer() {
    let frames = udp::encode_fragments(&data(true, 4096), 1280, 7).unwrap();
    let mut rx = assembler();
    rx.ingest(now(0), &frames[0]).unwrap();
    rx.ingest(now(59), &frames[0]).unwrap();
    assert_eq!(rx.deadline(), Some(now(60)));
    assert_eq!(
        rx.ingest(now(58), &frames[1]),
        Err(Error::ClockWentBackwards)
    );
    rx.expire(now(60)).unwrap();
    let stats = rx.diagnostics();
    assert_eq!(
        (stats.datagrams, stats.fragments, stats.bytes, stats.timers),
        (0, 0, 0, 0)
    );
}

#[test]
fn timeout_returns_exact_original_first_fragment_with_options_and_extensions() {
    for v6 in [false, true] {
        let mut packet = udp::encode(&data(v6, 4096), 65535).unwrap();
        if v6 {
            packet = extensions(
                packet,
                &[(0, [0; 6]), (43, [253, 0, 0, 0, 0, 0]), (60, [0; 6])],
            );
        } else {
            packet.splice(20..20, [0x82, 4, 1, 2]);
            packet[0] = 0x46;
            packet[6] &= !0x40;
            resize_ip(&mut packet);
        }
        let frames = ip::fragment(packet, 1280, 123).unwrap();
        let mut rx = assembler();
        rx.ingest(now(0), &frames[1]).unwrap();
        rx.ingest(now(10), &frames[0]).unwrap();
        rx.ingest(now(59), &frames[0]).unwrap();
        assert!(rx.expire_one(now(59)).unwrap().is_none());
        assert_eq!(
            rx.expire_one(now(60)).unwrap().unwrap().into_packet(),
            frames[0]
        );
        assert!(rx.expire_one(now(60)).unwrap().is_none());
        assert_eq!(rx.diagnostics().bytes, 0);
        assert_eq!(rx.diagnostics().timers, 0);
    }
}

#[test]
fn timeout_does_not_report_nonfirst_rejected_or_completed_datagrams() {
    for v6 in [false, true] {
        let frames = udp::encode_fragments(&data(v6, 4096), 1280, 7).unwrap();
        let mut rx = assembler();
        rx.ingest(now(0), &frames[1]).unwrap();
        assert!(rx.expire_one(now(60)).unwrap().is_none());
        rx.ingest(now(60), &frames[0]).unwrap();
        let mut overlap = frames[1].clone();
        fragment_offset(&mut overlap, 8);
        assert_eq!(rx.ingest(now(60), &overlap), Err(Error::Overlap));
        assert!(rx.expire_one(now(120)).unwrap().is_none());
        for frame in &frames {
            rx.ingest(now(120), frame).unwrap();
        }
        assert!(rx.expire_one(now(180)).unwrap().is_none());
        assert_eq!(rx.diagnostics().bytes, 0);
    }
    // The original IPv6 Fragment Header also counts toward the byte budget so timeout quotes cannot bypass the limit.
    let frame = &udp::encode_fragments(&data(true, 4096), 1280, 7).unwrap()[0];
    let mut rx = Reassembler::new(Limits {
        bytes: 1279,
        ..Limits::default()
    });
    assert_eq!(rx.ingest(now(0), frame), Err(Error::ResourceLimit));
    assert_eq!(rx.diagnostics().bytes, 0);
    assert!(rx.expire_one(now(60)).unwrap().is_none());
}

#[test]
fn global_and_per_datagram_quotas_are_atomic_and_do_not_evict_other_groups() {
    let a = udp::encode_fragments(&data(true, 4096), 1280, 1).unwrap();
    let b = udp::encode_fragments(&data(true, 4096), 1280, 2).unwrap();
    let mut rx = Reassembler::new(Limits {
        fragments: 1,
        ..Limits::default()
    });
    rx.ingest(now(0), &a[0]).unwrap();
    let bytes = rx.diagnostics().bytes;
    assert_eq!(rx.ingest(now(0), &b[0]), Err(Error::ResourceLimit));
    assert_eq!(rx.diagnostics().bytes, bytes);
    assert_eq!(rx.diagnostics().fragments, 1);
    let mut rx = Reassembler::new(Limits {
        fragments_per_datagram: 1,
        ..Limits::default()
    });
    rx.ingest(now(0), &a[0]).unwrap();
    assert_eq!(rx.ingest(now(0), &a[1]), Err(Error::ResourceLimit));
    assert_eq!(rx.diagnostics().bytes, 0);
    let mut rx = Reassembler::new(Limits {
        bytes: 1280,
        datagrams: 1,
        ..Limits::default()
    });
    rx.ingest(now(0), &a[0]).unwrap();
    assert_eq!(rx.diagnostics().bytes, 1280); // Retains the original first-fragment Fragment Header for timeout quotes.
    assert_eq!(rx.ingest(now(0), &b[0]), Err(Error::ResourceLimit));
    assert_eq!(rx.diagnostics().datagrams, 1);
}

#[test]
fn invalid_fragment_alignment_terminal_length_and_offsets_are_rejected() {
    for v6 in [false, true] {
        let frames = udp::encode_fragments(&data(v6, 4096), 1280, 7).unwrap();
        let mut bad = frames[0].clone();
        bad.pop();
        resize_ip(&mut bad);
        assert!(assembler().ingest(now(0), &bad).is_err());
        let mut bad = frames.last().unwrap().clone();
        fragment_offset(&mut bad, 65528);
        assert!(assembler().ingest(now(0), &bad).is_err());
        let mut rx = assembler();
        rx.ingest(now(0), frames.last().unwrap()).unwrap();
        let mut conflict = frames[1].clone();
        if v6 {
            conflict[43] &= !1;
        } else {
            conflict[6] &= !0x20;
            v4_checksum(&mut conflict);
        }
        assert!(rx.ingest(now(0), &conflict).is_err());
        assert_eq!(rx.diagnostics().bytes, 0);
    }
}

fn extensions(mut packet: Vec<u8>, headers: &[(u8, [u8; 6])]) -> Vec<u8> {
    let protocol = packet[6];
    let mut body = Vec::new();
    for (i, (_, content)) in headers.iter().enumerate() {
        body.extend_from_slice(&[headers.get(i + 1).map_or(protocol, |h| h.0), 0]);
        body.extend_from_slice(content);
    }
    packet[6] = headers.first().map_or(protocol, |h| h.0);
    packet.splice(40..40, body);
    resize_ip(&mut packet);
    packet
}

#[test]
fn ipv6_hop_destination_routing_and_unknown_skippable_options_are_processed_in_order() {
    let expected = data(true, 100);
    let packet = extensions(
        udp::encode(&expected, 1280).unwrap(),
        &[
            (0, [0; 6]),
            (60, [0x22, 0, 0, 0, 0, 0]),
            (43, [253, 0, 0, 0, 0, 0]),
        ],
    );
    let complete = assembler()
        .ingest(now(0), &packet)
        .unwrap()
        .unwrap()
        .into_owned();
    assert_eq!(complete[6], 17);
    assert_eq!(udp::decode(&complete), Ok(expected));
}

#[test]
fn ipv6_unknown_option_action_bits_and_routing_pointers_are_preserved() {
    for (kind, expected) in [
        (0x40, Error::Unsupported),
        (
            0x80,
            Error::ParameterProblem {
                code: 2,
                pointer: 42,
                allow_multicast: true,
            },
        ),
        (
            0xc0,
            Error::ParameterProblem {
                code: 2,
                pointer: 42,
                allow_multicast: false,
            },
        ),
    ] {
        let packet = extensions(
            udp::encode(&data(true, 10), 1280).unwrap(),
            &[(0, [kind, 0, 0, 0, 0, 0])],
        );
        assert_eq!(assembler().ingest(now(0), &packet), Err(expected));
    }
    let packet = extensions(
        udp::encode(&data(true, 10), 1280).unwrap(),
        &[(43, [253, 1, 0, 0, 0, 0])],
    );
    assert_eq!(
        assembler().ingest(now(0), &packet),
        Err(Error::ParameterProblem {
            code: 0,
            pointer: 42,
            allow_multicast: false
        })
    );
    let packet = extensions(
        udp::encode(&data(true, 10), 1280).unwrap(),
        &[(60, [0; 6]), (0, [0; 6])],
    );
    assert_eq!(
        assembler().ingest(now(0), &packet),
        Err(Error::ParameterProblem {
            code: 1,
            pointer: 40,
            allow_multicast: false
        })
    );
}

#[test]
fn extension_limits_malformed_options_no_next_and_nested_fragments() {
    let packet = extensions(
        udp::encode(&data(true, 10), 1280).unwrap(),
        &[(60, [0; 6]), (60, [0; 6])],
    );
    let mut rx = Reassembler::new(Limits {
        extension_headers: 1,
        ..Limits::default()
    });
    assert_eq!(rx.ingest(now(0), &packet), Err(Error::ResourceLimit));
    let packet = extensions(
        udp::encode(&data(true, 10), 1280).unwrap(),
        &[(60, [0x22, 20, 0, 0, 0, 0])],
    );
    assert_eq!(
        assembler().ingest(now(0), &packet),
        Err(Error::ParameterProblem {
            code: 0,
            pointer: 43,
            allow_multicast: false
        })
    );
    let mut packet = udp::encode(&data(true, 10), 1280).unwrap();
    packet[6] = 59;
    assert_eq!(assembler().ingest(now(0), &packet), Ok(None));
    let packet = atomic(atomic(udp::encode(&data(true, 10), 1280).unwrap(), 2), 1);
    assert_eq!(assembler().ingest(now(0), &packet), Err(Error::Malformed));
}

#[test]
fn ipv6_fragment_with_extensions_on_both_sides_of_fragment_header_reassembles() {
    let expected = data(true, 4096);
    let packet = extensions(
        udp::encode(&expected, 65575).unwrap(),
        &[(0, [0; 6]), (43, [253, 0, 0, 0, 0, 0]), (60, [0; 6])],
    );
    let frames = ip::fragment(packet, 1280, 123).unwrap();
    assert_eq!(frames[0][48], 44); // Next Header of the Routing Header.
    assert_eq!(frames[0][56], 60); // Next Header of the Fragment Header.
    let mut rx = assembler();
    let mut output = None;
    for frame in frames.iter().rev() {
        if let Some(result) = rx.ingest(now(0), frame).unwrap() {
            output = Some(result.into_owned());
        }
    }
    assert_eq!(udp::decode(&output.unwrap()), Ok(expected));
}

#[test]
fn ipv6_first_fragment_must_contain_the_complete_transport_header() {
    let frames = udp::encode_fragments(&data(true, 4096), 1280, 7).unwrap();
    let mut short = frames[0][..52].to_vec();
    resize_ip(&mut short);
    let mut rx = assembler();
    assert_eq!(rx.ingest(now(0), &short), Err(Error::Malformed));
    assert_eq!(rx.ingest(now(0), &frames[0]), Err(Error::Rejected));
    assert_eq!(rx.diagnostics().bytes, 0);
    let mut short_tcp = frames[0][..56].to_vec();
    short_tcp[40] = 6;
    resize_ip(&mut short_tcp);
    assert_eq!(
        assembler().ingest(now(0), &short_tcp),
        Err(Error::ParameterProblem {
            code: 3,
            pointer: 0,
            allow_multicast: false
        })
    );
}

#[test]
fn ipv4_copied_options_are_present_in_later_fragments_and_first_header_is_restored() {
    let expected = data(false, 4096);
    let mut packet = udp::encode(&expected, 65535).unwrap();
    packet.splice(20..20, [0x82, 4, 0, 0, 0x02, 4, 0, 0]);
    let total = packet.len() as u16;
    packet[0] = 0x47;
    packet[2..4].copy_from_slice(&total.to_be_bytes());
    packet[6] &= !0x40;
    v4_checksum(&mut packet);
    let frames = ip::fragment(packet, 1280, 88).unwrap();
    assert_eq!((frames[0][0] & 15) * 4, 28);
    assert_eq!((frames[1][0] & 15) * 4, 24);
    assert_eq!(&frames[1][20..24], &[0x82, 4, 0, 0]);
    let mut rx = assembler();
    let mut output = None;
    for frame in frames.iter().rev() {
        if let Some(packet) = rx.ingest(now(0), frame).unwrap() {
            output = Some(packet.into_owned());
        }
    }
    let output = output.unwrap();
    assert_eq!((output[0] & 15) * 4, 28);
    assert_eq!(udp::decode(&output), Ok(expected));
}

#[test]
fn ecn_congestion_mark_is_not_lost_and_incompatible_markings_reject_the_group() {
    for v6 in [false, true] {
        let mut frames = udp::encode_fragments(&data(v6, 4096), 1280, 77).unwrap();
        for frame in &mut frames {
            ecn(frame, 2);
        }
        ecn(&mut frames[1], 3);
        let mut rx = assembler();
        let mut output = None;
        for frame in &frames {
            if let Some(packet) = rx.ingest(now(0), frame).unwrap() {
                output = Some(packet.into_owned());
            }
        }
        let output = output.unwrap();
        assert_eq!(
            if v6 {
                (output[1] >> 4) & 3
            } else {
                output[1] & 3
            },
            3
        );
        ecn(&mut frames[0], 0);
        let mut rx = assembler();
        rx.ingest(now(0), &frames[0]).unwrap();
        assert_eq!(rx.ingest(now(0), &frames[1]), Err(Error::Malformed));
        assert_eq!(rx.diagnostics().bytes, 0);
    }
}

#[test]
fn checksums_lengths_and_df_are_validated_before_allocating_reassembly_state() {
    let mut packet = udp::encode(&data(false, 4096), 65535).unwrap();
    assert_eq!(ip::fragment(packet.clone(), 1280, 1), Err(Error::TooLarge));
    packet[10] ^= 1;
    assert_eq!(assembler().ingest(now(0), &packet), Err(Error::Malformed));
    let mut packet = udp::encode(&data(false, 10), 1280).unwrap();
    packet[0] = 0x44;
    v4_checksum(&mut packet);
    assert_eq!(assembler().ingest(now(0), &packet), Err(Error::Malformed));
    for v6 in [false, true] {
        let packet = udp::encode(&data(v6, 10), 1280).unwrap();
        for length in 0..packet.len() {
            assert!(assembler().ingest(now(0), &packet[..length]).is_err());
        }
    }
}

#[test]
fn deterministic_malformed_input_cannot_panic_or_exceed_resource_limits() {
    let mut random = 0x7123_abcd_u32;
    let mut rx = Reassembler::new(Limits {
        datagrams: 16,
        fragments: 32,
        bytes: 8192,
        ..Limits::default()
    });
    for n in 0..20000 {
        let mut packet = vec![0; n % 256];
        for byte in &mut packet {
            random = random.wrapping_mul(1664525).wrapping_add(1013904223);
            *byte = (random >> 24) as u8;
        }
        let _ = rx.ingest(now(0), &packet);
        let stats = rx.diagnostics();
        assert!(
            stats.datagrams <= 16
                && stats.fragments <= 32
                && stats.bytes <= 8192
                && stats.timers <= 16
        );
    }
}

#[test]
fn fragmentation_layout_matches_actual_packets_at_alignment_boundaries() {
    for v6 in [false, true] {
        for mtu in [68, 128, 576, 1280, 1500] {
            for length in [0, 1, 7, 8, 100, 2508, 2892, 65507] {
                let expected = data(v6, length);
                let frames = udp::encode_fragments(&expected, mtu, 17).unwrap();
                let layout = udp::send_layout(length, v6, mtu).unwrap();
                assert_eq!(
                    layout.packets,
                    frames.len(),
                    "family={v6}, mtu={mtu}, payload={length}"
                );
                assert_eq!(layout.bytes, frames.iter().map(Vec::len).sum::<usize>());
                assert!(frames.iter().all(|frame| frame.len() <= mtu));
            }
        }
    }
    // The trailing fragment need not be 8-byte aligned and must not spawn an extra tiny fragment.
    assert_eq!(udp::send_layout(2508, false, 1280).unwrap().packets, 2);
    assert_eq!(udp::send_layout(2892, true, 1500).unwrap().packets, 2);
}

#[test]
fn valid_fragment_mutations_remain_bounded_and_never_panic() {
    let mut random = 0x951c_ab32_u32;
    for v6 in [false, true] {
        let frames = udp::encode_fragments(&data(v6, 4096), 1280, 91).unwrap();
        let mut rx = Reassembler::new(Limits {
            datagrams: 16,
            fragments: 32,
            bytes: 8192,
            ..Limits::default()
        });
        for _ in 0..5000 {
            random = random.wrapping_mul(1664525).wrapping_add(1013904223);
            let mut frame = frames[random as usize % frames.len()].clone();
            random = random.wrapping_mul(1664525).wrapping_add(1013904223);
            let offset = random as usize % if v6 { 64 } else { 28 };
            frame[offset] ^= (random >> 24) as u8;
            if !v6 {
                v4_checksum(&mut frame);
            }
            let _ = rx.ingest(now(0), &frame);
            let stats = rx.diagnostics();
            assert!(
                stats.datagrams <= 16
                    && stats.fragments <= 32
                    && stats.bytes <= 8192
                    && stats.timers <= 16
            );
        }
    }
}

#[test]
fn tcp_fragments_reassemble_before_transport_checksum_and_flag_processing() {
    use weft::packet::{self, Control, Segment, TcpPacket};
    for v6 in [false, true] {
        let endpoints = data(v6, 0);
        let expected = TcpPacket {
            source: endpoints.source,
            destination: endpoints.destination,
            segment: Segment {
                sequence: u32::MAX - 10,
                acknowledgement: Some(123),
                control: Control::Syn,
                window: 65535,
                max_segment_size: Some(1220),
                window_scale: Some(5),
                sack_permitted: true,
                payload: data(v6, 4096).payload,
                ..Segment::default()
            },
        };
        let mut packet = packet::encode_tcp(&expected, 65535).unwrap();
        if !v6 {
            packet[6] &= !0x40;
            v4_checksum(&mut packet);
        }
        let frames = ip::fragment(packet, 1280, 19).unwrap();
        let mut rx = assembler();
        let mut result = None;
        for frame in frames.iter().rev() {
            if let Some(output) = rx.ingest(now(0), frame).unwrap() {
                result = Some(output.into_owned());
            }
        }
        assert_eq!(packet::decode_tcp(&result.unwrap()), Ok(expected));
    }
}
