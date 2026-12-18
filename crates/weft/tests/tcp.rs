use std::{net::SocketAddr, time::Duration};

use bytes::Bytes;
use weft::{
    packet::{self, Control, Segment, TcpPacket},
    tcp::{Config, Connection, Error, State},
};

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// Per-packet assertion tests use immediate ACKs; delayed ACKs have dedicated tests.
fn immediate_ack() -> Config {
    Config {
        ack_delay: Duration::ZERO,
        ..Config::default()
    }
}
fn endpoints(v6: bool) -> (SocketAddr, SocketAddr) {
    if v6 {
        (
            "[2001:db8::1]:40000".parse().unwrap(),
            "[2001:db8::2]:443".parse().unwrap(),
        )
    } else {
        (
            "192.0.2.1:40000".parse().unwrap(),
            "192.0.2.2:443".parse().unwrap(),
        )
    }
}

fn next(connection: &mut Connection, now: u64) -> TcpPacket {
    let packet = connection
        .poll_transmit(ms(now))
        .unwrap()
        .expect("expected packet");
    let encoded = packet::encode_tcp(&packet, 1280).unwrap();
    assert_eq!(packet::decode_tcp(&encoded).unwrap(), packet);
    packet
}

fn handshake(v6: bool, config: Config) -> (Connection, Connection) {
    handshake_with_peer(v6, config.clone(), config)
}

fn handshake_with_peer(v6: bool, config: Config, peer: Config) -> (Connection, Connection) {
    let (a, b) = endpoints(v6);
    let mut client = Connection::connect(a, b, config, ms(0), u32::MAX - 20).unwrap();
    let syn = next(&mut client, 0);
    assert_eq!(syn.segment.control, Control::Syn);
    assert_eq!(syn.segment.acknowledgement, None);
    let mut server = Connection::accept(peer, ms(10), 500, &syn).unwrap();
    let syn_ack = next(&mut server, 10);
    client.receive(ms(20), &syn_ack).unwrap();
    assert_eq!(client.state(), State::Established);
    let ack = next(&mut client, 20);
    server.receive(ms(30), &ack).unwrap();
    assert_eq!(server.state(), State::Established);
    (client, server)
}

#[test]
fn persistent_ecn_at_one_segment_reduces_rate_without_repeated_ack_amplification() {
    let (mut client, mut server) = handshake(false, immediate_ack());
    let mut now = 40;
    let mut prior_wait = Duration::ZERO;
    client.write(&[7]).unwrap();
    for _ in 0..8 {
        let mut data = next(&mut client, now);
        data.segment.ecn = 3;
        server.receive(ms(now + 10), &data).unwrap();
        let ack = next(&mut server, now + 10);
        now += 20;
        client.receive(ms(now), &ack).unwrap();
        let responses = client.statistics().ecn_responses;
        client.receive(ms(now), &ack).unwrap();
        assert_eq!(client.statistics().ecn_responses, responses);
        client.write(&[7]).unwrap();
        if client.congestion_window() == 1228 {
            let at = client.deadline().unwrap();
            let wait = at - ms(now);
            assert!(wait >= ms(20));
            if !prior_wait.is_zero() {
                assert!(wait >= prior_wait * 2);
            }
            prior_wait = wait;
            assert!(client.poll_transmit(ms(now + 1)).unwrap().is_none());
            now = at.as_millis() as u64;
        } else {
            now += 10;
        }
    }
    assert!(!prior_wait.is_zero());
}

#[test]
fn tcp_pmtu_blackhole_falls_back_without_icmp_and_keeps_original_bytes() {
    for cc in [
        weft::tcp::Congestion::Reno,
        weft::tcp::Congestion::Cubic,
    ] {
        for v6 in [false, true] {
            let (mut client, mut server) = handshake(
                v6,
                Config {
                    mtu: 1500,
                    congestion: cc,
                    keep_alive: None,
                    ..immediate_ack()
                },
            );
            let expected: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
            client.write(&expected).unwrap();
            let path = if v6 { 1280 } else { 1006 };
            let mut received = Vec::new();
            let mut dropped = 0;
            let mut finished = false;
            for tick in 4..2000 {
                let now = ms(tick * 10);
                while let Some(packet) = client.poll_transmit(now).unwrap() {
                    let wire = packet::encode_tcp(&packet, 1500).unwrap();
                    if wire.len() > path {
                        dropped += 1;
                        continue;
                    }
                    server
                        .receive(now, &packet::decode_tcp(&wire).unwrap())
                        .unwrap();
                }
                let mut bytes = [0; 4096];
                if let Ok(n) = server.read(&mut bytes) {
                    received.extend_from_slice(&bytes[..n]);
                }
                while let Some(ack) = server.poll_transmit(now).unwrap() {
                    client.receive(now, &ack).unwrap();
                }
                if received.len() == expected.len() && client.buffered_send() == 0 {
                    finished = true;
                    break;
                }
            }
            assert!(finished, "blackhole stalled {v6} {cc:?}");
            assert_eq!(received, expected);
            assert!(dropped > 0);
            assert_eq!(client.path_mtu(), path);
            assert!(client.statistics().pmtu_blackholes > 0);
            assert_eq!(client.statistics().pmtu_updates, 0);
            assert!(client.statistics().rto >= 2);
        }
    }
}

#[test]
fn delayed_ack_has_fixed_deadline_two_segment_trigger_and_immediate_gap_or_fin() {
    let config = Config {
        ack_delay: ms(40),
        ..immediate_ack()
    };
    let (mut client, mut server) = handshake(false, config.clone());
    client.write(b"data").unwrap();
    server.receive(ms(50), &next(&mut client, 40)).unwrap();
    assert!(server.poll_transmit(ms(50)).unwrap().is_none());
    assert_eq!(server.deadline(), Some(ms(90)));
    assert!(server.poll_transmit(ms(89)).unwrap().is_none());
    client.receive(ms(100), &next(&mut server, 90)).unwrap();
    client.write(&vec![7; 4000]).unwrap();
    server.receive(ms(120), &next(&mut client, 110)).unwrap();
    assert!(server.poll_transmit(ms(120)).unwrap().is_none());
    server.receive(ms(121), &next(&mut client, 110)).unwrap();
    assert!(next(&mut server, 121).segment.payload.is_empty());

    let (mut client, mut server) = handshake(false, config.clone());
    client.write(&vec![7; 4000]).unwrap();
    let first = next(&mut client, 40);
    let second = next(&mut client, 40);
    server.receive(ms(50), &second).unwrap();
    assert!(
        next(&mut server, 50)
            .segment
            .sacks
            .iter()
            .any(Option::is_some)
    );
    server.receive(ms(60), &first).unwrap();
    assert!(
        next(&mut server, 60)
            .segment
            .sacks
            .iter()
            .all(Option::is_none)
    );
    let (mut client, mut server) = handshake(false, config);
    client.write(b"last").unwrap();
    let mut fin = next(&mut client, 40);
    fin.segment.control = Control::Fin;
    server.receive(ms(50), &fin).unwrap();
    assert!(next(&mut server, 50).segment.acknowledgement.is_some());
    let (local, remote) = endpoints(false);
    assert!(
        Connection::connect(
            local,
            remote,
            Config {
                ack_delay: ms(500),
                ..immediate_ack()
            },
            ms(0),
            1
        )
        .is_err()
    );
}

#[test]
fn pacing_spaces_payload_but_does_not_delay_ack_or_accumulate_idle_credit() {
    let (mut client, mut server) = handshake(
        false,
        Config {
            pacing: true,
            ..immediate_ack()
        },
    );
    client.write(&vec![7; 32768]).unwrap();
    let first = next(&mut client, 40);
    assert!(client.poll_transmit(ms(40)).unwrap().is_none());
    assert_eq!(client.deadline(), Some(ms(42)));
    assert!(client.poll_transmit(ms(41)).unwrap().is_none());
    let second = next(&mut client, 42);
    assert!(client.poll_transmit(ms(42)).unwrap().is_none());
    server.receive(ms(50), &first).unwrap();
    server.write(b"response").unwrap();
    let response = next(&mut server, 50);
    client.receive(ms(51), &response).unwrap();
    // Client's prior pacing deadline has expired, allowing at most one segment; the ACK piggybacks on it.
    let third = next(&mut client, 51);
    assert!(!third.segment.payload.is_empty());
    assert!(client.poll_transmit(ms(51)).unwrap().is_none());
    server.receive(ms(52), &second).unwrap();
    let mut incoming = next(&mut server, 52);
    incoming.segment.payload = Bytes::from_static(b"more");
    incoming.segment.sequence = response
        .segment
        .sequence
        .wrapping_add(response.segment.payload.len() as u32);
    client.receive(ms(52), &incoming).unwrap();
    let immediate = next(&mut client, 52);
    assert!(immediate.segment.payload.is_empty());
    assert!(client.poll_transmit(ms(52)).unwrap().is_none());
    // Late polling must not accumulate unbounded burst credit.
    let _one = next(&mut client, 100);
    assert!(client.poll_transmit(ms(100)).unwrap().is_none());
}

#[test]
fn ecn_negotiation_ce_echo_window_reduction_cwr_and_retransmission_marks() {
    for v6 in [false, true] {
        let (mut client, mut server) = handshake(v6, immediate_ack());
        client.write(&vec![7; 100_000]).unwrap();
        let original = client.congestion_window();
        let mut flight = Vec::new();
        while let Some(packet) = client.poll_transmit(ms(40)).unwrap() {
            if !packet.segment.payload.is_empty() {
                assert_eq!(packet.segment.ecn, 2);
                flight.push(packet);
            }
        }
        let mut marked = flight[0].clone();
        marked.segment.ecn = 3;
        server.receive(ms(50), &marked).unwrap();
        let echo = next(&mut server, 50);
        assert!(echo.segment.ece);
        assert_eq!(echo.segment.ecn, 0);
        client.receive(ms(60), &echo).unwrap();
        let reduced = client.congestion_window();
        assert_eq!(reduced, original / 2);
        client.receive(ms(61), &echo).unwrap();
        assert_eq!(client.congestion_window(), reduced);
        for packet in &flight[1..] {
            server.receive(ms(70), packet).unwrap();
            client.receive(ms(80), &next(&mut server, 70)).unwrap();
        }
        assert_eq!(client.statistics().ecn_responses, 1);
        let cwr = next(&mut client, 90);
        assert!(cwr.segment.cwr);
        assert_eq!(cwr.segment.ecn, 2);
        server.receive(ms(100), &cwr).unwrap();
        let ack = next(&mut server, 100);
        assert!(!ack.segment.ece);
        client.receive(ms(110), &ack).unwrap();
        // Valid ECN negotiation must not mark retransmissions with ECT; loss still recovers via RTO.
        let _lost = next(&mut client, 120);
        let retransmission = next(&mut client, 1120);
        assert!(!retransmission.segment.payload.is_empty());
        assert_eq!(retransmission.segment.ecn, 0);
        assert!(!retransmission.segment.cwr);
    }
}

#[test]
fn ecn_syn_falls_back_after_timeout_and_unnegotiated_feedback_is_ignored() {
    let (local, remote) = endpoints(false);
    let mut client = Connection::connect(local, remote, immediate_ack(), ms(0), 100).unwrap();
    let syn = next(&mut client, 0);
    assert!(syn.segment.ece && syn.segment.cwr);
    assert_eq!(syn.segment.ecn, 0);
    let retry = next(&mut client, 1000);
    assert!(!retry.segment.ece && !retry.segment.cwr);
    let mut old_peer = Connection::accept(immediate_ack(), ms(10), 500, &syn).unwrap();
    let late_syn_ack = next(&mut old_peer, 10);
    client.receive(ms(1010), &late_syn_ack).unwrap();
    client.write(b"late agreement").unwrap();
    assert_eq!(next(&mut client, 1020).segment.ecn, 2);
    let (mut client, mut server) = handshake(
        false,
        Config {
            ecn: false,
            ..immediate_ack()
        },
    );
    client.write(b"no ECN").unwrap();
    let mut data = next(&mut client, 40);
    assert_eq!(data.segment.ecn, 0);
    data.segment.ecn = 3;
    server.receive(ms(50), &data).unwrap();
    let mut ack = next(&mut server, 50);
    assert!(!ack.segment.ece);
    ack.segment.ece = true;
    client.receive(ms(60), &ack).unwrap();
    assert_eq!(client.statistics().ecn_responses, 0);
}

#[test]
fn validated_pmtu_resegments_flight_scales_window_and_expires_without_rto() {
    use weft::icmp::{self, ErrorKind};
    use weft::tcp::Congestion;
    for cc in [Congestion::Reno, Congestion::Cubic] {
        for (v6, advertised, path) in [
            (false, 1000, 1000),
            (false, 68, 68),
            (false, 0, 1492),
            (true, 1280, 1280),
        ] {
            let (mut client, mut server) = handshake(
                v6,
                Config {
                    mtu: 1500,
                    congestion: cc,
                    keep_alive: None,
                    idle_timeout: Duration::from_secs(3600),
                    ..immediate_ack()
                },
            );
            let data = vec![7; 8192];
            client.write(&data).unwrap();
            let mut rejected = Vec::new();
            while let Some(packet) = client.poll_transmit(ms(40)).unwrap() {
                let wire = packet::encode_tcp(&packet, 1500).unwrap();
                if wire.len() > path {
                    rejected.push(wire);
                } else {
                    server.receive(ms(40), &packet).unwrap();
                }
            }
            let mut wire = icmp::error_reply(
                &rejected[0],
                ErrorKind::PacketTooBig {
                    mtu: if advertised == 0 { 1492 } else { advertised },
                },
                1500,
                None,
            )
            .unwrap()
            .unwrap();
            if advertised == 0 {
                wire[24..28].fill(0);
                wire[22..24].fill(0);
                let checksum = etherparse::checksum::Sum16BitWords::new()
                    .add_slice(&wire[20..])
                    .ones_complement();
                wire[22..24].copy_from_slice(&checksum.to_ne_bytes());
            }
            let feedback = icmp::decode_error(&wire).unwrap().unwrap();
            let old = client.congestion_window();
            assert!(client.receive_feedback(ms(50), &feedback).unwrap());
            assert_eq!(client.path_mtu(), path);
            assert!(client.congestion_window() < old);
            let mut batches = 0;
            while client.buffered_send() > 0 {
                batches += 1;
                assert!(batches < 10000);
                let window = client.congestion_window();
                let mut burst = Vec::new();
                while let Some(packet) = client.poll_transmit(ms(60)).unwrap() {
                    let wire = packet::encode_tcp(&packet, 1500).unwrap();
                    assert!(wire.len() <= path);
                    if !packet.segment.payload.is_empty() {
                        burst.push(packet);
                    }
                }
                assert!(!burst.is_empty());
                assert!(burst.iter().map(|p| p.segment.payload.len()).sum::<usize>() <= window);
                for packet in burst {
                    server.receive(ms(60), &packet).unwrap();
                    let ack = server.poll_transmit(ms(60)).unwrap().unwrap();
                    client.receive(ms(60), &ack).unwrap();
                }
            }
            let mut received = vec![0; 8192];
            assert_eq!(server.read(&mut received).unwrap(), 8192);
            assert_eq!(received, data);
            assert_eq!(client.statistics().rto, 0);
            assert_eq!(client.statistics().fast_responses, 0);
            assert!(!client.receive_feedback(ms(70), &feedback).unwrap());
            client.poll_transmit(ms(600_050)).unwrap();
            assert_eq!(client.path_mtu(), 1500);
        }
    }
}

#[test]
fn pmtu_ignores_untransmitted_stale_oversized_or_below_ipv6_minimum_claims() {
    use weft::icmp::{Feedback, FeedbackKind, QuotedTransport};
    for v6 in [false, true] {
        let (mut client, _) = handshake(
            v6,
            Config {
                mtu: 1500,
                ..immediate_ack()
            },
        );
        client.write(&[7; 4000]).unwrap();
        let first = client.poll_transmit(ms(40)).unwrap().unwrap();
        let original = Feedback {
            local: client.local_addr(),
            remote: client.peer_addr(),
            quoted_len: 1500,
            transport: QuotedTransport::Tcp {
                sequence: first.segment.sequence,
            },
            kind: FeedbackKind::PacketTooBig {
                mtu: if v6 { 1280 } else { 1000 },
            },
        };
        for feedback in [
            Feedback {
                transport: QuotedTransport::Tcp {
                    sequence: first.segment.sequence.wrapping_sub(1),
                },
                ..original
            },
            Feedback {
                quoted_len: original.quoted_len - 1,
                ..original
            },
            Feedback {
                quoted_len: 60000,
                ..original
            },
            Feedback {
                kind: FeedbackKind::PacketTooBig {
                    mtu: if v6 { 1279 } else { 67 },
                },
                ..original
            },
            Feedback {
                kind: FeedbackKind::PacketTooBig { mtu: 1500 },
                ..original
            },
        ] {
            assert!(!client.receive_feedback(ms(50), &feedback).unwrap());
            assert_eq!(client.path_mtu(), 1500);
        }
        assert!(client.receive_feedback(ms(50), &original).unwrap());
    }
}

#[test]
fn established_tcp_treats_unreachable_as_soft_and_keeps_payload_delivery() {
    use weft::icmp::{self, ErrorKind};
    for v6 in [false, true] {
        let (mut client, mut server) = handshake(v6, immediate_ack());
        client.write(b"survives ICMP").unwrap();
        let data = next(&mut client, 40);
        let wire = packet::encode_tcp(&data, 1280).unwrap();
        let error = icmp::error_reply(&wire, ErrorKind::PortUnreachable, 1280, None)
            .unwrap()
            .unwrap();
        let feedback = icmp::decode_error(&error).unwrap().unwrap();
        assert!(client.receive_feedback(ms(50), &feedback).unwrap());
        assert_eq!(client.take_soft_error(), Some(feedback));
        assert_eq!(client.take_soft_error(), None);
        assert_eq!(client.state(), State::Established);
        server.receive(ms(60), &data).unwrap();
        client.receive(ms(70), &next(&mut server, 60)).unwrap();
        let mut actual = [0; 32];
        let n = server.read(&mut actual).unwrap();
        assert_eq!(&actual[..n], b"survives ICMP");
        assert_eq!(client.buffered_send(), 0);
    }
}

#[test]
fn tcp_soft_errors_require_current_transmissions_keep_first_and_allow_retry() {
    use weft::icmp::{Feedback, FeedbackKind, QuotedTransport};
    for v6 in [false, true] {
        let (mut client, mut server) = handshake(v6, immediate_ack());
        client.write(b"still reliable").unwrap();
        let data = next(&mut client, 40);
        let original = Feedback {
            local: data.source,
            remote: data.destination,
            quoted_len: packet::encode_tcp(&data, 1280).unwrap().len(),
            transport: QuotedTransport::Tcp {
                sequence: data.segment.sequence,
            },
            kind: FeedbackKind::TimeExceeded { code: 0 },
        };
        for invalid in [
            Feedback {
                transport: QuotedTransport::Tcp {
                    sequence: data.segment.sequence.wrapping_sub(1),
                },
                ..original
            },
            Feedback {
                transport: QuotedTransport::Tcp {
                    sequence: data
                        .segment
                        .sequence
                        .wrapping_add(data.segment.payload.len() as u32),
                },
                ..original
            },
            Feedback {
                quoted_len: 65535,
                ..original
            },
            Feedback {
                quoted_len: 0,
                ..original
            },
            Feedback {
                local: server.local_addr(),
                ..original
            },
        ] {
            assert!(!client.receive_feedback(ms(50), &invalid).unwrap());
            assert!(client.take_soft_error().is_none());
        }
        assert!(client.receive_feedback(ms(50), &original).unwrap());
        let later = Feedback {
            kind: FeedbackKind::Unreachable { code: 1 },
            ..original
        };
        assert!(client.receive_feedback(ms(50), &later).unwrap());
        assert_eq!(client.take_soft_error(), Some(original));
        assert!(client.take_soft_error().is_none());
        assert!(client.receive_feedback(ms(50), &later).unwrap());
        // Soft error notifications do not cancel reliable transmission; the 1s RTO still retransmits the same payload.
        let repair = next(&mut client, 1040);
        assert_eq!(repair.segment.payload, data.segment.payload);
        server.receive(ms(1050), &repair).unwrap();
        client.receive(ms(1060), &next(&mut server, 1050)).unwrap();
        assert_eq!(client.take_soft_error(), Some(later));
        assert!(!client.receive_feedback(ms(1070), &original).unwrap());
        assert_eq!(client.state(), State::Established);
        assert_eq!(client.buffered_send(), 0);
    }
}

#[test]
fn minimum_ipv4_pmtu_keeps_timestamps_and_trims_advertised_sack_to_fit() {
    use weft::icmp::{self, ErrorKind};
    let (mut client, mut server) = handshake(
        false,
        Config {
            mtu: 1500,
            ..immediate_ack()
        },
    );
    server.write(&vec![9; 10000]).unwrap();
    let mut flight = Vec::new();
    while let Some(packet) = server.poll_transmit(ms(40)).unwrap() {
        if !packet.segment.payload.is_empty() {
            flight.push(packet);
        }
    }
    for index in [1, 3, 5] {
        client.receive(ms(50), &flight[index]).unwrap();
    }
    client.write(&vec![7; 1000]).unwrap();
    let original = client.poll_transmit(ms(60)).unwrap().unwrap();
    assert_eq!(original.segment.sacks.iter().flatten().count(), 3);
    let wire = packet::encode_tcp(&original, 1500).unwrap();
    let error = icmp::error_reply(&wire, ErrorKind::PacketTooBig { mtu: 68 }, 1280, None)
        .unwrap()
        .unwrap();
    let feedback = icmp::decode_error(&error).unwrap().unwrap();
    assert!(client.receive_feedback(ms(70), &feedback).unwrap());
    let repair = client.poll_transmit(ms(80)).unwrap().unwrap();
    assert!(repair.segment.timestamp.is_some());
    assert!(repair.segment.sacks.iter().flatten().count() <= 1);
    assert!(!repair.segment.payload.is_empty());
    assert!(packet::encode_tcp(&repair, 1500).unwrap().len() <= 68);
}

#[test]
fn cubic_slow_start_grows_only_for_window_limited_data() {
    for v6 in [false, true] {
        let (mut client, mut server) = handshake(
            v6,
            Config {
                congestion: weft::tcp::Congestion::Cubic,
                ..immediate_ack()
            },
        );
        let initial = client.congestion_window();
        client.write(b"small request").unwrap();
        server.receive(ms(40), &next(&mut client, 40)).unwrap();
        client.receive(ms(50), &next(&mut server, 50)).unwrap();
        assert_eq!(client.congestion_window(), initial);
        client.write(&vec![7; initial * 3]).unwrap();
        let mut flight = Vec::new();
        while let Some(packet) = client.poll_transmit(ms(60)).unwrap() {
            if !packet.segment.payload.is_empty() {
                flight.push(packet);
            }
        }
        assert_eq!(
            flight
                .iter()
                .map(|p| p.segment.payload.len())
                .sum::<usize>(),
            initial
        );
        for packet in flight {
            server.receive(ms(70), &packet).unwrap();
        }
        // A single stretch ACK acknowledging the full window grows cwnd by newly ACKed bytes with no per-ACK cap, doubling the window.
        client.receive(ms(80), &next(&mut server, 70)).unwrap();
        assert_eq!(client.congestion_window(), 2 * initial);
    }
}

#[test]
fn cubic_fast_loss_uses_beta_seven_tenths_and_timeout_uses_one_segment() {
    for timeout in [false, true] {
        let (mut client, mut server) = handshake(
            false,
            Config {
                congestion: weft::tcp::Congestion::Cubic,
                sack: !timeout,
                ..immediate_ack()
            },
        );
        client.write(&vec![7; 100_000]).unwrap();
        let original = client.congestion_window();
        let mut flight = Vec::new();
        while let Some(packet) = client.poll_transmit(ms(40)).unwrap() {
            if !packet.segment.payload.is_empty() {
                flight.push(packet);
            }
        }
        let mss = flight[0].segment.payload.len();
        if timeout {
            let repair = next(&mut client, 1040);
            assert_eq!(repair.segment.sequence, flight[0].segment.sequence);
            assert_eq!(client.congestion_window(), mss);
            assert_eq!(client.statistics().rto, 1);
        } else {
            // Last three segments supply loss evidence; keep full bytes in flight to verify beta.
            for packet in &flight[7..] {
                server.receive(ms(50), packet).unwrap();
                client.receive(ms(60), &next(&mut server, 50)).unwrap();
            }
            assert_eq!(client.congestion_window(), original * 7 / 10);
            assert_eq!(client.statistics().fast_responses, 1);
        }
    }
}

#[test]
fn cubic_loss_after_cumulative_progress_uses_validated_window() {
    for v6 in [false, true] {
        let (mut client, mut server) = handshake(
            v6,
            Config {
                congestion: weft::tcp::Congestion::Cubic,
                ..immediate_ack()
            },
        );
        client.write(&vec![7; 100_000]).unwrap();
        let mut flight = Vec::new();
        while let Some(packet) = client.poll_transmit(ms(40)).unwrap() {
            if !packet.segment.payload.is_empty() {
                flight.push(packet);
            }
        }
        // Loss evidence for the 7th segment arrives only after the first six are ACKed; no new data is sent in between.
        for packet in &flight[..6] {
            server.receive(ms(50), packet).unwrap();
            client.receive(ms(60), &next(&mut server, 50)).unwrap();
        }
        let before = client.send_state();
        assert!(before.flight < before.congestion_window / 2);
        for packet in &flight[7..] {
            server.receive(ms(70), packet).unwrap();
            client.receive(ms(80), &next(&mut server, 70)).unwrap();
        }
        client.poll_transmit(ms(90)).unwrap();
        assert_eq!(
            client.congestion_window(),
            before.congestion_window * 7 / 10
        );
        assert_eq!(client.statistics().fast_responses, 1);
        assert_eq!(client.statistics().rto, 0);
    }
}

#[test]
fn limited_transmit_uses_only_two_fresh_ack_events_without_inflating_cwnd() {
    for (sack, replay) in [(true, true), (true, false), (false, false)] {
        let (mut client, mut server) = handshake(
            false,
            Config {
                sack,
                ..immediate_ack()
            },
        );
        server.request_ack();
        let idle_ack = next(&mut server, 40);
        for _ in 0..3 {
            client.receive(ms(40), &idle_ack).unwrap();
        }
        client.write(&vec![7; 100_000]).unwrap();
        let cwnd = client.congestion_window();
        let mut flight = Vec::new();
        while let Some(packet) = client.poll_transmit(ms(50)).unwrap() {
            if !packet.segment.payload.is_empty() {
                flight.push(packet);
            }
        }
        assert_eq!(
            flight
                .iter()
                .map(|p| p.segment.payload.len())
                .sum::<usize>(),
            cwnd
        );
        // Drop the first segment and deliver only the second; one new SACK permits one new segment.
        server.receive(ms(60), &flight[1]).unwrap();
        let ack = next(&mut server, 60);
        client.receive(ms(70), &ack).unwrap();
        let extra1 = next(&mut client, 70);
        assert_eq!(
            extra1.segment.sequence,
            flight
                .last()
                .unwrap()
                .segment
                .sequence
                .wrapping_add(flight.last().unwrap().segment.payload.len() as u32)
        );
        assert_eq!(client.congestion_window(), cwnd);
        assert!(client.poll_transmit(ms(70)).unwrap().is_none());
        if replay {
            // Replaying the same SACK must not grant a second segment; this ACK may still count toward classic fast-retransmit.
            client.receive(ms(71), &ack).unwrap();
            assert!(client.poll_transmit(ms(71)).unwrap().is_none());
            continue;
        }
        server.receive(ms(90), &flight[2]).unwrap();
        client.receive(ms(100), &next(&mut server, 90)).unwrap();
        let extra2 = next(&mut client, 100);
        assert_eq!(
            extra2.segment.sequence,
            extra1
                .segment
                .sequence
                .wrapping_add(extra1.segment.payload.len() as u32)
        );
        assert_eq!(client.congestion_window(), cwnd);
        assert!(client.poll_transmit(ms(100)).unwrap().is_none());
        // Sufficient new delivery evidence repairs the first segment before RTO without treating borrowed credit as cwnd.
        server.receive(ms(110), &extra1).unwrap();
        client.receive(ms(120), &next(&mut server, 110)).unwrap();
        let repair = next(&mut client, 120);
        assert_eq!(repair.segment.sequence, flight[0].segment.sequence);
        assert!(client.congestion_window() <= cwnd / 2);
    }
}

#[test]
fn prr_recovery_limits_each_burst_rejects_duplicate_credit_and_completes_repairs() {
    let (mut client, mut server) = handshake(false, immediate_ack());
    server.request_ack();
    client.receive(ms(40), &next(&mut server, 40)).unwrap();
    let original_cwnd = client.congestion_window();
    client.write(&vec![7; original_cwnd]).unwrap();
    let mut flight = Vec::new();
    while let Some(packet) = client.poll_transmit(ms(50)).unwrap() {
        if !packet.segment.payload.is_empty() {
            flight.push(packet);
        }
    }
    assert_eq!(flight.len(), 10);
    // Seven segments lost in one window with the last three providing enough evidence; repair must not dump every hole at once.
    let mut last_ack = None;
    for (i, packet) in flight[7..].iter().enumerate() {
        server.receive(ms(60 + i as u64), packet).unwrap();
        let ack = next(&mut server, 60 + i as u64);
        client.receive(ms(80 + i as u64), &ack).unwrap();
        last_ack = Some(ack);
    }
    assert_eq!(client.congestion_window(), original_cwnd / 2);
    let mut emitted = 0;
    let mut repairs = Vec::new();
    while let Some(packet) = client.poll_transmit(ms(100)).unwrap() {
        assert!(
            packet
                .segment
                .sequence
                .wrapping_sub(flight[0].segment.sequence)
                < flight[7]
                    .segment
                    .sequence
                    .wrapping_sub(flight[0].segment.sequence)
        );
        emitted += packet.segment.payload.len();
        assert!(emitted <= client.congestion_window());
        repairs.push(packet);
    }
    let mss = flight[0].segment.payload.len();
    assert_eq!(emitted, 2 * mss);
    client.receive(ms(101), &last_ack.unwrap()).unwrap();
    assert!(client.poll_transmit(ms(101)).unwrap().is_none());
    let mut now = 110;
    while client.buffered_send() > 0 {
        assert!(!repairs.is_empty());
        for packet in repairs.drain(..) {
            server.receive(ms(now), &packet).unwrap();
            client
                .receive(ms(now + 10), &next(&mut server, now))
                .unwrap();
        }
        now += 20;
        assert!(now < 1000);
        while let Some(packet) = client.poll_transmit(ms(now)).unwrap() {
            if !packet.segment.payload.is_empty() {
                repairs.push(packet);
            }
        }
        now += 10;
    }
    assert!(!client.send_state().recovering);
    assert_eq!(client.send_state().recovery_allowance, None);
    assert_eq!(client.statistics().rto, 0);
    // NextSeg's last resort permits one rescue retransmission; it must not repeat.
    assert!((7 * mss..=8 * mss).contains(&(client.statistics().retransmitted_bytes as usize)));
}

#[test]
fn tail_loss_probe_recovers_single_lost_segment_and_fin_ack_applies_loss_response() {
    for passive in [false, true] {
        let (mut client, mut server) = handshake(false, immediate_ack());
        if passive {
            std::mem::swap(&mut client, &mut server);
        }
        client.write(b"request").unwrap();
        let lost = next(&mut client, 40);
        let old_cwnd = client.congestion_window();
        assert!(client.poll_transmit(ms(279)).unwrap().is_none());
        let probe = next(&mut client, 280);
        assert_eq!(probe.segment.sequence, lost.segment.sequence);
        assert_eq!(probe.segment.payload, lost.segment.payload);
        assert!(client.poll_transmit(ms(1000)).unwrap().is_none());
        server.receive(ms(1010), &probe).unwrap();
        client.receive(ms(1020), &next(&mut server, 1010)).unwrap();
        // The first ACK equal to probe end cannot conclude recovery; the subsequent FIN ACK advances past probe end.
        client.shutdown().unwrap();
        server.receive(ms(1030), &next(&mut client, 1030)).unwrap();
        client.receive(ms(1040), &next(&mut server, 1030)).unwrap();
        assert!(client.congestion_window() < old_cwnd);
        assert_eq!(client.state(), State::FinWait2);
    }
}

#[test]
fn retransmitted_handshake_cannot_supply_rtt_for_a_tail_probe() {
    let (a, b) = endpoints(false);
    let mut client = Connection::connect(a, b, immediate_ack(), ms(0), 100).unwrap();
    let _lost = next(&mut client, 0);
    let retry = next(&mut client, 1000);
    let mut server = Connection::accept(immediate_ack(), ms(1005), 500, &retry).unwrap();
    client.receive(ms(1020), &next(&mut server, 1010)).unwrap();
    server.receive(ms(1030), &next(&mut client, 1020)).unwrap();
    client.write(b"lost data").unwrap();
    let lost = next(&mut client, 1100);
    assert!(client.poll_transmit(ms(1500)).unwrap().is_none());
    assert_eq!(client.deadline(), Some(ms(2100)));
    assert_eq!(
        next(&mut client, 2100).segment.sequence,
        lost.segment.sequence
    );
}

#[test]
fn rto_slow_start_sends_one_repair_then_uses_ack_credit_for_more() {
    let (mut client, mut server) = handshake(false, immediate_ack());
    client.write(&vec![7; 100_000]).unwrap();
    let mut lost = Vec::new();
    while let Some(packet) = client.poll_transmit(ms(40)).unwrap() {
        if !packet.segment.payload.is_empty() {
            lost.push(packet);
        }
    }
    assert!(lost.len() >= 3);
    // PTO is also dropped; the following RTO recovers only one segment, and other old lost packets must not all burst out.
    let pto = client.deadline().unwrap().as_millis() as u64;
    let _lost_probe = next(&mut client, pto);
    let rto = client.deadline().unwrap().as_millis() as u64;
    let repair = next(&mut client, rto);
    let mss = repair.segment.payload.len();
    assert_eq!(repair.segment.sequence, lost[0].segment.sequence);
    assert_eq!(repair.segment.payload.len(), client.congestion_window());
    assert!(client.poll_transmit(ms(rto)).unwrap().is_none());
    server.receive(ms(rto + 10), &repair).unwrap();
    client
        .receive(ms(rto + 20), &next(&mut server, rto + 10))
        .unwrap();
    assert_eq!(client.congestion_window(), 2 * mss);
    let mut bytes = 0;
    while let Some(packet) = client.poll_transmit(ms(rto + 20)).unwrap() {
        bytes += packet.segment.payload.len();
        assert!(bytes <= client.congestion_window());
    }
    assert!(bytes > 0);
}

#[test]
fn ipv4_ipv6_handshake_data_and_half_close() {
    for v6 in [false, true] {
        let (mut client, mut server) = handshake(v6, immediate_ack());
        client.write(b"request").unwrap();
        client.shutdown().unwrap();
        server.receive(ms(40), &next(&mut client, 40)).unwrap();
        assert_eq!(server.readable_len(), 7);
        let mut data = [0; 32];
        assert_eq!(server.read(&mut data), Ok(7));
        assert_eq!(&data[..7], b"request");
        client.receive(ms(50), &next(&mut server, 50)).unwrap();
        let fin = next(&mut client, 60);
        assert_eq!(fin.segment.control, Control::Fin);
        server.receive(ms(70), &fin).unwrap();
        assert_eq!(server.state(), State::CloseWait);
        assert_eq!(server.read(&mut data), Ok(0));
        client.receive(ms(80), &next(&mut server, 80)).unwrap();
        assert_eq!(client.state(), State::FinWait2);
        server.write(b"response after EOF").unwrap();
        server.shutdown().unwrap();
        client.receive(ms(90), &next(&mut server, 90)).unwrap();
        assert_eq!(client.read(&mut data), Ok(18));
        assert_eq!(&data[..18], b"response after EOF");
        server.receive(ms(100), &next(&mut client, 100)).unwrap();
        let fin = next(&mut server, 110);
        client.receive(ms(120), &fin).unwrap();
        assert_eq!(client.state(), State::TimeWait);
        server.receive(ms(130), &next(&mut client, 130)).unwrap();
        assert_eq!(server.state(), State::Closed);
        assert_eq!(client.read(&mut data), Ok(0));
        assert_eq!(client.write(b"closed"), Err(Error::WriteClosed));
        assert!(client.poll_transmit(ms(60120)).unwrap().is_none());
        assert_eq!(client.state(), State::Closed);
    }
}

#[test]
fn negotiation_falls_back_when_peer_has_no_options() {
    let (a, b) = endpoints(false);
    let mut client = Connection::connect(a, b, immediate_ack(), ms(0), 100).unwrap();
    let syn = next(&mut client, 0);
    let config = Config {
        sack: false,
        window_scaling: false,
        timestamps: false,
        ..immediate_ack()
    };
    let mut server = Connection::accept(config, ms(10), 500, &syn).unwrap();
    let syn_ack = next(&mut server, 10);
    assert_eq!(syn_ack.segment.window_scale, None);
    assert!(!syn_ack.segment.sack_permitted);
    assert_eq!(syn_ack.segment.timestamp, None);
    client.receive(ms(20), &syn_ack).unwrap();
    let ack = next(&mut client, 20);
    assert_eq!(ack.segment.timestamp, None);
    server.receive(ms(30), &ack).unwrap();
    client.write(&[42; 65536]).unwrap();
    let mut length = 0;
    while let Some(packet) = client.poll_transmit(ms(40)).unwrap() {
        assert_eq!(packet.segment.timestamp, None);
        length += packet.segment.payload.len();
    }
    assert!(length <= 65535);
}

#[test]
fn lost_syn_synack_and_final_ack_recover() {
    let (a, b) = endpoints(false);
    let mut client = Connection::connect(a, b, immediate_ack(), ms(0), 100).unwrap();
    let first = next(&mut client, 0);
    assert!(client.poll_transmit(ms(999)).unwrap().is_none());
    let retransmitted = next(&mut client, 1000);
    assert_eq!(retransmitted.segment.sequence, first.segment.sequence);
    let mut server = Connection::accept(immediate_ack(), ms(1010), 500, &retransmitted).unwrap();
    next(&mut server, 1010); // Drop the first SYN-ACK.
    let syn_ack = next(&mut server, 2010);
    client.receive(ms(2020), &syn_ack).unwrap();
    next(&mut client, 2020); // Drop the final ACK.
    let repeated = next(&mut server, 4010);
    client.receive(ms(4020), &repeated).unwrap();
    server.receive(ms(4030), &next(&mut client, 4020)).unwrap();
    assert_eq!(server.state(), State::Established);
}

#[test]
fn simultaneous_open_and_simultaneous_close() {
    let (a, b) = endpoints(false);
    let mut one = Connection::connect(a, b, immediate_ack(), ms(0), 100).unwrap();
    let mut two = Connection::connect(b, a, immediate_ack(), ms(0), 500).unwrap();
    let syn1 = next(&mut one, 0);
    let syn2 = next(&mut two, 0);
    one.receive(ms(10), &syn2).unwrap();
    two.receive(ms(10), &syn1).unwrap();
    let synack1 = next(&mut one, 10);
    let synack2 = next(&mut two, 10);
    one.receive(ms(20), &synack2).unwrap();
    two.receive(ms(20), &synack1).unwrap();
    assert_eq!(
        (one.state(), two.state()),
        (State::Established, State::Established)
    );
    let ack1 = next(&mut one, 20);
    let ack2 = next(&mut two, 20);
    one.receive(ms(30), &ack2).unwrap();
    two.receive(ms(30), &ack1).unwrap();
    one.shutdown().unwrap();
    two.shutdown().unwrap();
    let fin1 = next(&mut one, 40);
    let fin2 = next(&mut two, 40);
    one.receive(ms(50), &fin2).unwrap();
    two.receive(ms(50), &fin1).unwrap();
    assert_eq!((one.state(), two.state()), (State::Closing, State::Closing));
    let ack1 = next(&mut one, 50);
    let ack2 = next(&mut two, 50);
    one.receive(ms(60), &ack2).unwrap();
    two.receive(ms(60), &ack1).unwrap();
    assert_eq!(
        (one.state(), two.state()),
        (State::TimeWait, State::TimeWait)
    );
}

#[test]
fn in_window_rst_requires_exact_sequence_and_syn_does_not_reset() {
    let (mut client, _) = handshake(false, immediate_ack());
    let make = |seq, control| TcpPacket {
        source: client.peer_addr(),
        destination: client.local_addr(),
        segment: Segment {
            sequence: seq,
            control,
            ..Segment::default()
        },
    };
    let bad_rst = make(502, Control::Rst);
    let exact_rst = make(501, Control::Rst);
    let syn = make(501, Control::Syn);
    client.receive(ms(50), &bad_rst).unwrap();
    assert_eq!(client.state(), State::Established);
    assert_eq!(next(&mut client, 50).segment.control, Control::None);
    client.receive(ms(60), &bad_rst).unwrap();
    assert!(client.poll_transmit(ms(60)).unwrap().is_none());
    client.receive(ms(600), &syn).unwrap();
    assert_eq!(client.state(), State::Established);
    next(&mut client, 600);
    client.receive(ms(610), &exact_rst).unwrap();
    assert_eq!(client.error(), Some(Error::Reset));
    assert_eq!(client.read(&mut [0; 1]), Err(Error::Reset));
}

#[test]
fn zero_window_probe_recovers_when_window_update_is_lost() {
    let config = Config {
        receive_capacity: 4,
        ..immediate_ack()
    };
    let (mut client, mut server) = handshake(false, config);
    client.write(b"abcdefgh").unwrap();
    server.receive(ms(40), &next(&mut client, 40)).unwrap();
    let full = next(&mut server, 50);
    assert_eq!(full.segment.window, 0);
    client.receive(ms(60), &full).unwrap();
    assert!(client.poll_transmit(ms(60)).unwrap().is_none());
    assert_eq!(server.read(&mut [0; 4]), Ok(4));
    next(&mut server, 70); // Drop the window update.
    let probe = next(&mut client, 1060);
    assert_eq!(probe.segment.payload.len(), 1);
    server.receive(ms(1070), &probe).unwrap();
    client.receive(ms(1080), &next(&mut server, 1080)).unwrap();
    server.receive(ms(1090), &next(&mut client, 1090)).unwrap();
    let mut tail = [0; 4];
    assert_eq!(server.read(&mut tail), Ok(4));
    assert_eq!(&tail, b"efgh");
}

#[test]
fn closed_reset_generation_and_synsent_spoofed_rst() {
    let (a, b) = endpoints(false);
    let incoming = TcpPacket {
        source: b,
        destination: a,
        segment: Segment {
            sequence: 500,
            control: Control::Syn,
            ..Segment::default()
        },
    };
    let reply = packet::reset_reply(&incoming).unwrap();
    assert_eq!(reply.segment.acknowledgement, Some(501));
    assert_eq!(reply.segment.control, Control::Rst);
    assert!(packet::reset_reply(&reply).is_none());
    let mut client = Connection::connect(a, b, immediate_ack(), ms(0), 100).unwrap();
    next(&mut client, 0);
    let mut rst = incoming;
    rst.segment.control = Control::Rst;
    client.receive(ms(10), &rst).unwrap();
    assert_eq!(client.state(), State::SynSent);
    rst.segment.acknowledgement = Some(101);
    client.receive(ms(20), &rst).unwrap();
    assert_eq!(client.state(), State::Closed);
}

#[test]
fn timestamps_drop_stale_data_and_syn_timeout_is_bounded() {
    let (mut client, mut server) = handshake(false, immediate_ack());
    client.write(b"fresh").unwrap();
    let packet = next(&mut client, 40);
    server.receive(ms(50), &packet).unwrap();
    let mut stale = packet;
    stale.segment.sequence += 5;
    stale.segment.timestamp.as_mut().unwrap().value = 1;
    stale.segment.payload = Bytes::from_static(b"stale");
    server.receive(ms(60), &stale).unwrap();
    assert_eq!(server.readable_len(), 5);
    let (a, b) = endpoints(false);
    let mut timeout = Connection::connect(a, b, immediate_ack(), ms(0), 1).unwrap();
    next(&mut timeout, 0);
    assert!(timeout.poll_transmit(ms(15000)).unwrap().is_none());
    assert_eq!(timeout.error(), Some(Error::TimedOut));
}

#[test]
fn fin_retransmission_and_timewait_duplicate_fin() {
    let (mut client, mut server) = handshake(false, immediate_ack());
    client.shutdown().unwrap();
    let fin = next(&mut client, 40);
    assert_eq!(
        next(&mut client, 1040).segment.sequence,
        fin.segment.sequence
    );
    server.receive(ms(1050), &fin).unwrap();
    client.receive(ms(1060), &next(&mut server, 1060)).unwrap();
    server.shutdown().unwrap();
    let fin = next(&mut server, 1070);
    client.receive(ms(1080), &fin).unwrap();
    next(&mut client, 1080); // Drop the final ACK.
    client.receive(ms(1090), &fin).unwrap();
    server.receive(ms(1100), &next(&mut client, 1100)).unwrap();
    assert_eq!(server.state(), State::Closed);
    assert!(client.poll_transmit(ms(61080)).unwrap().is_none());
    assert_eq!(client.state(), State::TimeWait);
    client.poll_transmit(ms(61090)).unwrap();
    assert_eq!(client.state(), State::Closed);
}

#[test]
fn ack_cannot_complete_handshake_before_syn_was_transmitted() {
    let (a, b) = endpoints(false);
    let mut client = Connection::connect(a, b, immediate_ack(), ms(0), 100).unwrap();
    let forged = TcpPacket {
        source: b,
        destination: a,
        segment: Segment {
            sequence: 500,
            acknowledgement: Some(101),
            control: Control::Syn,
            window: 1000,
            ..Segment::default()
        },
    };
    client.receive(ms(0), &forged).unwrap();
    assert_eq!(client.state(), State::SynSent);
    assert_eq!(next(&mut client, 0).segment.control, Control::Rst);
    let syn = next(&mut client, 0);
    let mut server = Connection::accept(immediate_ack(), ms(0), 500, &syn).unwrap();
    let forged = TcpPacket {
        source: a,
        destination: b,
        segment: Segment {
            sequence: 101,
            acknowledgement: Some(501),
            window: 1000,
            timestamp: syn.segment.timestamp,
            ..Segment::default()
        },
    };
    server.receive(ms(0), &forged).unwrap();
    assert_eq!(server.state(), State::SynReceived);
}

#[test]
fn syn_payload_is_buffered_until_handshake_and_synack_payload_is_acknowledged() {
    let (a, b) = endpoints(false);
    let incoming = TcpPacket {
        source: a,
        destination: b,
        segment: Segment {
            sequence: 100,
            control: Control::Syn,
            window: 4096,
            payload: Bytes::from_static(b"early"),
            ..Segment::default()
        },
    };
    let mut server = Connection::accept(immediate_ack(), ms(0), 500, &incoming).unwrap();
    assert_eq!(server.read(&mut [0; 16]), Err(Error::NotConnected));
    let synack = next(&mut server, 0);
    assert_eq!(synack.segment.acknowledgement, Some(106));
    let ack = TcpPacket {
        source: a,
        destination: b,
        segment: Segment {
            sequence: 106,
            acknowledgement: Some(501),
            window: 4096,
            ..Segment::default()
        },
    };
    server.receive(ms(10), &ack).unwrap();
    let mut output = [0; 16];
    assert_eq!(server.read(&mut output), Ok(5));
    assert_eq!(&output[..5], b"early");

    let mut client = Connection::connect(a, b, immediate_ack(), ms(0), 100).unwrap();
    next(&mut client, 0);
    let mut incoming = incoming;
    std::mem::swap(&mut incoming.source, &mut incoming.destination);
    incoming.segment.acknowledgement = Some(101);
    incoming.segment.sequence = 500;
    client.receive(ms(10), &incoming).unwrap();
    assert_eq!(next(&mut client, 10).segment.acknowledgement, Some(506));
    assert_eq!(client.read(&mut output), Ok(5));
}

#[test]
fn invalid_ack_does_not_poison_timestamp_or_deliver_payload() {
    let (mut client, mut server) = handshake(false, immediate_ack());
    client.write(b"valid").unwrap();
    let valid = next(&mut client, 40);
    let mut forged = valid.clone();
    forged.segment.acknowledgement = Some(1000000);
    forged.segment.timestamp.as_mut().unwrap().value += 100000;
    forged.segment.payload = Bytes::from_static(b"bad!!");
    server.receive(ms(50), &forged).unwrap();
    assert_eq!(server.readable_len(), 0);
    server.receive(ms(60), &valid).unwrap();
    let mut actual = [0; 5];
    assert_eq!(server.read(&mut actual), Ok(5));
    assert_eq!(&actual, b"valid");
}

#[test]
fn persist_does_not_abort_while_peer_continues_acknowledging() {
    let config = Config {
        receive_capacity: 1,
        max_retransmissions: 0,
        ..immediate_ack()
    };
    let (mut client, mut server) = handshake(false, config);
    client.write(b"ab").unwrap();
    server.receive(ms(40), &next(&mut client, 40)).unwrap();
    client.receive(ms(50), &next(&mut server, 50)).unwrap();
    client.poll_transmit(ms(60)).unwrap();
    let mut at = 1060;
    // Keep the receive window closed while continuously answering zero-window probes with protocol ACKs.
    for _ in 0..20 {
        let probe = client.poll_transmit(ms(at)).unwrap().unwrap_or_else(|| {
            panic!(
                "missing probe at {at}, state={:?}, error={:?}",
                client.state(),
                client.error()
            )
        });
        server.receive(ms(at + 1), &probe).unwrap();
        client
            .receive(ms(at + 2), &next(&mut server, at + 2))
            .unwrap();
        assert_eq!(client.error(), None);
        at = client.deadline().unwrap().as_millis() as u64;
    }
}

#[test]
fn keepalive_preserves_live_idle_connection_and_times_out_dead_peer() {
    let config = Config {
        keep_alive: Some(ms(1000)),
        idle_timeout: ms(3000),
        ..immediate_ack()
    };
    let (mut client, mut server) = handshake(false, config);
    assert_eq!(client.deadline(), Some(ms(1020)));
    for at in [1030, 2050, 3070, 4090] {
        let probe = next(&mut client, at);
        assert!(probe.segment.payload.is_empty());
        assert_eq!(probe.segment.sequence, u32::MAX - 20);
        assert!(client.poll_transmit(ms(at)).unwrap().is_none());
        server.receive(ms(at + 10), &probe).unwrap();
        let ack = next(&mut server, at + 10);
        client.receive(ms(at + 20), &ack).unwrap();
        assert_eq!(client.error(), None);
    }
    // Once the peer stops replying, sending probes must not extend connection lifetime.
    next(&mut client, 5110);
    next(&mut client, 6110);
    assert!(client.poll_transmit(ms(7110)).unwrap().is_none());
    assert_eq!(client.error(), Some(Error::TimedOut));
}

#[test]
fn tcp_rejects_unspecified_multicast_and_broadcast_endpoints() {
    for (local, remote) in [
        ("192.0.2.1:40000", "0.0.0.0:443"),
        ("192.0.2.1:40000", "224.0.0.1:443"),
        ("192.0.2.1:40000", "255.255.255.255:443"),
        ("[2001:db8::1]:40000", "[ff02::1]:443"),
    ] {
        assert!(matches!(
            Connection::connect(
                local.parse().unwrap(),
                remote.parse().unwrap(),
                immediate_ack(),
                ms(0),
                1
            ),
            Err(Error::InvalidConfig)
        ));
    }
}

#[test]
fn delayed_ack_waits_only_for_a_lone_full_segment() {
    let (mut client, mut server) = handshake(false, Config::default());
    client.write(&[3; 4000]).unwrap();
    let segments: Vec<_> = (0..4).map(|_| next(&mut client, 40)).collect();
    let full = segments[0].segment.payload.len();
    assert!(segments[3].segment.payload.len() < full);

    // First full-sized segment waits for a follower or delay expiry; the second segment triggers an ACK for both.
    server.receive(ms(50), &segments[0]).unwrap();
    assert!(server.poll_transmit(ms(50)).unwrap().is_none());
    server.receive(ms(51), &segments[1]).unwrap();
    let ack = next(&mut server, 51);
    assert_eq!(
        ack.segment.acknowledgement,
        Some(segments[2].segment.sequence)
    );

    // A lone full-sized segment is ACKed when the delay timer expires.
    server.receive(ms(52), &segments[2]).unwrap();
    assert!(server.poll_transmit(ms(91)).unwrap().is_none());
    assert_eq!(server.deadline(), Some(ms(92)));
    let ack = next(&mut server, 92);
    assert_eq!(
        ack.segment.acknowledgement,
        Some(segments[3].segment.sequence)
    );

    // A short segment signals end of burst and is ACKed immediately.
    server.receive(ms(93), &segments[3]).unwrap();
    let ack = next(&mut server, 93);
    assert_eq!(
        ack.segment.acknowledgement,
        Some(
            segments[3]
                .segment
                .sequence
                .wrapping_add(segments[3].segment.payload.len() as u32)
        )
    );
    assert!(server.poll_transmit(ms(200)).unwrap().is_none());
}

#[test]
fn reads_send_window_updates_only_when_the_window_opens_substantially() {
    let config = Config {
        receive_capacity: 8192,
        ..Config::default()
    };
    let (mut client, mut server) = handshake(false, config);
    client.write(&[5; 8192]).unwrap();
    let mut now = 40;
    let mut last_window = None;
    while let Some(data) = client.poll_transmit(ms(now)).unwrap() {
        server.receive(ms(now), &data).unwrap();
        while let Some(ack) = server.poll_transmit(ms(now)).unwrap() {
            last_window = Some(ack.segment.window);
            client.receive(ms(now), &ack).unwrap();
        }
        now += 1;
    }
    // Short trailing segment ACKs immediately, advertising a zero window.
    assert_eq!(last_window, Some(0));
    let mut buffer = [0; 8192];

    // Opening only a few bytes from zero window does not advertise an update, avoiding tiny peer segments.
    assert_eq!(server.read(&mut buffer[..100]).unwrap(), 100);
    assert!(server.poll_transmit(ms(now)).unwrap().is_none());
    let opened = server.read(&mut buffer[..2000]).unwrap();
    let update = next(&mut server, now);
    assert_eq!(usize::from(update.segment.window), 100 + opened);

    // Reads that do not double the advertised window emit no packet; draining doubles the window and sends a standalone update.
    let remaining = 100 + opened;
    assert_eq!(
        server.read(&mut buffer[..remaining - 1]).unwrap(),
        remaining - 1
    );
    assert!(server.poll_transmit(ms(now)).unwrap().is_none());
    server.read(&mut buffer).unwrap();
    assert_eq!(next(&mut server, now).segment.window, 8192);
}
