use weft::icmp;

fn request(v6: bool) -> Vec<u8> {
    let mut packet = Vec::new();
    if v6 {
        etherparse::PacketBuilder::ipv6([1; 16], [2; 16], 64)
            .icmpv6_echo_request(123, 456)
            .write(&mut packet, b"echo payload")
            .unwrap();
    } else {
        etherparse::PacketBuilder::ipv4([192, 0, 2, 1], [192, 0, 2, 2], 64)
            .icmpv4_echo_request(123, 456)
            .write(&mut packet, b"echo payload")
            .unwrap();
    }
    packet
}

#[test]
fn independent_ipv4_ipv6_echo_requests_receive_valid_replies() {
    for v6 in [false, true] {
        let request = request(v6);
        let (_, reply) = icmp::echo_reply(&request, 1280).unwrap().unwrap();
        let parsed = etherparse::SlicedPacket::from_ip(&reply).unwrap();
        match parsed.transport.unwrap() {
            etherparse::TransportSlice::Icmpv4(icmp) => {
                assert!(matches!(
                    icmp.icmp_type(),
                    etherparse::Icmpv4Type::EchoReply(etherparse::IcmpEchoHeader {
                        id: 123,
                        seq: 456
                    })
                ));
                assert_eq!(icmp.payload(), b"echo payload");
                assert_eq!(
                    icmp.icmp_type().calc_checksum(icmp.payload()),
                    icmp.checksum()
                );
            }
            etherparse::TransportSlice::Icmpv6(icmp) => {
                assert!(matches!(
                    icmp.icmp_type(),
                    etherparse::Icmpv6Type::EchoReply(etherparse::IcmpEchoHeader {
                        id: 123,
                        seq: 456
                    })
                ));
                assert_eq!(icmp.payload(), b"echo payload");
                assert_eq!(
                    icmp.icmp_type()
                        .calc_checksum([2; 16], [1; 16], icmp.payload())
                        .unwrap(),
                    icmp.checksum()
                );
            }
            _ => panic!("ICMP expected"),
        }
        assert!(icmp::echo_reply(&reply, 1280).unwrap().is_none());
    }
}

#[test]
fn icmp_rejects_truncation_checksum_damage_and_mtu_overflow() {
    for v6 in [false, true] {
        let packet = request(v6);
        for length in 0..packet.len() {
            assert!(icmp::echo_reply(&packet[..length], 1280).is_err());
        }
        let mut damaged = packet.clone();
        *damaged.last_mut().unwrap() ^= 1;
        assert!(icmp::echo_reply(&damaged, 1280).is_err());
        assert!(icmp::echo_reply(&packet, 20).is_err());
    }
}

#[tokio::test(start_paused = true)]
async fn echo_runtime_can_disable_responses_and_limits_reply_rate() {
    for enabled in [false, true] {
        let (stack, mut io) = weft::runtime::Stack::new(weft::runtime::Config {
            transparent: true,
            icmp_echo: enabled,
            packet_queue: 128,
            ..Default::default()
        })
        .unwrap();
        for _ in 0..70 {
            io.incoming.send(request(false)).await.unwrap();
        }
        tokio::task::yield_now().await;
        let mut replies = 0;
        while io.outgoing.try_recv().is_ok() {
            replies += 1;
        }
        assert_eq!(replies, if enabled { 64 } else { 0 });
        stack.close();
    }
}
