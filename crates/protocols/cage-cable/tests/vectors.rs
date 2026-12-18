//! Cage Cable v1 golden test vectors and stream state machine boundary tests.

use cage_cable::auth::{
    ClaimOutcome, MemoryReplayArbiter, Mode, TokenMeta, UserKeyEntry, encode_bearer, encode_token,
    extract_bearer, verify_token_any_user, verify_token_for_user,
};
use cage_cable::crypto::{
    Direction, RecordOpener, RecordSealer, auth_key, c2s_key, cdn_ctx, cdn_ws_ctx, direct_c2s_key,
    direct_ctx, s2c_key, user_key,
};
use cage_cable::proto::{
    Event, FlowMode, MSG_DATA, MSG_DATAGRAM, MSG_OPEN, MSG_RESULT, OpenRequest, StatusCode,
    decode_batch, decode_grpc_header, encode_batch, encode_grpc_frame,
};
use cage_cable::state::{Phase, Role, StreamState, can_retry_h2_goaway, can_retry_h3_goaway};
use outbound::Target;

const CDN_TIMESTAMP: u64 = 1_700_000_000;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn golden_crypto_key_derivation_and_aead_roundtrip() {
    let psk = [0x42u8; 32];
    let user_id = [0x11u8; 16];
    let exporter = [0x22u8; 32];
    let client_nonce = [0x33u8; 16];
    let server_nonce = [0x44u8; 16];

    let uk = user_key(&psk, &user_id);
    // Direct binds the stream ID in the record KDF, outside the cached context hash.
    let d_ctx = direct_ctx("edge.example.com", &exporter).unwrap();
    let c_ctx = cdn_ctx("edge.example.com", "/api.v1.SyncService/Stream").unwrap();

    // Deterministic derivation with fixed length prefixes preventing context concatenation ambiguity.
    assert_eq!(uk, user_key(&psk, &user_id));
    assert_ne!(
        cdn_ctx("ab", "cd").unwrap(),
        cdn_ctx("a", "bcd").unwrap(),
        "length prefixes must disambiguate service_id and path boundaries"
    );

    let ak_direct = auth_key(&uk, &client_nonce, &d_ctx);
    let ak_cdn = auth_key(&uk, &client_nonce, &c_ctx);
    assert_ne!(ak_direct, ak_cdn);

    let k_c2s = c2s_key(&uk, &client_nonce, &c_ctx, [1, 3], CDN_TIMESTAMP);
    let k_s2c_a = s2c_key(
        &uk,
        &client_nonce,
        &server_nonce,
        &c_ctx,
        [1, 3],
        CDN_TIMESTAMP,
    );
    let k_s2c_b = s2c_key(
        &uk,
        &client_nonce,
        &[0x55u8; 16],
        &c_ctx,
        [1, 3],
        CDN_TIMESTAMP,
    );
    assert_ne!(k_c2s, k_s2c_a);
    assert_ne!(
        direct_c2s_key(&uk, &client_nonce, &d_ctx, [1, 0x0a], 1),
        direct_c2s_key(&uk, &client_nonce, &d_ctx, [1, 0x0a], 3),
        "distinct Direct stream_id values must derive distinct c2s keys"
    );
    assert_ne!(
        k_s2c_a, k_s2c_b,
        "distinct server_nonce values must derive distinct s2c keys to prevent nonce reuse"
    );

    // Inner AEAD strictly binds direction and monotonic sequence numbers; a single failure permanently poisons the opener.
    let mut sealer = RecordSealer::new(&k_c2s, Direction::ClientToServer);
    let mut opener = RecordOpener::new(&k_c2s, Direction::ClientToServer);
    let mut wrong_dir = RecordOpener::new(&k_c2s, Direction::ServerToClient);

    let c0 = sealer.seal(b"msg-0").unwrap();
    let c1 = sealer.seal(b"msg-1").unwrap();
    assert!(wrong_dir.open(&c0).is_err());
    assert_eq!(opener.open(&c0).unwrap(), b"msg-0");
    assert_eq!(opener.open(&c1).unwrap(), b"msg-1");

    // Tampering with ciphertext immediately poisons the opener so subsequent valid records are also rejected.
    let mut bad = c0.clone();
    bad[0] ^= 0xff;
    let mut opener2 = RecordOpener::new(&k_c2s, Direction::ClientToServer);
    assert!(opener2.open(&bad).is_err());
    assert!(opener2.open(&c1).is_err());

    // Only the first CDN downlink record carries the 16-byte server_nonce; missing or tampered salts are rejected.
    let mut s2c_sealer = RecordSealer::new_s2c_with_salt(&k_s2c_a, server_nonce);
    let (sc0, salt0) = s2c_sealer.seal_with_salt(b"s2c-0").unwrap();
    let (sc1, salt1) = s2c_sealer.seal_with_salt(b"s2c-1").unwrap();
    assert_eq!(salt0, Some(server_nonce));
    assert_eq!(salt1, None);

    for (cipher, expected_open, expected_ok) in [
        (
            cage_cable::crypto::InnerCipher::Chacha20,
            "2f3cba3bece83b7d4ee28415dcf00836b3ab250e83ee49461315f6",
            "44444444444444444444444444444444688f20194833be0cfcb85f025e8797f1d6fc691b",
        ),
        (
            cage_cable::crypto::InnerCipher::Aes256Gcm,
            "9556971a7d46d02363acddb96b8f0f808dfd04ef6cf3272c0aaaa6",
            "44444444444444444444444444444444a7cce2e1d5e7cf4cc381b2360281e2eb8d93d030",
        ),
    ] {
        let flags = if cipher == cage_cable::crypto::InnerCipher::Aes256Gcm {
            7
        } else {
            3
        };
        let request = [Event::Open(OpenRequest {
            mode: FlowMode::Tcp,
            target: Target {
                host: "1.1.1.1".into(),
                port: 443,
            },
            capabilities: 0,
        })];
        let upload_key = c2s_key(&uk, &client_nonce, &c_ctx, [1, flags], CDN_TIMESTAMP);
        let mut upload = RecordSealer::with_cipher(&upload_key, Direction::ClientToServer, cipher);
        let body = cage_cable::grpc::encode_wire_body(&request, Some(&mut upload)).unwrap();
        assert_eq!(hex(&body), expected_open);

        let key = s2c_key(
            &uk,
            &client_nonce,
            &server_nonce,
            &c_ctx,
            [1, flags],
            CDN_TIMESTAMP,
        );
        let mut sealer = RecordSealer::new_s2c_with_cipher(&key, server_nonce, cipher);
        let body =
            cage_cable::grpc::encode_wire_body(&[Event::open_ok(0)], Some(&mut sealer)).unwrap();
        assert_eq!(hex(&body), expected_ok);
        let mut opener = RecordOpener::new_deferred_s2c_with_cipher(
            uk,
            client_nonce,
            c_ctx.clone(),
            CDN_TIMESTAMP,
            cipher,
        );
        let mut bad = body.to_vec();
        bad[0] ^= 1;
        assert!(cage_cable::grpc::decode_wire_batch(bad.into(), Some(&mut opener)).is_err());
        assert!(cage_cable::grpc::decode_wire_batch(body, Some(&mut opener)).is_err());
    }

    let mut s2c_opener =
        RecordOpener::new_deferred_s2c(uk, client_nonce, c_ctx.clone(), CDN_TIMESTAMP);
    assert_eq!(s2c_opener.open_with_salt(&sc0, salt0).unwrap(), b"s2c-0");
    assert_eq!(s2c_opener.open_with_salt(&sc1, None).unwrap(), b"s2c-1");

    // Missing initial salt must be rejected (prevents plaintext or static-salt downgrade).
    let mut missing_salt =
        RecordOpener::new_deferred_s2c(uk, client_nonce, c_ctx.clone(), CDN_TIMESTAMP);
    assert!(missing_salt.open_with_salt(&sc0, None).is_err());
    // Carrying a salt on non-initial records must be rejected.
    let mut extra_salt = RecordOpener::new_deferred_s2c(uk, client_nonce, c_ctx, CDN_TIMESTAMP);
    assert_eq!(extra_salt.open_with_salt(&sc0, salt0).unwrap(), b"s2c-0");
    assert!(extra_salt.open_with_salt(&sc1, Some(server_nonce)).is_err());

    // Fixed production constants and independently computed HKDF-SHA256 golden byte vectors to catch any wire-format or KDF drift.
    assert_eq!(
        cage_cable::crypto::EXPORTER_LABEL,
        b"EXPORTER-cage-cable-v1"
    );
    assert_eq!(
        hex(&uk),
        "b5beca6ed786af1d29c70506df15c79ea540e329ef49023dab54ab7c8df2331b"
    );
    assert_eq!(
        hex(&ak_direct),
        "21f2efbf5dc86ddc932a417dec2bcb080595e6e40b3701fb1a444f49e537a70a"
    );
    assert_eq!(
        hex(&ak_cdn),
        "82acfa1ec272886917e0f2638f87d42efb1a472c4e94c760acdddd144ae5ab8f"
    );
    assert_eq!(
        hex(&k_c2s),
        "383db7b34803068967a3911c5c07433c3f59e1d786372e695da106f8ec4256da"
    );
    assert_eq!(
        hex(&k_s2c_a),
        "1d80e95f96d992f1aa0ff3bc9cd62a1d254b7ca1855b22e754a91495b23b05a0"
    );
}

#[test]
fn cdn_record_keys_bind_the_full_token_timestamp() {
    use cage_cable::crypto::InnerCipher;

    let user = user_key(&[0x42; 32], &[0x11; 16]);
    let nonce = [0x33; 16];
    let salt = [0x44; 16];
    let service = "edge.example.com";
    let path = "/api.v1.SyncService/Stream";
    for ctx in [
        cdn_ctx(service, path).unwrap(),
        cdn_ws_ctx(service, path).unwrap(),
    ] {
        for (cipher, flags) in [(InnerCipher::Chacha20, 3), (InnerCipher::Aes256Gcm, 7)] {
            let upload = |ts| c2s_key(&user, &nonce, &ctx, [1, flags], ts);
            let download = |ts| s2c_key(&user, &nonce, &salt, &ctx, [1, flags], ts);
            let up = upload(CDN_TIMESTAMP);
            let down = download(CDN_TIMESTAMP);
            let request = RecordSealer::with_cipher(&up, Direction::ClientToServer, cipher)
                .seal(b"request")
                .unwrap();
            let (response, prefix) = RecordSealer::new_s2c_with_cipher(&down, salt, cipher)
                .seal_with_salt(b"response")
                .unwrap();

            // Keep both nonces fixed, including the intact first response prefix.
            let open_request = |key: &cage_cable::crypto::Key| {
                RecordOpener::with_cipher(key, Direction::ClientToServer, cipher).open(&request)
            };
            let open_response = |ts| {
                RecordOpener::new_deferred_s2c_with_cipher(user, nonce, ctx.clone(), ts, cipher)
                    .open_with_salt(&response, prefix)
            };
            assert_eq!(open_request(&up).unwrap(), b"request");
            assert_eq!(open_response(CDN_TIMESTAMP).unwrap(), b"response");
            for ts in [CDN_TIMESTAMP + 1, CDN_TIMESTAMP + (1 << 32)] {
                let other_up = upload(ts);
                assert_ne!(up, other_up);
                assert_ne!(down, download(ts));
                assert!(open_request(&other_up).is_err());
                assert!(open_response(ts).is_err());
            }
        }
    }
}

#[test]
fn zero_prefix_auth_token_and_replay_guards() {
    let psk = [0x99u8; 32];
    let user_id = [0xaa; 16];
    let entry = UserKeyEntry::from_psk(user_id, &psk);
    let ctx = cdn_ctx("edge.example.com", "/api.v1.SyncService/Stream").unwrap();

    let meta = TokenMeta {
        mode: Mode::Cdn,
        aes256_gcm: false,
        ts_or_stream_id: CDN_TIMESTAMP,
    };
    let t1 = encode_token(
        &entry.user_id,
        &entry.user_key,
        &ctx,
        [0x01; 16],
        meta,
        &[1, 2, 3],
    )
    .unwrap();
    let t2 = encode_token(
        &entry.user_id,
        &entry.user_key,
        &ctx,
        [0x02; 16],
        meta,
        &[4, 5, 6, 7, 8],
    )
    .unwrap();

    // Distinct random nonces yield completely distinct leading 16 bytes and ciphertexts (no fixed prefix).
    assert_ne!(&t1[..16], &t2[..16]);
    assert_ne!(&t1[16..28], &t2[16..28]);

    let mut headers = http::HeaderMap::new();
    headers.insert("authorization", encode_bearer(&t1).parse().unwrap());
    let extracted = extract_bearer(&headers, "authorization").unwrap();
    let verified = verify_token_for_user(&extracted, &entry, &ctx, Mode::Cdn).unwrap();
    assert_eq!(verified.user_id, user_id);
    assert_eq!(verified.meta, meta);

    // Duplicate auth headers must always be rejected.
    headers.append("authorization", encode_bearer(&t2).parse().unwrap());
    assert!(extract_bearer(&headers, "authorization").is_none());

    // Mode mismatch must be rejected.
    assert!(verify_token_any_user(&t1, &[entry.clone()], &ctx, Mode::Direct).is_none());

    // CDN atomic deduplication: out-of-skew rejected, replay rejected, full capacity fails closed with Unavailable.
    let arbiter = MemoryReplayArbiter::new(120, 1);
    assert_eq!(
        arbiter.claim_at("svc", user_id, [1; 16], 1000, 1000),
        ClaimOutcome::Admitted
    );
    assert_eq!(
        arbiter.claim_at("svc", user_id, [1; 16], 1000, 1050),
        ClaimOutcome::Rejected
    );
    // A new timestamp changes the record keys but does not create a new replay slot.
    assert_eq!(
        arbiter.claim_at("svc", user_id, [1; 16], 1050, 1050),
        ClaimOutcome::Rejected
    );
    // At capacity with unexpired entries: never LRU-evict; return Unavailable.
    assert_eq!(
        arbiter.claim_at("svc", user_id, [3; 16], 1050, 1050),
        ClaimOutcome::Unavailable
    );
    assert_eq!(
        arbiter.claim_at("svc", user_id, [2; 16], 1000, 1200),
        ClaimOutcome::Rejected
    );
    // Once past ts + max_skew, expired entries are evicted and new claims are admitted again.
    assert_eq!(
        arbiter.claim_at("svc", user_id, [3; 16], 1300, 1300),
        ClaimOutcome::Admitted
    );
}

#[test]
fn binary_message_codec_and_grpc_framing() {
    let events = vec![
        Event::Open(OpenRequest {
            mode: FlowMode::Tcp,
            target: Target {
                host: "example.com".into(),
                port: 443,
            },
            capabilities: 0,
        }),
        Event::Padding(bytes::Bytes::from(vec![0xab; 32])),
    ];
    let encoded = encode_batch(&events).unwrap();
    assert_eq!(encoded[0], MSG_OPEN);
    let decoded = decode_batch(&encoded).unwrap();
    assert_eq!(decoded, events);

    let frame = encode_grpc_frame(&encoded).unwrap();
    assert_eq!(
        decode_grpc_header(frame[..5].try_into().unwrap()).unwrap(),
        encoded.len()
    );
    assert_eq!(decode_batch(&frame[5..]).unwrap(), events);

    // Minimal OPEN_OK is 4 bytes (`02 00 00 00`); Wire-only, NO_TARGET_ATTEMPT, or reserved critical response_flags rejected.
    let ok0 = encode_batch(&[Event::open_ok(0)]).unwrap();
    assert_eq!(ok0, &[MSG_RESULT, 0x00, 0x00, 0x00]);
    assert_eq!(decode_batch(&ok0).unwrap(), vec![Event::open_ok(0)]);
    for bit in [0x03u8, 0x04, 0x10, 0x20, 0x80] {
        assert!(decode_batch(&[MSG_RESULT, 0x00, 0x00, bit]).is_err());
    }
    let ok1 = encode_batch(&[Event::open_ok(0x01)]).unwrap();
    assert_eq!(ok1, &[MSG_RESULT, 0x00, 0x00, 0x40]);
    assert_eq!(decode_batch(&ok1).unwrap(), vec![Event::open_ok(0x01)]);

    // RFC 9297 HTTP/3 Datagram (QUIC varint quarter_stream_id || payload) roundtrip verification.
    for qsid in [0u64, 1, 63, 64, 16_383, 16_384, (1 << 30) - 1, 1 << 30] {
        let frame = cage_cable::proto::encode_h3_datagram(qsid, b"udp-pkt").unwrap();
        let (decoded_qsid, payload) = cage_cable::proto::decode_h3_datagram(frame).unwrap();
        assert_eq!(decoded_qsid, qsid);
        assert_eq!(payload.as_ref(), b"udp-pkt");
    }

    // Non-zero compression flag must be rejected.
    let mut bad_hdr = [0u8; 5];
    bad_hdr[0] = 0x01;
    bad_hdr[4] = 10;
    assert!(decode_grpc_header(&bad_hdr).is_err());

    // Unassigned message type codes and DATAGRAM_BATCH exceeding 16 entries must be rejected.
    for unassigned in [0x00u8, 0x06, 0x09, 0x0a, 0x18, 0xff] {
        assert!(decode_batch(&[unassigned, 0x00]).is_err());
    }
    let mut seventeen_empty = vec![cage_cable::proto::MSG_DATAGRAM_BATCH];
    for _ in 0..17 {
        seventeen_empty.extend_from_slice(&[0x00, 0x00]);
    }
    assert!(decode_batch(&seventeen_empty).is_err());
    assert!(decode_batch(&[cage_cable::proto::MSG_DATAGRAM_BATCH, 0x00, 0x00]).is_err());

    // Overlapping-bucket shaping check: both 100B and 400B land in [512, 1024), PQ ClientHello (1700B) lands in [2048, 2560), and total padding stays within budget.
    let cfg = cage_cable::ShapingConfig::default();
    let mut s1 = cage_cable::ShapingState::new(cfg);
    let p100 = s1.next_padding(100).unwrap();
    assert!((512..1024).contains(&(100 + p100.len())));
    let mut s2 = cage_cable::ShapingState::new(cfg);
    let p400 = s2.next_padding(400).unwrap();
    assert!((512..1024).contains(&(400 + p400.len())));
    let mut s3 = cage_cable::ShapingState::new(cfg);
    let pq_ch = s3.next_padding(1700).unwrap();
    assert!((2048..2560).contains(&(1700 + pq_ch.len())));
    // Large payloads (> 2048 B) receive zero padding.
    let mut s4 = cage_cable::ShapingState::new(cfg);
    assert!(s4.next_padding(4096).is_none());
}

#[test]
fn rfc_timing_and_udp_batch_messages_preserve_field_and_packet_boundaries() {
    use bytes::Bytes;
    use cage_cable::timing::TimingSummary;
    let timing = TimingSummary {
        open_us: Some(1000),
        dns_us: Some(200),
        connect_us: Some(750),
        ..Default::default()
    };
    let messages = [
        (
            vec![
                Event::OpenOk(cage_cable::proto::OpenOk {
                    server_flags: 2,
                    ..Default::default()
                }),
                Event::Timing(Box::new(timing)),
            ],
            vec![2, 0, 0, 2, 0x11, 7, 7, 0x43, 0xe8, 0x40, 0xc8, 0x42, 0xee],
        ),
        (
            vec![
                Event::Timing(Box::new(TimingSummary {
                    is_final: true,
                    ..Default::default()
                })),
                Event::Fin,
            ],
            vec![3, 0x11, 1, 0x40],
        ),
        (
            vec![
                Event::Datagram(Bytes::new()),
                Event::Datagram(Bytes::from_static(b"A")),
            ],
            vec![0x16, 0, 0, 0, 1, b'A'],
        ),
        (
            vec![
                Event::MultiDatagram(Bytes::from_static(&[1, 1, 1, 1, 1, 0, 53, b'A'])),
                Event::MultiDatagram(Bytes::from_static(&[2, 3, b'n', b'a', b's', 0, 53])),
            ],
            vec![
                0x17, 0, 1, 1, 1, 1, 1, 1, 0, 53, b'A', 0, 0, 2, 3, b'n', b'a', b's', 0, 53,
            ],
        ),
    ];
    for (events, wire) in messages {
        assert_eq!(encode_batch(&events).unwrap(), wire);
        assert_eq!(decode_batch(&wire).unwrap(), events);
    }
    assert!(decode_batch(&[0x16, 0, 0, 0, 2, b'A']).is_err());
    assert!(decode_batch(&[2, 0x12, 0, 0x28, 0x7f, 1]).is_err());
}

#[test]
fn cable_rejects_unknown_requirements_before_submission_but_ignores_optional_hints() {
    let mut client = StreamState::new(Role::Client);
    for high in [0x01, 0x80, 0xff] {
        let request = [Event::Open(OpenRequest {
            mode: FlowMode::UdpMulti,
            target: Target {
                host: String::new(),
                port: 0,
            },
            capabilities: u16::from_be_bytes([high, 0x80]),
        })];
        assert_eq!(
            decode_batch(&[MSG_OPEN, 3, high, 0x80]).unwrap_err().kind(),
            std::io::ErrorKind::Unsupported
        );
        assert_eq!(
            encode_batch(&request).unwrap_err().kind(),
            std::io::ErrorKind::Unsupported
        );
        assert!(client.apply_outbound_batch(&request).is_err());
        assert_eq!(client, StreamState::new(Role::Client));
        assert!(client.apply_inbound_batch(&[Event::open_ok(0)]).is_err());
    }
    let optional = decode_batch(&[MSG_OPEN, 3, 0, 0x80]).unwrap();
    assert_eq!(encode_batch(&optional).unwrap(), [MSG_OPEN, 3, 0, 0]);
    client.apply_outbound_batch(&optional).unwrap();
    assert!(client.apply_inbound_batch(&[Event::open_ok(0x80)]).is_err());
    client.apply_inbound_batch(&[Event::open_ok(0)]).unwrap();
}

#[test]
fn encoders_clear_reserved_bits_without_losing_grants_or_retry_evidence() {
    use cage_cable::proto::{CAP_H3_DATAGRAM, OpenOk};
    let open = Event::Open(OpenRequest {
        mode: FlowMode::UdpMulti,
        target: Target {
            host: String::new(),
            port: 0,
        },
        capabilities: 0x80 | CAP_H3_DATAGRAM,
    });
    assert_eq!(
        decode_batch(&[MSG_OPEN, 3, 0, 0x81]).unwrap(),
        [open.clone()]
    );
    assert_eq!(encode_batch(&[open]).unwrap(), [MSG_OPEN, 3, 0, 1]);
    let ok = Event::OpenOk(OpenOk {
        capabilities: CAP_H3_DATAGRAM,
        load_hint: None,
        server_flags: 0xf008,
    });
    let wire = [MSG_RESULT, 0, 0, 0x48];
    assert_eq!(encode_batch(&[ok]).unwrap(), wire);
    assert_eq!(
        decode_batch(&[MSG_RESULT, 0, 0xf0, 0x48]).unwrap(),
        decode_batch(&wire).unwrap()
    );
    let error = Event::OpenError {
        code: StatusCode::Draining,
        no_target_attempt: true,
        load_hint: None,
        server_flags: 0xf008,
    };
    assert_eq!(encode_batch(&[error]).unwrap(), [MSG_RESULT, 0x13, 0, 0x28]);
}

#[test]
fn open_error_roundtrips_common_flags_but_never_grants_capabilities() {
    for (load_hint, wire) in [
        (None, &b"\x02\x12\x00\x20"[..]),
        (Some(0), &b"\x02\x12\x00\x20\x10\x01\x00"[..]),
        (Some(255), &b"\x02\x12\x00\x20\x10\x01\xff"[..]),
    ] {
        let error = Event::OpenError {
            code: StatusCode::QuotaExceeded,
            no_target_attempt: true,
            load_hint,
            server_flags: 0,
        };
        assert_eq!(encode_batch(std::slice::from_ref(&error)).unwrap(), wire);
        assert_eq!(decode_batch(wire).unwrap(), [error]);
    }
    for flags in [0, 1, 2, 8, 9, 10, 0x20, 0x28] {
        let wire = [MSG_RESULT, 0x13, 0, flags];
        let events = decode_batch(&wire).unwrap();
        assert_eq!(
            events,
            [Event::OpenError {
                code: StatusCode::Draining,
                no_target_attempt: flags & 0x20 != 0,
                load_hint: None,
                server_flags: u16::from(flags & !0x20),
            }]
        );
        assert_eq!(encode_batch(&events).unwrap(), wire);
        assert_eq!(
            decode_batch(&[MSG_RESULT, 0x13, 0xf0, flags]).unwrap(),
            events
        );
    }
    for bit in [0x03, 0x04, 0x10, 0x40, 0x80] {
        assert!(decode_batch(&[MSG_RESULT, 0x13, 0, bit | 0x20]).is_err());
    }
    for server_flags in [0x03, 0x04, 0x10, 0x20, 0x40, 0x80] {
        assert!(
            encode_batch(&[Event::OpenError {
                code: StatusCode::Draining,
                no_target_attempt: false,
                load_hint: None,
                server_flags,
            }])
            .is_err()
        );
    }
}

#[test]
fn wss_open_uses_the_same_single_request_encoding_as_post() {
    let start = [Event::Open(OpenRequest {
        mode: FlowMode::Tcp,
        target: Target {
            host: "1.1.1.1".into(),
            port: 443,
        },
        capabilities: 0,
    })];
    let expected = [0x01, 0x01, 0x00, 0x00, 0x01, 1, 1, 1, 1, 0x01, 0xbb];
    assert_eq!(encode_batch(&start).unwrap().as_slice(), expected);
    assert_eq!(decode_batch(&expected).unwrap(), start);
    // Trailing garbage TLV after OPEN must reject the entire message.
    assert!(decode_batch(&[0x01, 0x01, 0x00, 0x00, 0x01, 1, 1, 1, 1, 0x01, 0xbb, 0x00]).is_err());
}

#[test]
fn stream_state_machine_edge_cases_and_goaway_retry() {
    let open = Event::Open(OpenRequest {
        mode: FlowMode::Tcp,
        target: Target {
            host: "1.1.1.1".into(),
            port: 22,
        },
        capabilities: 0,
    });

    // 1. Pipeline [OPEN], [DATA], [FIN], then independently receive [OPEN_OK], [DATA], [FIN].
    let mut c = StreamState::new(Role::Client);
    let mut s = StreamState::new(Role::Server);
    let first = [open.clone(), Event::Padding(bytes::Bytes::from(vec![0; 16]))];
    c.apply_outbound_batch(&first).unwrap();
    s.apply_inbound_batch(&first).unwrap();
    let c_data = [Event::Data(bytes::Bytes::from_static(b"hi"))];
    c.apply_outbound_batch(&c_data).unwrap();
    c.apply_outbound_batch(&[Event::Fin]).unwrap();
    assert_eq!(c.phase, Phase::Opening);
    assert!(c.local_fin && !c.remote_fin && c.submitted);

    s.apply_inbound_batch(&c_data).unwrap();
    s.apply_inbound_batch(&[Event::Fin]).unwrap();
    assert_eq!(s.phase, Phase::Opening);
    assert!(s.remote_fin && !s.local_fin);

    // An OPEN_OK batch mixed with payload or FIN must be rejected by both sides without mutating state.
    let mixed_ok = [
        Event::open_ok(0),
        Event::Data(bytes::Bytes::from_static(b"ok")),
        Event::Fin,
    ];
    assert!(s.apply_outbound_batch(&mixed_ok).is_err());
    assert_eq!(s.phase, Phase::Opening);
    assert!(c.apply_inbound_batch(&mixed_ok).is_err());
    assert_eq!(c.phase, Phase::Opening);

    // Server sends standalone OPEN_OK to enter Established while preserving remote_fin=true, then sends [DATA] and [FIN] to enter Closed.
    let s_ok = [Event::open_ok(0)];
    let s_data = [Event::Data(bytes::Bytes::from_static(b"ok"))];
    s.apply_outbound_batch(&s_ok).unwrap();
    assert_eq!(s.phase, Phase::Established);
    assert!(s.remote_fin && !s.local_fin);
    s.apply_outbound_batch(&s_data).unwrap();
    s.apply_outbound_batch(&[Event::Fin]).unwrap();
    assert_eq!(s.phase, Phase::Closed);
    assert!(s.local_fin && s.remote_fin);

    c.apply_inbound_batch(&s_ok).unwrap();
    assert_eq!(c.phase, Phase::Established);
    assert!(c.local_fin && !c.remote_fin);
    c.apply_inbound_batch(&s_data).unwrap();
    c.apply_inbound_batch(&[Event::Fin]).unwrap();
    assert_eq!(c.phase, Phase::Closed);
    assert!(c.on_transport_eof(true).is_ok());
    // Missing or invalid grpc-status trailers must still fail even after application FIN arrived.
    assert!(c.on_transport_eof(false).is_err());

    // 2. Truncation detection: transport EOF in Established without application FIN must fail.
    let mut c2 = StreamState::new(Role::Client);
    c2.apply_outbound_batch(&[open.clone()]).unwrap();
    c2.apply_inbound_batch(&[Event::open_ok(0)]).unwrap();
    assert!(c2.on_transport_eof(true).is_err());
    assert_eq!(c2.phase, Phase::Aborted);

    // 3. OPEN_ERROR is a valid opening-phase termination and requires no application FIN.
    let mut c3 = StreamState::new(Role::Client);
    c3.apply_outbound_batch(&[open.clone()]).unwrap();
    c3.apply_inbound_batch(&[Event::OpenError {
        code: StatusCode::Refused,
        no_target_attempt: false,
        load_hint: None,
        server_flags: 0,
    }])
    .unwrap();
    assert_eq!(c3.phase, Phase::Closed);
    assert!(c3.on_transport_eof(true).is_ok());

    // Both directions reject mixed OPEN batches before changing the flow state.
    let mut sender = StreamState::new(Role::Client);
    let mut receiver = StreamState::new(Role::Server);
    for extra in [
        Event::Data(bytes::Bytes::from_static(b"x")),
        Event::Fin,
        open.clone(),
    ] {
        let mixed = [open.clone(), Event::Padding(bytes::Bytes::new()), extra];
        assert!(sender.apply_outbound_batch(&mixed).is_err());
        assert!(receiver.apply_inbound_batch(&mixed).is_err());
        assert_eq!(sender.phase, Phase::Init);
        assert_eq!(receiver.phase, Phase::Init);
    }
    receiver.apply_inbound_batch(&[open]).unwrap();
    assert!(
        receiver
            .apply_inbound_batch(&[Event::Fin, Event::Data(bytes::Bytes::from_static(b"x"))])
            .is_err()
    );
    assert!(!receiver.remote_fin);

    // 5. H2 vs H3 GOAWAY safe-retry differences (Direct vs CDN).
    assert!(!can_retry_h2_goaway(Mode::Direct, true, Some(5), 5));
    assert!(can_retry_h2_goaway(Mode::Direct, true, Some(7), 5));
    assert!(can_retry_h3_goaway(Mode::Direct, true, Some(4), 4));
    assert!(!can_retry_h3_goaway(Mode::Direct, true, Some(0), 4));
    // In CDN mode, GOAWAY originates from an untrusted edge, so a submitted OPEN must never retry automatically.
    assert!(!can_retry_h2_goaway(Mode::Cdn, true, Some(7), 5));
    assert!(!can_retry_h3_goaway(Mode::Cdn, true, Some(4), 4));
    assert!(can_retry_h2_goaway(Mode::Cdn, false, None, 0));
    assert!(can_retry_h2_goaway(Mode::Direct, false, None, 0));

    // 6. Compact piggybacked TimingSummary encode/decode roundtrip.
    let summary = cage_cable::timing::TimingSummary {
        connect_us: Some(12_345),
        first_upload_us: Some(15_000),
        first_download_us: Some(42_000),
        total_us: Some(99_999),
        is_final: true,
        ..Default::default()
    };
    let encoded_t = summary.encode();
    assert!(encoded_t.len() <= 24);
    assert_eq!(
        cage_cable::timing::TimingSummary::decode(&encoded_t).unwrap(),
        summary
    );
}

#[test]
fn encrypted_wire_fast_path_matches_reference_and_keeps_salt_rules() {
    use bytes::Bytes;
    use cage_cable::grpc::{decode_wire_batch, encode_wire_batch, encode_wire_body};

    let uk = user_key(&[0x42; 32], &[0x11; 16]);
    let nonce = [0x33; 16];
    let salt = [0x44; 16];
    let ctx = cdn_ctx("localhost", "/test").unwrap();
    let key = s2c_key(&uk, &nonce, &salt, &ctx, [1, 3], CDN_TIMESTAMP);
    for grpc in [false, true] {
        let mut reference = RecordSealer::new_s2c_with_salt(&key, salt);
        let mut fast = RecordSealer::new_s2c_with_salt(&key, salt);
        let mut opener = RecordOpener::new_deferred_s2c(uk, nonce, ctx.clone(), CDN_TIMESTAMP);
        let mut shared_opener =
            RecordOpener::new_deferred_s2c(uk, nonce, ctx.clone(), CDN_TIMESTAMP);
        for events in [
            vec![Event::open_ok(0)],
            vec![Event::Data(Bytes::from(vec![0x5a; 1]))],
            vec![Event::Data(Bytes::from(vec![0x5a; 127]))],
            vec![Event::Data(Bytes::from(vec![0x5a; 128]))],
            vec![Event::Data(Bytes::from(vec![0x5a; 16383]))],
            vec![Event::Data(Bytes::from(vec![0x5a; 16384]))],
            vec![Event::Data(Bytes::from(vec![0x5a; 65536]))],
            vec![Event::Data(Bytes::from(vec![0x5a; 131072]))],
            vec![Event::Datagram(Bytes::new())],
            vec![Event::Datagram(Bytes::from(
                vec![0x5a; cage_cable::proto::MAX_DATAGRAM_LEN],
            ))],
            vec![
                Event::Data(Bytes::from_static(b"ping")),
                Event::Padding(Bytes::from(vec![0x55; 48])),
            ],
            vec![Event::Fin],
        ] {
            let plain = match events.as_slice() {
                [Event::Data(b)] => [&[MSG_DATA][..], b.as_ref()].concat(),
                [Event::Datagram(b)] => [&[MSG_DATAGRAM][..], b.as_ref()].concat(),
                _ => encode_batch(&events).unwrap(),
            };
            let (ciphertext, salt) = reference.seal_with_salt(&plain).unwrap();
            let mut body = salt.map_or_else(Vec::new, |n| n.to_vec());
            body.extend_from_slice(&ciphertext);
            let expected = if grpc {
                encode_grpc_frame(&body).unwrap()
            } else {
                body
            };
            let actual = if grpc {
                encode_wire_batch(&events, Some(&mut fast)).unwrap()
            } else {
                encode_wire_body(&events, Some(&mut fast)).unwrap()
            };
            assert_eq!(&actual[..], &expected[..]);
            let body = if grpc { actual.slice(5..) } else { actual };
            // Retain an exact copy to exercise the immutable shared-buffer fallback.
            let shared = body.clone();
            assert_eq!(
                decode_wire_batch(shared, Some(&mut shared_opener)).unwrap(),
                events
            );
            assert_eq!(
                decode_wire_batch(Bytes::from(body.to_vec()), Some(&mut opener)).unwrap(),
                events
            );
        }
    }
}

#[test]
fn revised_token_goldens_and_unique_match() {
    let user = UserKeyEntry::from_psk([0x11; 16], &[0x42; 32]);
    let ctx_direct = direct_ctx("edge.example.com", &[0x22; 32]).unwrap();
    let ctx_ws = cage_cable::crypto::direct_ws_ctx("edge.example.com", &[0x22; 32]).unwrap();
    let ctx_cdn = cdn_ctx("edge.example.com", "/api.v1.SyncService/Stream").unwrap();
    let ctx_cdn_ws =
        cage_cable::crypto::cdn_ws_ctx("edge.example.com", "/api.v1.SyncService/Stream").unwrap();
    let contexts = [
        (Mode::Direct, ctx_direct.as_slice()),
        (Mode::Direct, ctx_ws.as_slice()),
        (Mode::Cdn, ctx_cdn.as_slice()),
        (Mode::Cdn, ctx_cdn_ws.as_slice()),
    ];
    let golden = [
        "33333333333333333333333333333333b091909169a060042682f4effb10c62ce615444a3186eaa6e8bf365b9fef89d5d1c5ef59586ba2cca198d9",
        "33333333333333333333333333333333f061823021aefb256383c4d6ee8619bf64fbc4043cd3cff0e4722e81c73393a8997e73e56f17071b873c57",
        "33333333333333333333333333333333c0a22ce4fd607504d38e74f7f4f0315ab58bf04913650d0bd9baf8624514216db35286d06af5b3b301184e",
        "33333333333333333333333333333333a9be63fbf1cad8e38f69c71b90fba6f891f034954e642edf4c17ba72226589955cf64d262fb55e6842c577",
    ];
    let wrong = UserKeyEntry::from_psk([0x12; 16], &[0x43; 32]);
    for (index, &(mode, ctx)) in contexts.iter().enumerate() {
        let meta = TokenMeta {
            mode,
            aes256_gcm: mode == Mode::Cdn,
            ts_or_stream_id: if mode == Mode::Cdn { CDN_TIMESTAMP } else { 1 },
        };
        let token =
            encode_token(&user.user_id, &user.user_key, ctx, [0x33; 16], meta, &[]).unwrap();
        assert_eq!(hex(&token), golden[index]);
        assert_eq!(token.len(), 59);
        let changed_nonce =
            encode_token(&user.user_id, &user.user_key, ctx, [0x34; 16], meta, &[]).unwrap();
        assert_ne!(&token[16..32], &changed_nonce[16..32]);
        for (other_index, &(other_mode, other_ctx)) in contexts.iter().enumerate() {
            if other_index != index {
                assert!(verify_token_for_user(&token, &user, other_ctx, other_mode).is_none());
            }
        }
        let (v, actual) = cage_cable::auth::verify_token_contexts(
            &token,
            &[wrong.clone(), user.clone()],
            &contexts,
        )
        .unwrap();
        assert_eq!(actual, index);
        assert_eq!(v.meta, meta);
        if mode == Mode::Direct {
            assert_eq!(
                cage_cable::auth::proof_header(v.server_proof.as_ref().unwrap()),
                ["GaCGXqqThGa7TnkUpkm63Q", "zj2yszseLJpt-njcOT9QIg"][index]
            );
        } else {
            assert!(v.server_proof.is_none());
        }
        assert!(
            cage_cable::auth::verify_token_contexts(
                &token,
                &[user.clone(), user.clone()],
                &contexts
            )
            .is_none()
        );
        assert!(
            cage_cable::auth::verify_token_contexts(
                &token,
                std::slice::from_ref(&wrong),
                &contexts
            )
            .is_none()
        );
    }

    // §9.1 Direct H3 stream_id = 0 and stream_id = 4 golden Token + ServerProof vectors.
    for (stream_id, expected_token, expected_proof) in [
        (
            0u64,
            "33333333333333333333333333333333b091909169a060042682f4effb10c62ce615444a3186eaa6e8be3607cf83706a949d55fd505f9a231e6876",
            "9WflOcSTNuu4AClB2-_k1w",
        ),
        (
            4u64,
            "33333333333333333333333333333333b091909169a060042682f4effb10c62ce615444a3186eaa6e8ba36bc8dd40abe9efcec8a332f7a7f0fa6e9",
            "YrwJvd7S3KWk6psB4YmuRQ",
        ),
    ] {
        let meta = TokenMeta {
            mode: Mode::Direct,
            aes256_gcm: false,
            ts_or_stream_id: stream_id,
        };
        let token =
            encode_token(&user.user_id, &user.user_key, &ctx_direct, [0x33; 16], meta, &[])
                .unwrap();
        assert_eq!(hex(&token), expected_token);
        let verified = verify_token_for_user(&token, &user, &ctx_direct, Mode::Direct).unwrap();
        assert_eq!(verified.meta, meta);
        assert_eq!(
            cage_cable::auth::proof_header(verified.server_proof.as_ref().unwrap()),
            expected_proof
        );
    }

    // §9.1 Direct H2 stream_id = 1 with standard UUID 00112233-4455-4677-8899-aabbccddeeff.
    let std_uuid = cage_cable::parse_uuid("00112233-4455-4677-8899-aabbccddeeff").unwrap();
    assert_eq!(hex(&std_uuid), "00112233445546778899aabbccddeeff");
    let std_user = UserKeyEntry::from_psk(std_uuid, &[0x42; 32]);
    let std_meta = TokenMeta {
        mode: Mode::Direct,
        aes256_gcm: false,
        ts_or_stream_id: 1,
    };
    let std_token = encode_token(
        &std_user.user_id,
        &std_user.user_key,
        &ctx_direct,
        [0x33; 16],
        std_meta,
        &[],
    )
    .unwrap();
    assert_eq!(
        hex(&std_token),
        "33333333333333333333333333333333a191a3b33ce43762bf0a4f4526dc39c23ff89350d5c04a2ee13a4897f305db231e54be303b3e3a44804733"
    );
    let std_verified =
        verify_token_for_user(&std_token, &std_user, &ctx_direct, Mode::Direct).unwrap();
    assert_eq!(
        cage_cable::auth::proof_header(std_verified.server_proof.as_ref().unwrap()),
        "v3ermzvmO2A6p-_nDNHMpQ"
    );

    // §9.1 CDN raw query string context hash vector: /sync?a=%2F&b=1.
    let query_path = "/sync?a=%2F&b=1";
    let mut query_lp = Vec::new();
    cage_cable::crypto::put_lp(&mut query_lp, query_path.as_bytes()).unwrap();
    assert_eq!(hex(&query_lp), "000f2f73796e633f613d25324626623d31");
    let query_ctx = cdn_ctx("edge.example.com", query_path).unwrap();
    let query_hash = cage_cable::crypto::ctx_hash(&query_ctx);
    assert_eq!(
        hex(&query_hash),
        "959c64b0053cf9bd8b202e7938019f1d4e27dcbd17ee01c766bc0dbf5cad7a6c"
    );
    for distinct in ["/sync?a=%2f&b=1", "/sync?b=1&a=%2F", "/sync", "/sync?"] {
        let other = cage_cable::crypto::ctx_hash(&cdn_ctx("edge.example.com", distinct).unwrap());
        assert_ne!(other, query_hash, "must distinguish {distinct} from {query_path}");
    }
    assert_ne!(
        cage_cable::crypto::ctx_hash(&cdn_ctx("edge.example.com", "/sync").unwrap()),
        cage_cable::crypto::ctx_hash(&cdn_ctx("edge.example.com", "/sync?").unwrap()),
    );
}

#[test]
fn rejects_authenticated_wrong_version_and_preserves_optional_zero_samples() {
    let user = UserKeyEntry::from_psk([1; 16], &[2; 32]);
    let ctx = direct_ctx("localhost", &[3; 32]).unwrap();
    let nonce = [4; 16];
    let meta = TokenMeta {
        mode: Mode::Direct,
        aes256_gcm: false,
        ts_or_stream_id: 1,
    };
    let mut token = encode_token(&user.user_id, &user.user_key, &ctx, nonce, meta, &[]).unwrap();
    token.truncate(32);
    let mut aad = cage_cable::crypto::ctx_hash(&ctx).to_vec();
    aad.extend_from_slice(&token[16..32]);
    for (version, flags) in [
        (2, 0x0a),
        (1, 2),
        (1, 6),
        (1, 8),
        (1, 0),
        (1, 1),
        (1, 4),
        (1, 0x82),
        (1, 3),
    ] {
        let mut plain = [0u8; 11];
        plain[0] = version;
        plain[1] = flags;
        plain[2..10].copy_from_slice(&1u64.to_be_bytes());
        let mut invalid = token.clone();
        invalid.extend_from_slice(&cage_cable::crypto::seal_auth_meta(
            &auth_key(&user.user_key, &nonce, &ctx),
            &aad,
            &plain,
        ));
        assert!(verify_token_for_user(&invalid, &user, &ctx, Mode::Direct).is_none());
    }

    let summary = cage_cable::timing::TimingSummary {
        dns_us: Some(0),
        connect_us: Some(23),
        ..Default::default()
    };
    assert_eq!(
        cage_cable::timing::TimingSummary::decode(&summary.encode()).unwrap(),
        summary
    );
}

#[test]
fn rfc_direct_records_cover_both_ciphers_rejection_and_early_fin() {
    use bytes::Bytes;
    use cage_cable::{crypto::InnerCipher, grpc};
    let user = UserKeyEntry::from_psk([0x11; 16], &[0x42; 32]);
    let ctx = direct_ctx("edge.example.com", &[0x22; 32]).unwrap();
    for (nonce, flags, expected_token, expected_secret, open_wire, proof) in [
        (
            0x33,
            0x0a,
            "33333333333333333333333333333333b091909169a060042682f4effb10c62ce615444a3186eaa6e8bf365b9fef89d5d1c5ef59586ba2cca198d9",
            "8d8622ad097973e311b4a9f54b931021e228333ad5d1389a6cf66bb9876126dc",
            "8e3d18da529f4f44c8178cab88362157af3efa5d2dc206249e7f65",
            "GaCGXqqThGa7TnkUpkm63Q",
        ),
        (
            0x55,
            0x0e,
            "55555555555555555555555555555555bc58ec0bc9986bc3691d2aa375f32271909412ec69daba1dc5b10c82c47ec84df01e562c9ff58e4ccbc226",
            "04461cc28109fe1a655804b545a81b2b375d4b03d6dd6947e5e4cf317887a01b",
            "7b0ce36caa92ef0c03f42c9bbb866f5bd816f7a7db4be7089566c8",
            "ajrzg--Wk1TSlFTbuhSjag",
        ),
        (
            0x77,
            0x0a,
            "777777777777777777777777777777773898b00b64c050b66d78517f249ff022704189c633b9d373520a8d559bed9909473949f3222592702d036f",
            "a39fb09ab9de8d9684c15637275f726569a58a1a0e0d3336226afaaf848ed19a",
            "2d405f0d2e04a90f36b0f8ebeb9687f326de673511d2b09be2edbe",
            "CSaTIiDlGhvPrd7YZAwJRw",
        ),
        (
            0x99,
            0x0a,
            "9999999999999999999999999999999958902669e8aaf138e5d6690216dfff635668e9bea3b892af96e496bc99e7c9d85e2284cff0a5f7f20d2318",
            "7ae37223cf0acec6096772c63e1e3bd0aa36843ff6abd1bdf35329c52a62a86a",
            "57a7ffc2d57c4b48dcdf2d931b13f635ee9ca51514fea064b3fa45",
            "nE-dwVIGz_BvJT2HjX72ng",
        ),
    ] {
        let meta = TokenMeta {
            mode: Mode::Direct,
            aes256_gcm: flags == 0x0e,
            ts_or_stream_id: 1,
        };
        let token =
            encode_token(&user.user_id, &user.user_key, &ctx, [nonce; 16], meta, &[]).unwrap();
        assert_eq!(hex(&token), expected_token);
        let verified = verify_token_for_user(&token, &user, &ctx, Mode::Direct).unwrap();
        assert_eq!(
            cage_cable::auth::proof_header(&verified.server_proof.unwrap()),
            proof
        );
        let cipher = if flags == 0x0e {
            InnerCipher::Aes256Gcm
        } else {
            InnerCipher::Chacha20
        };
        let open = vec![Event::Open(OpenRequest {
            mode: FlowMode::Tcp,
            target: Target {
                host: "1.1.1.1".into(),
                port: 443,
            },
            capabilities: 0,
        })];
        let data = Event::Data(Bytes::from_static(b"hello"));
        let secret = direct_c2s_key(&user.user_key, &[nonce; 16], &ctx, [1, flags], 1);
        assert_eq!(hex(&secret), expected_secret);
        let mut tx = RecordSealer::with_cipher(&secret, Direction::ClientToServer, cipher);
        assert_eq!(
            hex(&grpc::encode_wire_body(&open, Some(&mut tx)).unwrap()),
            open_wire
        );
        if nonce == 0x99 {
            assert_eq!(
                hex(&grpc::encode_wire_body(&[data], Some(&mut tx)).unwrap()),
                "981aa740534ae920a66ffff21959a49b61ea5ec7dadd"
            );
            assert_eq!(
                hex(&grpc::encode_wire_body(&[Event::Fin], Some(&mut tx)).unwrap()),
                "b813f730144867a4011f8d595201aa30f1"
            );
        } else if nonce == 0x33 {
            assert_eq!(
                hex(&grpc::encode_wire_body(&[data], Some(&mut tx)).unwrap()),
                "9cb43526a5b97cdafffff1abb91b971471546a213c03"
            );
            assert_eq!(
                hex(&tx.seal(&[]).unwrap()),
                "4871a482cadbe1cafbb998d79479cd72"
            );
        } else if nonce == 0x55 {
            assert_eq!(
                hex(&tx.seal(&[]).unwrap()),
                "deaf27b492d69e49b82655a4e6bdc08f"
            );
        }
        let response = if nonce == 0x77 {
            vec![
                Event::OpenError {
                    code: StatusCode::Refused,
                    no_target_attempt: false,
                    load_hint: None,
                    server_flags: 0,
                },
                Event::Padding(Bytes::from_static(&[0])),
            ]
        } else {
            vec![Event::open_ok(0)]
        };
        let wire = grpc::encode_wire_body(&response, None).unwrap();
        assert_eq!(
            hex(&wire),
            if nonce == 0x77 {
                "020300007f0100"
            } else {
                "02000000"
            }
        );
        assert_eq!(grpc::decode_wire_batch(wire, None).unwrap(), response);
    }

    // §9.2.1 Direct H3 OPEN records bind the full request stream ID.
    let h3_open = vec![Event::Open(OpenRequest {
        mode: FlowMode::Tcp,
        target: Target {
            host: "1.1.1.1".into(),
            port: 443,
        },
        capabilities: 0,
    })];
    for (stream_id, expected_secret, expected_open) in [
        (
            0,
            "9683f9426f9bc28882a0200a9fc6423581666c2ed7fe525d47a181846b8839ea",
            "bc6d959dbf2ebef23f3ab8f1dcc3d24c483f7a0d1a5ff0d2e2e467",
        ),
        (
            4,
            "78946b46315a95173bfcc5bc90ee48978b9ad9c3013823649a39797e7d219dcd",
            "02cd59cc6ec696dfa22899565362de449d1e9f05e8490a27a18478",
        ),
    ] {
        let secret = direct_c2s_key(&user.user_key, &[0x33; 16], &ctx, [1, 0x0a], stream_id);
        assert_eq!(hex(&secret), expected_secret);
        let mut tx =
            RecordSealer::with_cipher(&secret, Direction::ClientToServer, InnerCipher::Chacha20);
        assert_eq!(
            hex(&grpc::encode_wire_body(&h3_open, Some(&mut tx)).unwrap()),
            expected_open
        );
        if stream_id == 0 {
            let data = Event::Data(Bytes::from_static(b"hello"));
            assert_eq!(
                hex(&grpc::encode_wire_body(&[data], Some(&mut tx)).unwrap()),
                "5f502e9ca3ede1c64aef17e6ffa2d226d78f2ed467bc"
            );
            assert_eq!(
                hex(&tx.seal(&[]).unwrap()),
                "539f0a8bb038540ac3079f06e65e0796"
            );
        }
    }
}
