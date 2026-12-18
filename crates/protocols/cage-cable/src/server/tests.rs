use super::*;
use std::future::pending;
use tokio::sync::oneshot;

#[test]
fn grpc_route_requires_one_grpc_media_type() {
    let config = ServerConfig::default();
    let uri = config.path.parse::<http::Uri>().unwrap();
    let routes = |values: &[&str]| {
        let mut headers = http::HeaderMap::new();
        for value in values {
            headers.append(http::header::CONTENT_TYPE, value.parse().unwrap());
        }
        is_cable_route(&Method::POST, &uri, &headers, &config)
    };
    for value in [
        "application/grpc",
        "application/grpc+proto",
        "Application/GRPC+json; charset=utf-8",
    ] {
        assert!(routes(&[value]), "{value}");
    }
    assert!(!routes(&[]));
    assert!(!routes(&["application/grpc", "application/grpc-web"]));
    for value in [
        "application/grpc-web",
        "application/grpc-web+proto",
        "application/grpcfoo",
        "application/grpc+",
        "application/grpc+bad type",
        "application/grpc, text/plain",
        "text/grpc",
    ] {
        assert!(!routes(&[value]), "{value}");
    }
}

#[test]
fn invalid_direct_proof_header_disables_the_whole_route_except_cdn_only() {
    let mut headers = http::HeaderMap::new();
    headers.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/grpc"),
    );
    for access in [
        ServerAccess::DIRECT,
        ServerAccess::DIRECT_AND_CDN,
        ServerAccess::CDN,
    ] {
        let config = ServerConfig {
            access,
            proof_header: "dAtE".into(),
            ..Default::default()
        };
        let uri = config.path.parse().unwrap();
        assert_eq!(
            is_cable_route(&Method::POST, &uri, &headers, &config),
            !access.direct
        );
        assert_eq!(
            config.valid_route_headers(crate::Carrier::Ws),
            !access.direct
        );
    }
}

struct PendingReceiver {
    end: Option<oneshot::Receiver<()>>,
    raw_polled: Option<oneshot::Sender<()>>,
    started: Option<oneshot::Sender<()>>,
    stopped: Option<oneshot::Sender<()>>,
}

impl BatchReceiver for PendingReceiver {
    fn enter_raw(&mut self) -> io::Result<()> {
        Ok(())
    }
    fn poll_raw(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<RecvItem>> {
        if let Some(tx) = self.raw_polled.take() {
            let _ = tx.send(());
        }
        Poll::Pending
    }

    fn next_batch(&mut self) -> Pin<Box<dyn Future<Output = io::Result<RecvItem>> + Send + '_>> {
        if let Some(started) = self.started.take() {
            let _ = started.send(());
        }
        Box::pin(async move {
            if let Some(end) = self.end.as_mut() {
                end.await.unwrap();
                self.end = None;
                return Ok(RecvItem::AeadEnd);
            }
            pending().await
        })
    }
}

impl Drop for PendingReceiver {
    fn drop(&mut self) {
        let _ = self.stopped.take().unwrap().send(());
    }
}

struct PendingSender(Option<oneshot::Sender<()>>);

impl ServerBatchSender for PendingSender {
    fn enter_raw(&mut self) -> io::Result<()> {
        Ok(())
    }
    fn send_batch<'a>(
        &'a mut self,
        _events: &'a [Event],
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(pending())
    }

    fn finish_trailers(&mut self) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + '_>> {
        Box::pin(pending())
    }
}

impl Drop for PendingSender {
    fn drop(&mut self) {
        let _ = self.0.take().unwrap().send(());
    }
}

#[tokio::test]
async fn cancelling_flow_stops_both_pumps_while_inbound_is_still_held() {
    check_cancel_held_flow(false).await;
}

#[tokio::test]
async fn cancelling_established_raw_releases_idle_transport_and_wakes_application_reader() {
    check_cancel_held_flow(true).await;
}

async fn check_cancel_held_flow(raw: bool) {
    use tokio::io::AsyncReadExt;

    let (raw_polled_tx, mut raw_polled) = oneshot::channel();
    let (accepted_tx, mut accepted_rx) = mpsc::channel(1);
    let (reader_started_tx, reader_started) = oneshot::channel();
    let (reader_stopped_tx, reader_stopped) = oneshot::channel();
    let (writer_stopped_tx, writer_stopped) = oneshot::channel();
    let open = OpenRequest {
        mode: FlowMode::Tcp,
        target: Target {
            host: "localhost".into(),
            port: 443,
        },

        capabilities: 0,
    };
    let mut state = StreamState::for_http(
        Role::Server,
        if raw { Mode::Direct } else { Mode::Cdn },
        Version::HTTP_2,
    );
    let (end_tx, end_rx) = oneshot::channel();
    let events = [Event::Open(open.clone())];
    state.apply_inbound_batch(&events).unwrap();
    let local = SocketAddr::from(([127, 0, 0, 1], 0));
    let flow = tokio::spawn(serve_cable_flow(
        open,
        state,
        local,
        local,
        Duration::from_secs(30),
        Arc::default(),
        None,
        accepted_tx,
        PendingReceiver {
            end: raw.then_some(end_rx),
            raw_polled: Some(raw_polled_tx),
            started: Some(reader_started_tx),
            stopped: Some(reader_stopped_tx),
        },
        PendingSender(Some(writer_stopped_tx)),
        [0; 16],
        64,
        Arc::default(),
    ));

    tokio::time::timeout(Duration::from_secs(2), async {
        let mut inbound = accepted_rx.recv().await.unwrap();
        reader_started.await.unwrap();
        inbound
            .request
            .responder
            .respond(&mut *inbound.stream, Outcome::Connected)
            .await
            .unwrap();
        if raw {
            end_tx.send(()).unwrap();
            // The OPEN task releases the pre-dial queue without requesting any
            // raw data. Only the application's poll_read may drive it now.
            let stream = (&mut *inbound.stream as &mut dyn std::any::Any)
                .downcast_mut::<ServerTcpStream>()
                .unwrap();
            while !stream.rx_r.as_ref().unwrap().is_closed() {
                tokio::task::yield_now().await;
            }
            assert!(matches!(
                raw_polled.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ));
            let mut b = [0];
            let mut read = std::pin::pin!(stream.read(&mut b));
            tokio::select! {
                biased;
                _ = &mut read => panic!("raw read should remain pending"),
                _ = &mut raw_polled => {}
            }
            flow.abort();
            assert_eq!(
                read.await.unwrap_err().kind(),
                io::ErrorKind::ConnectionAborted
            );
        } else {
            flow.abort();
        }
        assert!(flow.await.err().unwrap().is_cancelled());
        reader_stopped.await.unwrap();
        writer_stopped.await.unwrap();
        let error = tokio::io::AsyncWriteExt::write_all(&mut inbound.stream, b"x")
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        drop(inbound);
    })
    .await
    .unwrap();
}

struct OpeningReceiver {
    items: std::vec::IntoIter<RecvItem>,
    last_item: Option<oneshot::Sender<()>>,
}

impl BatchReceiver for OpeningReceiver {
    fn next_batch(&mut self) -> Pin<Box<dyn Future<Output = io::Result<RecvItem>> + Send + '_>> {
        let item = self.items.next();
        if self.items.len() == 0
            && let Some(done) = self.last_item.take()
        {
            done.send(()).unwrap();
        }
        Box::pin(async move {
            match item {
                Some(item) => Ok(item),
                None => pending().await,
            }
        })
    }
}

struct OpeningReply(mpsc::UnboundedSender<Option<Vec<Event>>>);

impl ServerBatchSender for OpeningReply {
    fn send_batch<'a>(
        &'a mut self,
        events: &'a [Event],
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        self.0.send(Some(events.to_vec())).unwrap();
        Box::pin(std::future::ready(Ok(())))
    }
    fn finish_trailers(&mut self) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + '_>> {
        self.0.send(None).unwrap();
        Box::pin(std::future::ready(Ok(())))
    }
}

#[tokio::test(start_paused = true)]
async fn opening_deadline_survives_request_eof_and_full_predial_budget() {
    use tokio::io::AsyncReadExt;

    for (early_eof, full_admission) in [(false, false), (true, false), (true, true)] {
        let open = OpenRequest {
            mode: FlowMode::Tcp,
            target: Target {
                host: "localhost".into(),
                port: 80,
            },

            capabilities: 0,
        };
        let mut state = StreamState::for_http(Role::Server, Mode::Direct, Version::HTTP_2);
        state
            .apply_inbound_batch(&[Event::Open(open.clone())])
            .unwrap();
        let items = if early_eof {
            vec![
                RecvItem::Batch(vec![Event::Fin]),
                RecvItem::Eof { trailers_ok: true },
            ]
        } else {
            // Exhaust the allowed units. The deadline must still run while the reader waits.
            (0..crate::state::MAX_PRE_OPEN_MSGS)
                .map(|_| RecvItem::Batch(vec![Event::Data(Bytes::from_static(b"x"))]))
                .collect()
        };
        let (last_item, at_boundary) = oneshot::channel();
        let (wire, mut responses) = mpsc::unbounded_channel();
        let (accepted, mut incoming) = mpsc::channel(1);
        let occupied = if full_admission {
            Some(accepted.clone().reserve_owned().await.unwrap())
        } else {
            None
        };
        let local = SocketAddr::from(([127, 0, 0, 1], 0));
        let deadline = Duration::from_secs(30);
        let flow = tokio::spawn(serve_cable_flow(
            open,
            state,
            local,
            local,
            deadline,
            Arc::default(),
            None,
            accepted,
            OpeningReceiver {
                items: items.into_iter(),
                last_item: Some(last_item),
            },
            OpeningReply(wire),
            [0; 16],
            64,
            Arc::default(),
        ));
        let request = if full_admission {
            None
        } else {
            incoming.recv().await
        };
        at_boundary.await.unwrap();
        assert!(responses.try_recv().is_err());
        tokio::time::advance(deadline).await;
        let batch = tokio::time::timeout(Duration::from_secs(1), responses.recv())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(matches!(
            &batch[..],
            [
                Event::Timing(_),
                Event::OpenError {
                    code: CableStatus::TimedOut,
                    ..
                }
            ]
        ));
        assert!(responses.recv().await.unwrap().is_none()); // final trailers
        tokio::time::timeout(Duration::from_secs(1), flow)
            .await
            .unwrap()
            .unwrap();
        assert!(responses.recv().await.is_none());
        drop(occupied);
        assert!(incoming.recv().await.is_none());
        let Some(mut request) = request else {
            continue;
        };
        assert_eq!(
            request.stream.read(&mut [0]).await.unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        for outcome in [Outcome::Connected, Outcome::Failed] {
            assert!(
                request
                    .request
                    .responder
                    .respond(&mut *request.stream, outcome)
                    .await
                    .is_err()
            );
        }
    }
}

#[test]
fn cdn_default_arbiter_accepts_immediately_and_keeps_claims_across_reload() {
    let config = ServerConfig {
        service_id: "reload.example.test".into(),
        access: ServerAccess::CDN,
        ..ServerConfig::default()
    };
    let ts = auth::unix_now_secs();
    let claim = |handler: &Handler, nonce| {
        handler
            .arbiter
            .claim(&handler.config.service_id, [1; 16], [nonce; 16], ts)
    };
    let first = Handler::new(vec![], config.clone());
    assert_eq!(claim(&first, 1), ClaimOutcome::Admitted);
    drop(first);

    let other = Handler::new(vec![], ServerConfig {
        service_id: "other-reload.example.test".into(),
        ..config.clone()
    });
    assert_eq!(claim(&other, 1), ClaimOutcome::Admitted);
    let reloaded = Handler::new(vec![], config);
    assert_eq!(claim(&reloaded, 1), ClaimOutcome::Rejected);
    assert_eq!(claim(&reloaded, 2), ClaimOutcome::Admitted);
}

#[test]
fn context_hash_cache_respects_connection_service_path_and_carrier() {
    let service = |id: &str, path: &str, access| {
        ServiceConfig::new(ServerConfig {
            service_id: id.into(),
            path: path.into(),
            access,
            ..ServerConfig::default()
        })
    };
    let first = service("a.test", "/sync?x=1", ServerAccess::DIRECT_AND_CDN);
    let other_path = service("a.test", "/sync?x=2", ServerAccess::DIRECT_AND_CDN);
    let other_service = service("b.test", "/sync?x=1", ServerAccess::DIRECT_AND_CDN);
    let session = DirectSession::new([1; 32]);
    let hash = session.context(&first).unwrap().hash;
    assert_eq!(
        hash,
        crypto::ctx_hash(&crypto::direct_ctx("a.test", &[1; 32]).unwrap())
    );
    assert_eq!(session.context(&other_path).unwrap().hash, hash);
    assert_eq!(session.hashes.lock().unwrap().len(), 1);
    assert_ne!(session.context(&other_service).unwrap().hash, hash);
    assert_eq!(session.context(&first).unwrap().hash, hash);
    assert_ne!(
        DirectSession::new([2; 32]).context(&first).unwrap().hash,
        hash
    );
    assert_ne!(first.direct(Some([1; 32]), true).unwrap().hash, hash);
    assert!(
        session
            .context(&service("a.test", "/sync", ServerAccess::CDN))
            .is_none()
    );
    assert_eq!(
        first.cdn_http.unwrap(),
        crypto::ctx_hash(&crypto::cdn_ctx("a.test", "/sync?x=1").unwrap())
    );
    assert_ne!(first.cdn_http, other_path.cdn_http);
    assert_ne!(first.cdn_http, other_service.cdn_http);
    assert_ne!(first.cdn_http, first.cdn_ws);
}

#[test]
fn dual_access_direct_stream_mismatch_skips_cdn_scan_and_accepts_h3_zero() {
    let exporter = [0x5a; crypto::EXPORTER_LEN];
    let entries: Vec<_> = (0..8u8)
        .map(|i| auth::UserKeyEntry::from_psk([i + 1; 16], &[i + 0x20; 32]))
        .collect();
    let users = UserKeys::new(entries.iter().cloned().map(|u| (u, None)));
    let config = ServerConfig {
        service_id: "dual.example.test".into(),
        access: ServerAccess::DIRECT_AND_CDN,
        auth_header: "x-cable-auth".into(),
        ..ServerConfig::default()
    };
    let arbiter = auth::MemoryReplayArbiter::default();
    let target_user = &entries[5];
    let ctx = crypto::direct_ctx(&config.service_id, &exporter).unwrap();
    let hash = crypto::ctx_hash(&ctx);
    let config = ServiceConfig::new(config);
    let direct = config.direct(Some(exporter), false);

    for (signed_id, actual_id, admitted) in [(0, 0, true), (0, 1, false), (9, 1, false)] {
        let prepared = auth::prepare_token(
            &target_user.user_key,
            &hash,
            [signed_id as u8 + 1; crypto::NONCE_LEN],
            auth::TokenMeta {
                mode: Mode::Direct,
                aes256_gcm: false,
                ts_or_stream_id: 0,
            },
            &[0xaa; 16],
            Some((&target_user.user_id, &exporter)),
            false,
        )
        .unwrap();
        let buf = prepared.header_buffer(&config.auth_header);
        let mut headers = http::HeaderMap::new();
        headers.insert("x-cable-auth", prepared.finish_header(signed_id, buf).0);

        auth::TOKEN_OPEN_ATTEMPTS.with(|c| c.set(0));
        let decision = verify_and_claim_request(
            &headers,
            direct,
            &config,
            &users,
            &arbiter,
            false,
            actual_id,
        );
        // Direct AEAD verification succeeds in exactly 2 constant-time slot opens without falling back to CDN scan.
        auth::TOKEN_OPEN_ATTEMPTS.with(|c| assert_eq!(c.get(), 2));
        if admitted {
            assert!(matches!(decision, AuthDecision::Accepted(_)));
        } else {
            assert_eq!(decision, AuthDecision::RecognizedInvalid);
        }
    }

    // Also verify post-tag invalid Direct metadata (e.g. version = 2) on a mixed DIRECT_AND_CDN endpoint
    // immediately short-circuits to Stage 2 (RecognizedInvalid) without scanning CDN entries!
    let mut bad_token = auth::encode_token(
        &target_user.user_id,
        &target_user.user_key,
        &ctx,
        [0x77; crypto::NONCE_LEN],
        auth::TokenMeta {
            mode: Mode::Direct,
            aes256_gcm: false,
            ts_or_stream_id: 1,
        },
        &[],
    )
    .unwrap();
    bad_token.truncate(32);
    let mut aad = hash.to_vec();
    aad.extend_from_slice(&bad_token[16..32]);
    let mut plain = [0u8; 11];
    plain[0] = 2; // unsupported version
    plain[1] = 0x0a;
    plain[2..10].copy_from_slice(&1u64.to_be_bytes());
    bad_token.extend_from_slice(&crypto::seal_auth_meta(
        &crypto::auth_key(&target_user.user_key, &[0x77; crypto::NONCE_LEN], &ctx),
        &aad,
        &plain,
    ));
    let mut bad_headers = http::HeaderMap::new();
    bad_headers.insert(
        "x-cable-auth",
        auth::encode_bearer(&bad_token).parse().unwrap(),
    );
    auth::TOKEN_OPEN_ATTEMPTS.with(|c| c.set(0));
    assert_eq!(
        verify_and_claim_request(
            &bad_headers,
            direct,
            &config,
            &users,
            &arbiter,
            false,
            1,
        ),
        AuthDecision::RecognizedInvalid
    );
    auth::TOKEN_OPEN_ATTEMPTS.with(|c| assert_eq!(c.get(), 2));
}

#[test]
fn static_user_previous_psk_and_registry_malformed_previous_password_handling() {
    let uuid = [0x21; 16];
    let cur_psk = [0x31; 32];
    let prev_psk = [0x41; 32];
    let exporter = [0x51; 32];
    let ctx = crypto::direct_ctx("rot.example", &exporter).unwrap();
    let keys = static_keys(vec![User {
        uuid,
        psk: cur_psk,
        previous_psk: Some(prev_psk),
    }]);
    for psk in [cur_psk, prev_psk] {
        let uk = crypto::user_key(&psk, &uuid);
        let tok = auth::encode_token(
            &uuid,
            &uk,
            &ctx,
            [9; 16],
            auth::TokenMeta {
                mode: Mode::Direct,
                aes256_gcm: false,
                ts_or_stream_id: 1,
            },
            &[],
        )
        .unwrap();
        assert!(matches!(
            keys.verify_direct(&tok, &ctx, &exporter),
            AuthDecision::Accepted(_)
        ));
    }

    // Dynamic registry rejects malformed previous_password consistently instead of silently ignoring it.
    let registry = inbound::DynamicUserRegistry::default();
    registry
        .sync(
            1,
            vec![inbound::users::UserEntry {
                user_id: "u1".into(),
                uuid,
                password: crate::encode_psk(&cur_psk).into(),
                previous_password: Some("not-valid-psk!".into()),
                vless_vision: false,
                rate_limit: None,
                max_connections: None,
            }],
        )
        .unwrap();
    let projected = registry_keys(&registry.snapshot());
    let uk = crypto::user_key(&cur_psk, &uuid);
    let tok = auth::encode_token(
        &uuid,
        &uk,
        &ctx,
        [10; 16],
        auth::TokenMeta {
            mode: Mode::Direct,
            aes256_gcm: false,
            ts_or_stream_id: 1,
        },
        &[],
    )
    .unwrap();
    assert_eq!(
        projected.verify_direct(&tok, &ctx, &exporter),
        AuthDecision::Unrecognized
    );
}

#[test]
fn path_validation_rejects_non_origin_form_fragments_and_whitespace() {
    for valid in ["/api.v1.SyncService/Stream", "/", "/sync?a=%2F&b=1"] {
        assert!(crate::valid_path(valid), "expected valid path: {valid}");
    }
    for invalid in [
        "",
        "api/v1",
        "/path#frag",
        "/path with space",
        "/path\r\n",
        "/path\0",
        "https://example.com/cable",
    ] {
        assert!(!crate::valid_path(invalid), "expected invalid path: {invalid:?}");
        let cfg = ServerConfig {
            path: invalid.into(),
            ..ServerConfig::default()
        };
        assert!(cfg.validate().is_err());
        assert!(!cfg.valid_route_headers(crate::Carrier::Auto));
    }
}

#[tokio::test]
async fn udp_ingress_drop_and_drain_overflow_terminate_pumps_without_deadlock() {
    let local = SocketAddr::from(([127, 0, 0, 1], 0));
    let open = OpenRequest {
        mode: FlowMode::UdpFixed,
        target: Target {
            host: "127.0.0.1".into(),
            port: 53,
        },
        capabilities: 0,
    };

    // Case 1: Dropping CableUdpIngress abruptly without shutdown_send cancels both pumps promptly.
    {
        let (accepted_tx, mut accepted_rx) = mpsc::channel(1);
        let (reader_started_tx, reader_started) = oneshot::channel();
        let (reader_stopped_tx, reader_stopped) = oneshot::channel();
        let (writer_stopped_tx, writer_stopped) = oneshot::channel();
        struct AckOpenSender(Option<oneshot::Sender<()>>);
        impl ServerBatchSender for AckOpenSender {
            fn send_batch<'a>(
                &'a mut self,
                _events: &'a [Event],
            ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
                Box::pin(std::future::ready(Ok(())))
            }
            fn finish_trailers(
                &mut self,
            ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + '_>> {
                Box::pin(std::future::ready(Ok(())))
            }
        }
        impl Drop for AckOpenSender {
            fn drop(&mut self) {
                let _ = self.0.take().unwrap().send(());
            }
        }
        let mut state = StreamState::for_http(Role::Server, Mode::Cdn, Version::HTTP_2);
        state.apply_inbound_batch(&[Event::Open(open.clone())]).unwrap();
        let flow = tokio::spawn(serve_cable_flow(
            open.clone(),
            state,
            local,
            local,
            Duration::from_secs(30),
            Arc::default(),
            None,
            accepted_tx,
            PendingReceiver {
                end: None,
                raw_polled: None,
                started: Some(reader_started_tx),
                stopped: Some(reader_stopped_tx),
            },
            AckOpenSender(Some(writer_stopped_tx)),
            [0; 16],
            64,
            Arc::default(),
        ));
        tokio::time::timeout(Duration::from_secs(2), async {
            let inbound = accepted_rx.recv().await.unwrap();
            reader_started.await.unwrap();
            let Kind::Datagrams(acceptor) = inbound.request.kind else {
                panic!("expected UDP");
            };
            let ingress = acceptor
                .open(
                    inbound.stream,
                    DatagramContext {
                        listen: local,
                        peer: local,
                        local,
                    },
                )
                .await
                .unwrap();
            drop(inbound.request.responder);
            drop(ingress);
            flow.await.unwrap();
            reader_stopped.await.unwrap();
            writer_stopped.await.unwrap();
        })
        .await
        .expect("dropping CableUdpIngress must not deadlock read_task and write_pump");
    }

    // Case 2: Drain-budget overflow inside shutdown_send aborts both pumps cleanly without deadlock.
    {
        let (accepted_tx, mut accepted_rx) = mpsc::channel(1);
        struct FloodReceiver(usize);
        impl BatchReceiver for FloodReceiver {
            fn next_batch(
                &mut self,
            ) -> Pin<Box<dyn Future<Output = io::Result<RecvItem>> + Send + '_>> {
                let rem = self.0;
                if rem > 0 {
                    self.0 -= 1;
                    let pkt = Bytes::from(vec![0xaa; 32 * 1024]);
                    Box::pin(std::future::ready(Ok(RecvItem::Batch(vec![
                        Event::Datagram(pkt),
                    ]))))
                } else {
                    Box::pin(pending())
                }
            }
        }
        struct NoopSender;
        impl ServerBatchSender for NoopSender {
            fn send_batch<'a>(
                &'a mut self,
                _events: &'a [Event],
            ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
                Box::pin(std::future::ready(Ok(())))
            }
            fn finish_trailers(
                &mut self,
            ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + '_>> {
                Box::pin(std::future::ready(Ok(())))
            }
        }
        let mut state = StreamState::for_http(Role::Server, Mode::Cdn, Version::HTTP_2);
        state.apply_inbound_batch(&[Event::Open(open.clone())]).unwrap();
        let flow = tokio::spawn(serve_cable_flow(
            open,
            state,
            local,
            local,
            Duration::from_secs(30),
            Arc::default(),
            None,
            accepted_tx,
            FloodReceiver(8),
            NoopSender,
            [0; 16],
            64,
            Arc::default(),
        ));
        tokio::time::timeout(Duration::from_secs(2), async {
            let inbound = accepted_rx.recv().await.unwrap();
            let Kind::Datagrams(acceptor) = inbound.request.kind else {
                panic!("expected UDP");
            };
            let ingress = acceptor
                .open(
                    inbound.stream,
                    DatagramContext {
                        listen: local,
                        peer: local,
                        local,
                    },
                )
                .await
                .unwrap();
            drop(inbound.request.responder);
            let err = ingress.shutdown_send().await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            drop(ingress);
            flow.await.unwrap();
        })
        .await
        .expect("drain-budget overflow in shutdown_send must abort pumps without deadlock");
    }
}

fn quic_endpoints() -> (quinn::Endpoint, quinn::Endpoint) {
    use rustls::pki_types::PrivatePkcs8KeyDer;
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let key = PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    let der = cert.cert.der().clone();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der.clone()).unwrap();
    let tls = quinn::ServerConfig::with_single_cert(vec![der], key.into()).unwrap();
    let addr = SocketAddr::from(([127, 0, 0, 1], 0));
    let server = quinn::Endpoint::server(tls, addr).unwrap();
    let mut client = quinn::Endpoint::client(addr).unwrap();
    client.set_default_client_config(
        quinn::ClientConfig::with_root_certificates(Arc::new(roots)).unwrap(),
    );
    (client, server)
}

struct BlockedGrant {
    started: Option<oneshot::Sender<()>>,
    finish: oneshot::Receiver<io::Result<()>>,
}

impl ServerBatchSender for BlockedGrant {
    fn send_batch<'a>(
        &'a mut self,
        events: &'a [Event],
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        assert!(matches!(events.first(), Some(Event::OpenOk(ok))
            if ok.capabilities == crate::proto::CAP_H3_DATAGRAM));
        self.started.take().unwrap().send(()).unwrap();
        Box::pin(async { (&mut self.finish).await.unwrap() })
    }

    fn finish_trailers(&mut self) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + '_>> {
        Box::pin(std::future::ready(Ok(())))
    }
}

#[tokio::test]
async fn datagram_route_waits_for_successful_reliable_grant() {
    let (client, server) = quic_endpoints();
    tokio::time::timeout(Duration::from_secs(5), async {
        let local = server.local_addr().unwrap();
        let connect = client.connect(local, "localhost").unwrap();
        let (peer, connection) =
            tokio::join!(connect, async { server.accept().await.unwrap().await });
        let (peer, connection) = (peer.unwrap(), connection.unwrap());
        let routes = ServerDgramRoutes::default();
        for success in [false, true] {
            let open = OpenRequest {
                mode: FlowMode::UdpFixed,
                target: Target {
                    host: "127.0.0.1".into(),
                    port: 53,
                },
                capabilities: crate::proto::CAP_H3_DATAGRAM,
            };
            let mut state = StreamState::for_http(Role::Server, Mode::Direct, Version::HTTP_3);
            state
                .apply_inbound_batch(&[Event::Open(open.clone())])
                .unwrap();
            let (accepted, mut requests) = mpsc::channel(1);
            let (started, writing) = oneshot::channel();
            let (complete, finish) = oneshot::channel();
            let flow = tokio::spawn(serve_cable_flow(
                open,
                state,
                local,
                local,
                Duration::from_secs(30),
                Arc::default(),
                Some(H3DgramContext {
                    enabled: true,
                    connection: connection.clone(),
                    qsid: 0,
                    routes: routes.clone(),
                }),
                accepted,
                OpeningReceiver {
                    items: Vec::new().into_iter(),
                    last_item: None,
                },
                BlockedGrant {
                    started: Some(started),
                    finish,
                },
                [0; 16],
                64,
                Arc::default(),
            ));
            let request = requests.recv().await.unwrap();
            let Kind::Datagrams(acceptor) = request.request.kind else {
                panic!("expected UDP")
            };
            let mut opening = acceptor.open(
                request.stream,
                DatagramContext {
                    listen: local,
                    peer: local,
                    local,
                },
            );
            assert!(futures_util::poll!(&mut opening).is_pending());
            writing.await.unwrap();
            assert!(routes.lock().unwrap().is_empty());
            assert!(futures_util::poll!(&mut opening).is_pending());
            complete
                .send(if success {
                    Ok(())
                } else {
                    Err(io::ErrorKind::BrokenPipe.into())
                })
                .unwrap();
            if success {
                let ingress = opening.await.unwrap();
                assert!(matches!(
                    routes.lock().unwrap().get(&0),
                    Some(DatagramRoute::Active(_))
                ));
                ingress
                    .send_to(&request.request.target, b"reply")
                    .await
                    .unwrap();
                let packet = peer.read_datagram().await.unwrap();
                assert_eq!(
                    crate::proto::decode_h3_datagram(packet).unwrap(),
                    (0, Bytes::from_static(b"reply"))
                );
            } else {
                assert_eq!(
                    opening.await.err().unwrap().kind(),
                    io::ErrorKind::BrokenPipe
                );
            }
            assert!(routes.lock().unwrap().is_empty());
            flow.abort();
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn unsupported_http_datagram_resets_only_the_identified_request() {
    let (client, server) = quic_endpoints();
    tokio::time::timeout(Duration::from_secs(5), async {
        let connect = client.connect(server.local_addr().unwrap(), "localhost").unwrap();
        let (outgoing, incoming) = tokio::join!(connect, async { server.accept().await.unwrap().await });
        let (outgoing, incoming) = (outgoing.unwrap(), incoming.unwrap());
        let session = H3Session::new(incoming.clone()).unwrap();
        let (mut other_tx, mut other_rx) = outgoing.open_bi().await.unwrap();
        other_tx.write_all(b"a").await.unwrap();
        let (mut other_reply, mut other_input) = incoming.accept_bi().await.unwrap();

        let (mut tx, mut rx) = outgoing.open_bi().await.unwrap();
        tx.write_all(b"x").await.unwrap();
        let (_reply, mut input) = incoming.accept_bi().await.unwrap();
        let mut byte = [0];
        input.read_exact(&mut byte).await.unwrap();
        let read = input.read(&mut byte);
        tokio::pin!(read);
        assert!(futures_util::poll!(&mut read).is_pending());

        let mut state = StreamState::for_http(Role::Server, Mode::Direct, Version::HTTP_3);
        state.phase = Phase::Established;
        session.routes.lock().unwrap().insert(
            tx.id().index(),
            DatagramRoute::Unsupported(Arc::new(SharedStreamState::new(state))),
        );
        let pump = tokio::spawn(async move { session.read_datagrams().await });
        // Stream 4 has Quarter Stream ID 1. Its peer must get both STOP_SENDING
        // and RESET_STREAM, and a local read blocked before the fault must wake.
        outgoing.send_datagram(Bytes::from_static(&[1])).unwrap();
        let expected = quinn::VarInt::from_u32(crate::proto::H3_DATAGRAM_ERROR);
        assert!(matches!(rx.read(&mut [0]).await, Err(quinn::ReadError::Reset(code)) if code == expected));
        assert_eq!(tx.stopped().await.unwrap(), Some(expected));
        assert!(matches!(read.await, Err(quinn::ReadError::ClosedStream)));

        other_input.read_exact(&mut [0]).await.unwrap();
        other_reply.write_all(b"ok").await.unwrap();
        let mut response = [0; 2];
        other_rx.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"ok");

        // A truncated identifier cannot be attributed to a request.
        outgoing.send_datagram(Bytes::from_static(&[0x40])).unwrap();
        assert!(matches!(
            outgoing.closed().await,
            quinn::ConnectionError::ApplicationClosed(close) if close.error_code == expected
        ));
        pump.await.unwrap();
    }).await.unwrap();
}

#[test]
fn shared_h2_routes_admit_once_per_connection_and_inbound() {
    let budget = || Arc::new(ConnectionAdmission::new(1.try_into().unwrap(), false));
    let (a, b) = (budget(), budget());
    let local = SocketAddr::from(([127, 0, 0, 1], 443));
    let routes = H2Routes::default();
    let start = std::sync::Barrier::new(8);
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                start.wait();
                assert!(routes.admit(&a, local));
            });
        }
    });
    assert!(routes.admit(&b, local));
    assert_eq!(a.snapshot().tcp.accepted, 1);
    assert_eq!(a.snapshot().tcp.rejected, 0);
    let next = H2Routes::default();
    assert!(!next.admit(&a, local));
    drop(routes);
    assert_eq!(b.snapshot().tcp.active, 0);
    assert!(next.admit(&a, local));
}

#[tokio::test(start_paused = true)]
async fn framed_terminal_stops_silent_upload_after_exactly_one_trailer() {
    for abort in [false, true] {
        let open = OpenRequest {
            mode: FlowMode::Tcp,
            target: Target { host: "localhost".into(), port: 443 },
            capabilities: 0,
        };
        let mut state = StreamState::for_http(Role::Server, Mode::Cdn, Version::HTTP_2);
        state.apply_inbound_batch(&[Event::Open(open.clone())]).unwrap();
        let (started, reading) = oneshot::channel();
        let (stopped, stopped_rx) = oneshot::channel();
        let (wire, mut responses) = mpsc::unbounded_channel();
        let (accepted, mut incoming) = mpsc::channel(1);
        let addr = SocketAddr::from(([127, 0, 0, 1], 443));
        let flow = tokio::spawn(serve_cable_flow(
            open, state, addr, addr, Duration::from_secs(30), Arc::default(), None, accepted,
            PendingReceiver {
                end: None, raw_polled: None, started: Some(started), stopped: Some(stopped),
            },
            OpeningReply(wire), [0; 16], 64, Arc::default(),
        ));
        let mut req = incoming.recv().await.unwrap();
        reading.await.unwrap();
        if abort {
            req.request.responder.respond(&mut *req.stream, Outcome::Connected).await.unwrap();
            assert!(matches!(responses.recv().await.unwrap().unwrap()[0], Event::OpenOk(_)));
            drop(req);
        } else {
            req.request.responder.reject_overload(&mut *req.stream).await.unwrap();
        }
        let events = responses.recv().await.unwrap().unwrap();
        if abort {
            assert!(matches!(events.last(), Some(Event::Abort { .. })));
        } else {
            assert!(events.iter().any(|e| matches!(e, Event::OpenError { no_target_attempt: true, .. })));
        }
        assert!(responses.recv().await.unwrap().is_none());
        tokio::time::timeout(Duration::from_secs(1), flow).await.unwrap().unwrap();
        stopped_rx.await.unwrap();
        assert!(responses.recv().await.is_none());
    }
}

#[tokio::test(start_paused = true)]
async fn framed_terminal_write_failure_unblocks_full_delivery_queue() {
    struct FailedWrite(Option<oneshot::Receiver<()>>);
    impl ServerBatchSender for FailedWrite {
        fn send_batch<'a>(
            &'a mut self,
            _: &'a [Event],
        ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
            let blocked = self.0.take().unwrap();
            Box::pin(async move {
                blocked.await.unwrap();
                Err(io::ErrorKind::BrokenPipe.into())
            })
        }

        fn finish_trailers(&mut self) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + '_>> {
            panic!("failed writer cannot send trailers")
        }
    }

    struct Upload(mpsc::Receiver<RecvItem>);
    impl BatchReceiver for Upload {
        fn next_batch(&mut self) -> Pin<Box<dyn Future<Output = io::Result<RecvItem>> + Send + '_>> {
            Box::pin(async move { Ok(self.0.recv().await.unwrap()) })
        }
    }

    let open = OpenRequest {
        mode: FlowMode::Tcp,
        target: Target { host: "localhost".into(), port: 443 },
        capabilities: 0,
    };
    let mut state = StreamState::for_http(Role::Server, Mode::Cdn, Version::HTTP_3);
    state.apply_inbound_batch(&[Event::Open(open.clone())]).unwrap();
    let (accepted, mut incoming) = mpsc::channel(1);
    let (upload, receiver) = mpsc::channel(1);
    let (fail, failure) = oneshot::channel();
    let addr = SocketAddr::from(([127, 0, 0, 1], 443));
    let flow = tokio::spawn(serve_cable_flow(
        open, state, addr, addr, Duration::from_secs(30), Arc::default(), None, accepted,
        Upload(receiver), FailedWrite(Some(failure)), [0; 16], 64, Arc::default(),
    ));
    let mut req = incoming.recv().await.unwrap();
    req.request.responder.respond(&mut *req.stream, Outcome::Connected).await.unwrap();
    let capacity = FlowMode::Tcp.read_channel::<()>().0.capacity();
    for _ in 0..=capacity {
        upload.send(RecvItem::Batch(vec![Event::Data(Bytes::from_static(b"x"))])).await.unwrap();
    }
    // Reacquiring the one transport slot proves the reader took the extra
    // message while the application still holds all delivery slots.
    drop(upload.reserve().await.unwrap());
    fail.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(1), flow).await.unwrap().unwrap();
    assert!(upload.is_closed());
    drop(req);
}
