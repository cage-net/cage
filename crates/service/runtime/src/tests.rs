use crate::*;
use std::{sync::Arc, time::Duration};

#[test]
fn managed_capture_saves_document_capture_fields_without_selecting_them() {
    let directory =
        std::env::temp_dir().join(format!("managed-capture-{}", session::instance_id()));
    let storage = Storage::in_directory(&directory);
    let controller = Controller::new_with_managed_backend(
        storage.clone(),
        Arc::new(|_, _, _, _| panic!("applying config should not enable capture")),
        BuildInfo::default(),
    )
    .unwrap();
    let config = serde_json::from_value(
        serde_json::json!({"capture":{"ebpf":{"inbound":"lan","destinations":[]}}}),
    )
    .unwrap();
    let response = controller.handle(Request {
        protocol_version: PROTOCOL_VERSION,
        request_id: "managed-config".into(),
        action: Action::Apply {
            config,
            expected_revision: 0,
        },
    });
    assert!(response.error.is_none(), "{:?}", response.error);
    assert!(!response.status.enabled);
    let saved = load_state(&storage).unwrap().config.unwrap();
    assert_eq!(saved.backend.as_deref(), Some("linux"));
    assert_eq!(saved.capture.unwrap()["inbound"], "lan");
    drop(controller);
    std::fs::remove_dir_all(directory).unwrap();
}

#[cfg(not(feature = "connection-history"))]
#[test]
fn history_feature_omission_does_not_create_connection_tables_or_advertise_support() {
    let directory = std::env::temp_dir().join(format!("history-off-{}", session::instance_id()));
    let controller = Controller::new(directory.clone(), Arc::new(|_, _, _, _| Ok(()))).unwrap();
    let response = controller.handle(Request {
        protocol_version: PROTOCOL_VERSION,
        request_id: "history-off".into(),
        action: Action::History {
            request: history::Request::List {
                query: Default::default(),
            },
        },
    });
    assert!(response.error.is_some());
    assert!(
        !response
            .status
            .capabilities
            .iter()
            .any(|s| s == "connectionHistory")
    );
    drop(controller);
    let db = rusqlite::Connection::open(directory.join(crate::observation_db::HISTORY)).unwrap();
    assert!(
        !db.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='connections')",
            [],
            |r| r.get::<_, bool>(0)
        )
        .unwrap()
    );
    drop(db);
    let _ = std::fs::remove_dir_all(directory);
}

#[test]
fn measurement_jobs_survive_requests_and_leave_control_responsive() {
    use measurement::{LatencySnapshot, Request as Measure, decode};
    use std::io::Read;
    let id = session::instance_id();
    let directory = std::env::temp_dir().join(format!("cage-measurement-test-{id}"));
    #[cfg(windows)]
    let endpoint = format!(r"\\.\pipe\cage-measurement-{id}");
    #[cfg(unix)]
    let endpoint = directory
        .join("control.sock")
        .to_string_lossy()
        .into_owned();
    let controller = Controller::new(directory.clone(), Arc::new(|_, _, _, _| Ok(()))).unwrap();
    let server = ControlServer::start(endpoint.clone(), controller, None).unwrap();
    let client = RuntimeClient::new(endpoint.clone());
    let other = RuntimeClient::new(endpoint);
    let saved: engine::ProxyConfig = serde_json::from_str(r#"{"rules":["MATCH,DIRECT"]}"#).unwrap();
    client
        .call(Action::Apply {
            config: saved,
            expected_revision: 0,
        })
        .unwrap();
    assert!(
        client
            .status()
            .unwrap()
            .capabilities
            .iter()
            .any(|name| name == "measurements")
    );

    let measure = |request| client.call(Action::Measure { request }).unwrap();
    let mut revision = 1;
    for speedtest in [false, true] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (accepted, connected) = std::sync::mpsc::channel();
        let (release, waiting) = std::sync::mpsc::channel();
        let peer = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut greeting = [0; 3];
            socket.read_exact(&mut greeting).unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            accepted.send(()).unwrap();
            let _ = waiting.recv_timeout(Duration::from_secs(5));
        });
        // Stale or invalid client bypass settings must not override the service's own egress; remaining test nodes still come from the client.
        let mut config: engine::ProxyConfig =
            serde_json::from_value(serde_json::json!({"egress":{"dscp":63}})).unwrap();
        config.platforms.insert(std::env::consts::OS.into(), serde_json::json!({"egress":{"dscp":63},"proxies":[{"name":"pending","type":"socks5","server":"127.0.0.1","port":port}]}));
        let id = if speedtest {
            decode::<engine::speedtest::Snapshot>(measure(Measure::StartSpeedtest {
                config,
                name: "pending".into(),
            }))
            .unwrap()
            .id
        } else {
            decode::<LatencySnapshot>(measure(Measure::StartLatency { config }))
                .unwrap()
                .id
        };
        connected.recv_timeout(Duration::from_secs(5)).unwrap();
        // While the network handshake is stalled, another control client can still read and submit config.
        let before = std::time::Instant::now();
        let status = other.status().unwrap();
        assert_eq!(status.revision, revision);
        assert!(!status.enabled);
        assert!(before.elapsed() < Duration::from_secs(2));
        assert!(
            other
                .call(Action::Config)
                .unwrap()
                .config
                .unwrap()
                .proxies
                .is_empty()
        );
        let reply = other
            .call(Action::Apply {
                config: serde_json::from_str(r#"{"rules":["MATCH,DIRECT"]}"#).unwrap(),
                expected_revision: revision,
            })
            .unwrap();
        revision += 1;
        assert_eq!(reply.status.revision, revision);
        if speedtest {
            let snapshot: engine::speedtest::Snapshot = decode(
                other
                    .call(Action::Measure {
                        request: Measure::SpeedtestStatus { id: id.clone() },
                    })
                    .unwrap(),
            )
            .unwrap();
            assert!(snapshot.running);
            decode::<()>(measure(Measure::CancelSpeedtest { id: id.clone() })).unwrap();
            let deadline = std::time::Instant::now() + Duration::from_secs(3);
            loop {
                let snapshot: engine::speedtest::Snapshot =
                    decode(measure(Measure::SpeedtestStatus { id: id.clone() })).unwrap();
                if !snapshot.running {
                    assert_eq!(snapshot.phase, "cancelled");
                    break;
                }
                assert!(std::time::Instant::now() < deadline);
                std::thread::sleep(Duration::from_millis(10));
            }
        } else {
            let snapshot: LatencySnapshot = decode(
                other
                    .call(Action::Measure {
                        request: Measure::LatencyStatus { id: id.clone() },
                    })
                    .unwrap(),
            )
            .unwrap();
            assert!(snapshot.running);
            assert!(
                client
                    .call(Action::Measure {
                        request: Measure::StartLatency {
                            config: serde_json::from_str("{}").unwrap()
                        }
                    })
                    .is_err()
            );
            let cancelled: LatencySnapshot =
                decode(measure(Measure::CancelLatency { id: id.clone() })).unwrap();
            assert!(!cancelled.running);
            assert_eq!(cancelled.error.as_deref(), Some("Latency test cancelled"));
            let next: LatencySnapshot = decode(measure(Measure::StartLatency {
                config: serde_json::from_str("{}").unwrap(),
            }))
            .unwrap();
            let deadline = std::time::Instant::now() + Duration::from_secs(3);
            loop {
                let snapshot: LatencySnapshot = decode(measure(Measure::LatencyStatus {
                    id: next.id.clone(),
                }))
                .unwrap();
                if !snapshot.running {
                    assert!(snapshot.results.unwrap().is_empty());
                    break;
                }
                assert!(std::time::Instant::now() < deadline);
                std::thread::sleep(Duration::from_millis(10));
            }
            assert!(
                decode::<LatencySnapshot>(measure(Measure::LatencyStatus { id }))
                    .unwrap()
                    .error
                    .is_some()
            );
        }
        release.send(()).unwrap();
        peer.join().unwrap();
    }
    assert_eq!(client.status().unwrap().revision, revision);
    client.call(Action::Shutdown).unwrap();
    assert!(
        client
            .call(Action::Measure {
                request: Measure::StartLatency {
                    config: serde_json::from_str("{}").unwrap()
                }
            })
            .is_err()
    );
    drop(server);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn native_control_excludes_duplicate_server_and_survives_client_disconnects() {
    let id = session::instance_id();
    let directory = std::env::temp_dir().join(format!("cage-control-test-{id}"));
    #[cfg(windows)]
    let endpoint = format!(r"\\.\pipe\cage-test-{id}");
    #[cfg(unix)]
    let endpoint = directory
        .join("control.sock")
        .to_string_lossy()
        .into_owned();
    let controller = Controller::new(
        directory.clone(),
        Arc::new(|_, _, stop, ready| {
            ready.send(()).unwrap();
            while !stopped(&stop) {
                std::thread::sleep(Duration::from_millis(5));
            }
            Ok(())
        }),
    )
    .unwrap();
    let server = ControlServer::start(endpoint.clone(), controller.clone(), None).unwrap();
    assert!(ControlServer::start(endpoint.clone(), controller, None).is_err());
    let client = RuntimeClient::new(endpoint);
    let config = serde_json::from_value(serde_json::json!({"rules":["MATCH,DIRECT"]})).unwrap();
    let reply = client
        .call(Action::Enable {
            config: Some(config),
            expected_revision: 0,
        })
        .unwrap();
    assert!(reply.status.enabled);
    let request = Request {
        protocol_version: PROTOCOL_VERSION,
        request_id: "disable-once".into(),
        action: Action::Disable {
            expected_revision: 1,
        },
    };
    assert!(!client.send(request.clone()).unwrap().status.enabled);
    assert!(!client.send(request).unwrap().status.enabled);
    assert!(
        client
            .send(Request {
                protocol_version: PROTOCOL_VERSION + 1,
                request_id: "incompatible".into(),
                action: Action::CloseAll
            })
            .is_err()
    );
    assert!(client.status().is_ok());
    drop(server);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn active_link_checks_run_in_backend_persist_and_do_not_create_business_sessions() {
    use link_check::{Request as Check, Settings};
    let directory =
        std::env::temp_dir().join(format!("link-controller-{}", session::instance_id()));
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let peer = std::thread::spawn(move || {
        use std::io::Read;
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut bytes = [0u8; 3];
        socket.read_exact(&mut bytes).unwrap();
        // Disconnect during the proxy handshake to produce a deterministic failure without contacting public targets.
    });
    let controller = Controller::new(directory.clone(), Arc::new(|_, _, _, _| Ok(()))).unwrap();
    let config=serde_json::from_value(serde_json::json!({"proxies":[{"id":"probe-only","name":"Probe Proxy","type":"socks5","server":"127.0.0.1","port":port}]})).unwrap();
    let reply = controller.handle(Request {
        protocol_version: PROTOCOL_VERSION,
        request_id: "apply-check".into(),
        action: Action::Apply {
            config,
            expected_revision: 0,
        },
    });
    assert!(reply.error.is_none(), "{:?}", reply.error);
    assert!(reply.status.capabilities.iter().any(|c| c == "linkChecks"));
    let call = |request| {
        let reply = controller.handle(Request {
            protocol_version: PROTOCOL_VERSION,
            request_id: session::instance_id(),
            action: Action::LinkCheck { request },
        });
        measurement::decode::<serde_json::Value>(reply).unwrap()
    };
    call(Check::Configure {
        settings: Settings {
            paths: vec!["probe-only".into()],
            ..Default::default()
        },
    });
    let before = session::SessionManager::global()
        .summary()
        .stats
        .total_proxied_requests;
    assert_eq!(call(Check::Run)["running"], true);
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let snapshot = call(Check::Read {
            path_id: Some("probe-only".into()),
            hours: Some(1),
        });
        if snapshot["history"]
            .as_array()
            .is_some_and(|h| !h.is_empty())
        {
            assert!(snapshot["history"][0]["error"].is_string());
            break;
        }
        assert!(std::time::Instant::now() < deadline, "probe did not finish");
        std::thread::sleep(Duration::from_millis(20));
    }
    peer.join().unwrap();
    assert_eq!(
        session::SessionManager::global()
            .summary()
            .stats
            .total_proxied_requests,
        before
    );
    drop(controller);
    let restarted = Controller::new(directory.clone(), Arc::new(|_, _, _, _| Ok(()))).unwrap();
    let reply = restarted.handle(Request {
        protocol_version: PROTOCOL_VERSION,
        request_id: "read-after-restart".into(),
        action: Action::LinkCheck {
            request: Check::Read {
                path_id: Some("probe-only".into()),
                hours: Some(1),
            },
        },
    });
    let snapshot: serde_json::Value = measurement::decode(reply).unwrap();
    assert_eq!(snapshot["history"].as_array().unwrap().len(), 1);
    assert_eq!(snapshot["settings"]["enabled"], false);
    drop(restarted);
    let _ = std::fs::remove_dir_all(directory);
}

#[test]
fn runtime_events_record_committed_changes_group_selection_and_normal_shutdown() {
    use events::{Kind, Request as Events};
    let directory =
        std::env::temp_dir().join(format!("event-controller-{}", session::instance_id()));
    let backend: Arc<Backend> = Arc::new(|_, _, stop, ready| {
        ready.send(()).unwrap();
        while !stopped(&stop) {
            std::thread::sleep(Duration::from_millis(5));
        }
        Ok(())
    });
    let controller = Controller::new(directory.clone(), backend.clone()).unwrap();
    let call = |action| {
        controller.handle(Request {
            protocol_version: PROTOCOL_VERSION,
            request_id: session::instance_id(),
            action,
        })
    };
    let config = serde_json::json!({"rules":["MATCH,DIRECT"],"proxies":[{"id":"a","name":"Alpha","type":"socks5","server":"localhost","port":1080},{"id":"b","name":"Beta","type":"socks5","server":"localhost","port":1081}],"groups":[{"name":"Select","source":{"type":"all"},"selected":"Alpha","type":"select"}]});
    let first: engine::ProxyConfig = serde_json::from_value(config.clone()).unwrap();
    assert!(
        call(Action::Apply {
            config: first.clone(),
            expected_revision: 0
        })
        .error
        .is_none()
    );
    // Uncommitted updates must not emit config-changed events.
    assert!(
        call(Action::Apply {
            config: first.clone(),
            expected_revision: 0
        })
        .error
        .is_some()
    );
    let mut changed = config;
    changed["groups"][0]["selected"] = "Beta".into();
    assert!(
        call(Action::Apply {
            config: serde_json::from_value(changed).unwrap(),
            expected_revision: 1
        })
        .error
        .is_none()
    );
    assert!(
        call(Action::Enable {
            config: None,
            expected_revision: 2
        })
        .error
        .is_none()
    );
    assert!(
        call(Action::Disable {
            expected_revision: 2
        })
        .error
        .is_none()
    );
    let page: events::Page = measurement::decode(call(Action::Events {
        request: Events::Read {
            query: Default::default(),
        },
    }))
    .unwrap();
    assert_eq!(
        page.items
            .iter()
            .filter(|e| e.event.kind == Kind::ConfigChanged)
            .count(),
        2
    );
    let group = page
        .items
        .iter()
        .find(|e| e.event.kind == Kind::GroupChanged)
        .unwrap();
    assert_eq!(group.event.previous.as_deref(), Some("Alpha"));
    assert_eq!(group.event.current.as_deref(), Some("Beta"));
    assert!(
        page.items
            .iter()
            .any(|e| e.event.kind == Kind::ProxyEnabled)
    );
    assert!(
        page.items
            .iter()
            .any(|e| e.event.kind == Kind::ProxyDisabled)
    );
    drop(controller);
    let restarted = Controller::new(directory.clone(), backend).unwrap();
    let reply = restarted.handle(Request {
        protocol_version: PROTOCOL_VERSION,
        request_id: "read-events".into(),
        action: Action::Events {
            request: Events::Read {
                query: Default::default(),
            },
        },
    });
    let page: events::Page = measurement::decode(reply).unwrap();
    assert!(
        page.items
            .iter()
            .any(|e| e.event.kind == Kind::BackendStopped)
    );
    assert!(
        !page
            .items
            .iter()
            .any(|e| e.event.kind == Kind::BackendInterrupted)
    );
    drop(restarted);
    let _ = std::fs::remove_dir_all(directory);
}

#[cfg(feature = "network-diagnostics")]
#[test]
fn network_diagnostics_run_in_backend_and_do_not_register_business_sessions() {
    use diagnostics::{Request as Diagnostic, Snapshot};
    let diag = |request: Diagnostic| Action::NetworkDiagnostics {
        request: serde_json::to_value(request).unwrap(),
    };
    let directory =
        std::env::temp_dir().join(format!("cage-diagnostics-{}", session::instance_id()));
    let controller = Controller::new(directory.clone(), Arc::new(|_, _, _, _| Ok(()))).unwrap();
    let call = |action| {
        controller.handle(Request {
            protocol_version: PROTOCOL_VERSION,
            request_id: session::instance_id(),
            action,
        })
    };
    let reply = call(Action::Apply {
        config: serde_json::from_str(r#"{"rules":["MATCH,DIRECT"]}"#).unwrap(),
        expected_revision: 0,
    });
    assert!(reply.error.is_none(), "{:?}", reply.error);
    for capability in [
        "networkDiagnostics",
        "pathMtuDiagnostics",
        "stunDiagnostics",
        "natDiagnostics",
        "dnsLeakDiagnostics",
        "iperf3Diagnostics",
        "egressDiagnostics",
    ] {
        assert!(
            reply
                .status
                .capabilities
                .iter()
                .any(|cap| cap == capability)
        );
    }
    let egress_params =
        serde_json::from_value(serde_json::json!({"tool":"egress","target":"192.168.1.1"}))
            .unwrap();
    let egress_start: Snapshot = measurement::decode(call(diag(Diagnostic::Start {
        params: egress_params,
        expected_revision: reply.status.revision,
        expected_instance: reply.status.instance_id.clone(),
    })))
    .unwrap();
    assert_eq!(egress_start.path_name, "Local query");
    let until = std::time::Instant::now() + Duration::from_secs(3);
    loop {
        let read: Snapshot = measurement::decode(call(diag(Diagnostic::Read {
            id: egress_start.id.clone(),
        })))
        .unwrap();
        if read.state != "running" {
            assert_eq!(read.state, "completed");
            let egress = read.report.egress.expect("egress report");
            assert_eq!(egress.mode, "lookup");
            assert!(egress.lookup.unwrap().lan);
            break;
        }
        assert!(std::time::Instant::now() < until);
        std::thread::sleep(Duration::from_millis(5));
    }
    let before = session::SessionManager::global().snapshot();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let params=serde_json::from_value(serde_json::json!({"tool":"tcp","target":"127.0.0.1","port":listener.local_addr().unwrap().port(),"attempts":1})).unwrap();
    let response = call(diag(Diagnostic::Start {
        params,
        expected_revision: reply.status.revision,
        expected_instance: reply.status.instance_id.clone(),
    }));
    let snapshot: Snapshot = measurement::decode(response).unwrap();
    let until = std::time::Instant::now() + Duration::from_secs(3);
    loop {
        // Each read goes through the real controller; tasks neither hold the config lock nor depend on the foreground request staying alive.
        let snapshot: Snapshot = measurement::decode(call(diag(Diagnostic::Read {
            id: snapshot.id.clone(),
        })))
        .unwrap();
        if snapshot.state != "running" {
            assert_eq!(snapshot.state, "completed");
            assert!(snapshot.report.samples[0].error.is_none());
            break;
        }
        assert!(std::time::Instant::now() < until);
        std::thread::sleep(Duration::from_millis(5));
    }
    // Keep a control connection waiting, verify single-test admission and cancellation.
    let speed_params = || {
        serde_json::from_value(serde_json::json!({"tool":"iperf3","target":"127.0.0.1","port":listener.local_addr().unwrap().port(),"iperf3":{"direction":"download","durationSecs":1,"streams":1}})).unwrap()
    };
    let first: Snapshot = measurement::decode(call(diag(Diagnostic::Start {
        params: speed_params(),
        expected_revision: reply.status.revision,
        expected_instance: reply.status.instance_id.clone(),
    })))
    .unwrap();
    let duplicate = call(diag(Diagnostic::Start {
        params: speed_params(),
        expected_revision: reply.status.revision,
        expected_instance: reply.status.instance_id.clone(),
    }));
    assert!(duplicate.error.is_some());
    let cancelled: Snapshot = measurement::decode(call(diag(Diagnostic::Cancel {
        id: first.id.clone(),
    })))
    .unwrap();
    assert_eq!(cancelled.state, "cancelled");
    let read: Snapshot = measurement::decode(call(diag(Diagnostic::Read { id: first.id })))
        .unwrap();
    assert_eq!(read.state, "cancelled");
    // A TCP port that closes the control stream is an execution failure, not completion.
    let rejecting = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = rejecting.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let _ = rejecting.accept().unwrap();
    });
    let params = serde_json::from_value(
        serde_json::json!({"tool":"iperf3","target":"127.0.0.1","port":port}),
    )
    .unwrap();
    let failed: Snapshot = measurement::decode(call(diag(Diagnostic::Start {
        params,
        expected_revision: reply.status.revision,
        expected_instance: reply.status.instance_id.clone(),
    })))
    .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    loop {
        let read: Snapshot = measurement::decode(call(diag(Diagnostic::Read {
            id: failed.id.clone(),
        })))
        .unwrap();
        if read.state != "running" {
            assert_eq!(read.state, "failed");
            assert!(read.error.is_some());
            break;
        }
        assert!(std::time::Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(5));
    }
    server.join().unwrap();
    let after = session::SessionManager::global().snapshot();
    assert_eq!(before.active.len(), after.active.len());
    assert_eq!(before.closed.len(), after.closed.len());
    assert_eq!(
        before.stats.total_proxied_requests,
        after.stats.total_proxied_requests
    );
    assert_eq!(
        before.stats.total_direct_requests,
        after.stats.total_direct_requests
    );
    call(Action::Shutdown);
    drop(controller);
    let _ = std::fs::remove_dir_all(directory);
}

#[test]
fn capture_scope_updates_while_enabled_but_listeners_require_stop() {
    use engine::BackendKind;
    let backend: Arc<Backend> = Arc::new(|_, _, stop, ready| {
        ready.send(()).unwrap();
        while !stopped(&stop) {
            std::thread::sleep(Duration::from_millis(5));
        }
        Ok(())
    });
    for kind in [
        BackendKind::Macos,
        BackendKind::MacosPacket,
        BackendKind::Netfilter,
        BackendKind::Windows,
        BackendKind::Linux,
        BackendKind::Listeners,
    ] {
        let name = kind.as_str();
        let directory =
            std::env::temp_dir().join(format!("capture-scope-{name}-{}", session::instance_id()));
        let controller =
            Controller::new_with_backend(Storage::in_directory(&directory), backend.clone(), kind)
                .unwrap();
        let call = |action| {
            controller.handle(Request {
                protocol_version: PROTOCOL_VERSION,
                request_id: session::instance_id(),
                action,
            })
        };
        let config = |value| serde_json::from_value::<engine::ProxyConfig>(value).unwrap();
        assert!(
            call(Action::Enable {
                config: Some(config(serde_json::json!({"rules":["MATCH,DIRECT"]}))),
                expected_revision: 0
            })
            .error
            .is_none()
        );
        let reply = call(Action::Apply {
            config: config(
                serde_json::json!({"rules":["MATCH,DIRECT"],"dns":{"hijack":["udp:53","tcp:53"],"upstreams":[{"name":"test","type":"udp","server":"127.0.0.1"}]},"capture":{"bypass":{"cidrs":["192.168.0.0/16"],"ports":[22]}}}),
            ),
            expected_revision: 1,
        });
        assert!(reply.error.is_none(), "{name}: {:?}", reply.error);
        let reply = call(Action::Apply {
            config: config(
                serde_json::json!({"rules":["MATCH,DIRECT"],"inbounds":[{"name":"mixed","type":"mixed","listen":"127.0.0.1:0"}]}),
            ),
            expected_revision: 2,
        });
        assert!(reply.error.is_some(), "{name}");
        drop(controller);
        let _ = std::fs::remove_dir_all(directory);
    }
}
