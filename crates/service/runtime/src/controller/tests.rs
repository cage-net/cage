use super::*;
use crate::{Action, CONFIG_FILE, Request, STATE_FILE, load_state};
#[tokio::test]
async fn prepared_dns_service_feeds_persistent_quality_without_recording_domains() {
    let directory =
        std::env::temp_dir().join(format!("dns-quality-controller-{}", session::instance_id()));
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let mut buffer = [0; 4096];
        let (length, peer) = socket.recv_from(&mut buffer).await.unwrap();
        let mut reply = buffer[..length].to_vec();
        reply[2] = 0x81;
        reply[3] = 0x80;
        reply[6] = 0;
        reply[7] = 1;
        reply.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
        socket.send_to(&reply, peer).await.unwrap();
    });
    let controller = Controller::new(directory.clone(), Arc::new(|_, _, _, _| Ok(()))).unwrap();
    let config = serde_json::from_value(serde_json::json!({"dns":{"timeoutMs":100,"upstreams":[{"name":"test resolver","type":"udp","server":"127.0.0.1","port":port}]}})).unwrap();
    let engine = controller.prepare_engine(&config).unwrap();
    let service = engine.dns().unwrap();
    let query = dns::lookup::request("private-quality.example", None).unwrap();
    service
        .exchange(dns::QueryContext::default(), &query)
        .await
        .unwrap();
    server.await.unwrap();
    controller.dns_quality.flush();
    let snapshot = controller.dns_quality.query(Default::default()).unwrap();
    assert_eq!(snapshot.summary.queries.count, 1);
    assert_eq!(snapshot.summary.attempts.count, 1);
    assert!(
        !serde_json::to_string(&snapshot)
            .unwrap()
            .contains("private-quality.example")
    );
    service
        .exchange_diagnostic(dns::QueryContext::default(), &query)
        .await
        .unwrap();
    controller.dns_quality.flush();
    assert_eq!(
        controller
            .dns_quality
            .query(Default::default())
            .unwrap()
            .summary
            .queries
            .count,
        1
    );
    drop(service);
    drop(engine);
    drop(controller);
    let _ = std::fs::remove_dir_all(directory);
}

#[test]
fn default_dns_follows_backend_and_skips_persistent_storage_and_quality() {
    let cases = [
        (BackendKind::Listeners, "global", false),
        (BackendKind::Listeners, "rule", false),
        (BackendKind::Listeners, "direct", false),
        (BackendKind::Macos, "global", true),
        (BackendKind::Macos, "rule", true),
        (BackendKind::Macos, "direct", false),
        (BackendKind::Linux, "global", true),
        (BackendKind::Linux, "direct", false),
        (BackendKind::Netfilter, "rule", true),
        (BackendKind::Netfilter, "direct", false),
        (BackendKind::MacosPacket, "global", true),
        (BackendKind::MacosPacket, "rule", true),
        (BackendKind::MacosPacket, "direct", true),
        (BackendKind::Packet, "direct", true),
    ];
    for (backend, mode, expect_dns) in cases {
        let directory = std::env::temp_dir().join(format!(
            "cage-default-dns-{backend:?}-{mode}-{}",
            session::instance_id()
        ));
        let controller = Controller::new_with_backend(
            Storage::in_directory(&directory),
            Arc::new(|_, _, _, _| Ok(())),
            backend,
        )
        .unwrap();
        let config: ProxyConfig = serde_json::from_value(serde_json::json!({
            "proxies": [{"name": "p", "type": "socks5", "server": "127.0.0.1", "port": 1080}],
            "routing": {"mode": mode, "global": {"outbound": "p"}},
            "rules": ["MATCH,DIRECT"]
        }))
        .unwrap();
        let engine = controller.prepare_engine(&config).unwrap();
        match (expect_dns, engine.dns()) {
            (true, Some(service)) => assert!(service.is_default(), "{backend:?}/{mode}"),
            (false, None) => {}
            (expected, actual) => panic!(
                "{backend:?}/{mode}: expected default dns={expected}, got {}",
                actual.is_some()
            ),
        }
        assert!(
            !directory.join("dns-cache.sqlite3").exists(),
            "{backend:?}/{mode} must not persist default DNS cache"
        );
        drop(engine);
        drop(controller);
        let _ = std::fs::remove_dir_all(directory);
    }
}

#[test]
fn listener_uses_merged_platform_controller_settings() {
    #[derive(Default)]
    struct RecordingListener(Mutex<Option<engine::ControllerConfig>>);
    impl Listener for RecordingListener {
        fn reconcile(&self, settings: Option<&engine::ControllerConfig>) -> Result<(), String> {
            *self.0.lock().unwrap() = settings.cloned();
            Ok(())
        }
    }
    let path =
        std::env::temp_dir().join(format!("cage-platform-listener-{}", session::instance_id()));
    let controller = Controller::new(path.clone(), Arc::new(|_, _, _, _| Ok(()))).unwrap();
    let listener = Arc::new(RecordingListener::default());
    controller.attach(listener.clone()).unwrap();
    let mut config: ProxyConfig = serde_json::from_value(serde_json::json!({
        "controller":{"listen":"127.0.0.1:8080","webui":true}
    }))
    .unwrap();
    config.platforms.insert(
        std::env::consts::OS.into(),
        serde_json::json!({
            "controller":{"listen":"127.0.0.1:9090","webui":false}
        }),
    );
    controller.listen(Some(&config)).unwrap();
    let actual = listener.0.lock().unwrap().clone().unwrap();
    assert_eq!(actual.listen, ["127.0.0.1:9090".parse().unwrap()]);
    assert!(!actual.webui);
    assert_eq!(
        config.controller.as_ref().unwrap().listen,
        ["127.0.0.1:8080".parse().unwrap()]
    );
    drop(controller);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn quality_ids_survive_legacy_renames_and_do_not_merge_ambiguous_imports() {
    let mut original: ProxyConfig = serde_json::from_value(serde_json::json!({"proxies":[
        {"type":"socks5","name":"a","server":"localhost","port":1080}
    ]}))
    .unwrap();
    assign_quality_ids(&mut original, None);
    let id = original.proxies[0].id.clone();
    let mut renamed = original.clone();
    renamed.proxies[0].name = "renamed".into();
    renamed.proxies[0].id = None;
    assign_quality_ids(&mut renamed, Some(&original));
    assert_eq!(renamed.proxies[0].id, id);
    let mut ambiguous = renamed.clone();
    ambiguous.proxies[0].name = "b".into();
    ambiguous.proxies[0].id = None;
    let mut duplicate = ambiguous.proxies[0].clone();
    duplicate.name = "c".into();
    ambiguous.proxies.push(duplicate);
    assign_quality_ids(&mut ambiguous, Some(&original));
    assert_ne!(ambiguous.proxies[0].id, id);
    assert_ne!(ambiguous.proxies[0].id, ambiguous.proxies[1].id);
    let mut changed = original.clone();
    changed.proxies[0].id = None;
    changed.proxies[0].kind =
        serde_json::from_value(serde_json::json!({"type":"socks5","server":"other","port":1081}))
            .unwrap();
    assign_quality_ids(&mut changed, Some(&original));
    assert_eq!(changed.proxies[0].id, id);
    assert_ne!(
        changed.quality_identities()[0].revision,
        original.quality_identities()[0].revision
    );
}
#[test]
fn failed_start_and_conflicting_or_replayed_apply_preserve_committed_state() {
    let path = std::env::temp_dir().join(format!("cage-state-{}", session::instance_id()));
    let controller =
        Controller::new(path.clone(), Arc::new(|_, _, _, _| Err("start failed".into()))).unwrap();
    let config: ProxyConfig =
        serde_json::from_value(serde_json::json!({"rules": ["MATCH,DIRECT"]})).unwrap();
    let call = |id: &str, action| {
        controller.handle(Request {
            protocol_version: PROTOCOL_VERSION,
            request_id: id.into(),
            action,
        })
    };
    assert!(
        call(
            "start",
            Action::Enable {
                config: Some(config.clone()),
                expected_revision: 0
            }
        )
        .error
        .is_some()
    );
    assert_eq!(call("status", Action::Status).status.revision, 0);
    let action = Action::Apply {
        config: config.clone(),
        expected_revision: 0,
    };
    assert_eq!(call("apply", action.clone()).status.revision, 1);
    assert_eq!(call("apply", action.clone()).status.revision, 1);
    assert!(
        controller
            .handle(Request {
                protocol_version: PROTOCOL_VERSION + 1,
                request_id: "apply".into(),
                action,
            })
            .error
            .is_some()
    );
    assert!(
        call(
            "stale",
            Action::Apply {
                config,
                expected_revision: 0
            }
        )
        .error
        .is_some()
    );
    assert_eq!(
        load_state(&Storage::in_directory(&path)).unwrap().revision,
        1
    );
    assert!(!load_state(&Storage::in_directory(&path)).unwrap().enabled);
    // Stop background storage threads before removing the directory.
    drop(controller);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn pass_is_accepted_across_backends() {
    for (backend, name) in [
        (BackendKind::Netfilter, "netfilter"),
        (BackendKind::Macos, "macos"),
        (BackendKind::Linux, "linux"),
        (BackendKind::Listeners, "listeners"),
    ] {
        let directory = std::env::temp_dir().join(format!("cage-pass-{}", session::instance_id()));
        let controller = Controller::new_with_backend(
            Storage::in_directory(&directory),
            Arc::new(|_, _, _, _| panic!("validation must not start capture")),
            backend,
        )
        .unwrap();
        for lines in [
            vec!["MATCH,PASS"],
            vec!["PROCESS-NAME,curl.exe,PASS"],
            vec!["DOMAIN,example.com,REJECT", "PROCESS-NAME,curl.exe,PASS"],
        ] {
            let response = controller.handle(Request {
                protocol_version: PROTOCOL_VERSION,
                request_id: name.into(),
                action: Action::Validate {
                    config: serde_json::from_value(serde_json::json!({"rules": lines})).unwrap(),
                },
            });
            assert!(response.error.is_none(), "{backend}: {:?}", response.error);
            assert_eq!(response.status.backend, name);
            assert_eq!(response.status.revision, 0);
            assert!(!response.status.enabled);
        }
    }
}

#[test]
fn application_filter_support_is_checked_before_start() {
    for (backend, supported) in [
        (BackendKind::Netfilter, true),
        (BackendKind::Macos, true),
        (BackendKind::Linux, true),
        (BackendKind::Listeners, true),
        (BackendKind::MacosPacket, false),
        (BackendKind::Packet, false),
        (BackendKind::Windows, false),
    ] {
        let directory =
            std::env::temp_dir().join(format!("cage-app-filter-{}", session::instance_id()));
        let controller = Controller::new_with_backend(
            Storage::in_directory(&directory),
            Arc::new(|_, _, _, _| panic!("validation must not start capture")),
            backend,
        )
        .unwrap();
        let config = serde_json::from_value(
            serde_json::json!({"capture":{"apps":{"mode":"include","include":["curl.exe"]}}}),
        )
        .unwrap();
        assert_eq!(controller.validate(&config).is_ok(), supported, "{backend}");
    }
}

#[test]
fn capture_settings_stay_fixed_while_running() {
    let directory = std::env::temp_dir().join(format!("cage-capture-{}", session::instance_id()));
    std::fs::create_dir_all(&directory).unwrap();
    let config = serde_json::json!({"rules":["MATCH,DIRECT"],"capture":{"ebpf":{"inbound":"t","destinations":["0.0.0.0/0"]}}});
    std::fs::write(directory.join(CONFIG_FILE), config.to_string()).unwrap();
    let record = serde_json::json!({"revision": 3, "enabled": false});
    std::fs::write(directory.join(STATE_FILE), record.to_string()).unwrap();
    let controller = Controller::new(
        directory.clone(),
        Arc::new(|_, _, _, _| Err("not started".into())),
    )
    .unwrap();
    let read = |name| -> serde_json::Value {
        serde_json::from_slice(&std::fs::read(directory.join(name)).unwrap()).unwrap()
    };
    let apply = |id: &str, config: serde_json::Value, revision| {
        controller.handle(Request {
            protocol_version: PROTOCOL_VERSION,
            request_id: id.into(),
            action: Action::Apply {
                config: serde_json::from_value(config).unwrap(),
                expected_revision: revision,
            },
        })
    };
    // Preserve existing capture mode and scope when omitted; reject attempts to change them.
    let reply = apply("keep", serde_json::json!({"rules": ["MATCH,REJECT"]}), 3);
    assert!(reply.error.is_none(), "{:?}", reply.error);
    assert_eq!(read(CONFIG_FILE)["capture"]["ebpf"]["inbound"], "t");
    assert_eq!(read(CONFIG_FILE)["rules"][0], "MATCH,REJECT");
    let changed = apply(
        "change",
        serde_json::json!({"capture":{"ebpf":{"enabled":false,"inbound":"t","destinations":["0.0.0.0/0"]}}}),
        4,
    );
    assert!(changed.error.unwrap().contains("restarting"));
    // Background recorders stop with the controller; drop it before removing the directory.
    drop(controller);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn platform_settings_remain_portable_across_apply_and_foreign_edits() {
    let directory = std::env::temp_dir().join(format!("cage-platform-{}", session::instance_id()));
    std::fs::create_dir_all(&directory).unwrap();
    let platform = std::env::consts::OS;
    let mut config: ProxyConfig =
        serde_json::from_value(serde_json::json!({"rules":["MATCH,DIRECT"]})).unwrap();
    config.platforms.insert(platform.into(), serde_json::json!({"capture":{"ebpf":{"inbound":"lan","destinations":[],"local":false,"enabled":false}},"inbounds":[]}));
    let foreign = if platform == "linux" {
        "windows"
    } else {
        "linux"
    };
    config.platforms.insert(foreign.into(), serde_json::json!({"inbounds":[{"name":"foreign","type":"mixed","listen":"127.0.0.1:1080"}]}));
    std::fs::write(
        directory.join(CONFIG_FILE),
        serde_json::to_vec(&config).unwrap(),
    )
    .unwrap();
    let controller = Controller::new(
        directory.clone(),
        Arc::new(|_, _, _, _| Err("not started".into())),
    )
    .unwrap();
    config.platforms.get_mut(foreign).unwrap()["inbounds"] = serde_json::json!([]);
    let apply = |id: &str, config, revision| {
        controller.handle(Request {
            protocol_version: PROTOCOL_VERSION,
            request_id: id.into(),
            action: Action::Apply {
                config,
                expected_revision: revision,
            },
        })
    };
    assert!(apply("foreign", config.clone(), 0).error.is_none());
    let saved: ProxyConfig =
        serde_json::from_slice(&std::fs::read(directory.join(CONFIG_FILE)).unwrap()).unwrap();
    assert_eq!(saved.platforms, config.platforms);
    assert!(saved.backend.is_none() && saved.capture.is_none());
    config.platforms.get_mut(platform).unwrap()["capture"]["ebpf"]["local"] =
        serde_json::json!(true);
    assert!(apply("active", config, 1).error.unwrap().contains("restarting"));
    let common = serde_json::from_value(serde_json::json!({"rules":["MATCH,REJECT"]})).unwrap();
    assert!(apply("inherit", common, 1).error.is_none());
    let saved: ProxyConfig =
        serde_json::from_slice(&std::fs::read(directory.join(CONFIG_FILE)).unwrap()).unwrap();
    assert!(saved.platforms.contains_key(platform));
    assert!(saved.backend.is_none() && saved.capture.is_none());
    drop(controller);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn status_reports_build_features() {
    let directory = std::env::temp_dir().join(format!("cage-features-{}", session::instance_id()));
    std::fs::create_dir_all(&directory).unwrap();
    let controller = Controller::new_with_backend_and_build(
        Storage::in_directory(&directory),
        Arc::new(|_, _, _, _| Ok(())),
        BackendKind::Listeners,
        BuildInfo {
            features: vec!["tun".into()],
            allocator: "mimalloc".into(),
        },
    )
    .unwrap();
    let status = controller.status(&controller.state.lock().unwrap());
    assert!(status.features.contains(&"tun".into()));
    assert_eq!(status.allocator, "mimalloc");
    if cfg!(feature = "acme") {
        assert!(status.features.contains(&"acme".into()));
        assert!(status.capabilities.contains(&"acme".into()));
    }
    let _ = std::fs::remove_dir_all(&directory);
}
