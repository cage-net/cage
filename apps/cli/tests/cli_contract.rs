#![cfg(any(feature = "serve", feature = "daemon", feature = "tun"))]
use std::{
    path::PathBuf,
    process::Command,
};

fn cage() -> Command {
    Command::new(env!("CARGO_BIN_EXE_cage"))
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        // Use a short path under /tmp so Unix socket paths do not exceed SUN_LEN (104 bytes) on macOS.
        #[cfg(unix)]
        let base = PathBuf::from("/tmp");
        #[cfg(not(unix))]
        let base = std::env::temp_dir();
        let path = base.join(format!("{prefix}-{}", session::instance_id()));
        std::fs::create_dir_all(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700));
        }
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(feature = "daemon")]
#[test]
fn daemon_preflight_uses_cached_rules_without_starting_or_writing() {
    let dir = TempDir::new("cage-preflight");
    let state = dir.0.join("state.json");
    let config = dir.0.join("config.json");
    let cache = dir.0.join("providers/sample.json");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let run = || {
        cage()
            .args(["daemon", "--preflight", "--config"])
            .arg(&config)
            .arg("--state")
            .arg(&state)
            .output()
            .unwrap()
    };
    let record = r#"{"enabled":true,"revision":7}"#;
    std::fs::write(&state, "invalid").unwrap();
    assert!(!run().status.success(), "invalid saved state");
    std::fs::write(&state, record).unwrap();
    assert!(!run().status.success(), "enabled without a config");
    let source = serde_json::json!({
        "id":"sample", "name":"Sample", "format":"clash-domain",
        "url":"https://example.invalid/rules"
    });
    let document = serde_json::json!({
        "inbounds":[{"name":"local","type":"mixed","listen":listener.local_addr().unwrap()}],
        "provider":{"sources":[source]},
        "rules":["rule.set,sample/default,REJECT","MATCH,DIRECT"]
    })
    .to_string();
    std::fs::write(&config, &document).unwrap();
    assert!(!run().status.success(), "referenced cache is missing");
    std::fs::create_dir(cache.parent().unwrap()).unwrap();
    let snapshot = serde_json::json!({
        "id":"sample","url":source["url"],"lastUpdatedAt":1,
        "resources":{"ruleSets":[{"id":"default","name":"Example","rules":["DOMAIN,example.com"]}]}
    })
    .to_string();
    std::fs::write(&cache, &snapshot).unwrap();
    let output = run();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()["valid"],
        true
    );
    assert_eq!(std::fs::read_to_string(&config).unwrap(), document);
    assert_eq!(std::fs::read_to_string(&state).unwrap(), record);
    assert_eq!(std::fs::read_to_string(&cache).unwrap(), snapshot);
}

#[cfg(feature = "serve")]
#[test]
fn invalid_usage_and_removed_flags_exit_with_code_2() {
    let cases: &[&[&str]] = &[
        &["run", "-c", "config.json"],
        &["assess"],
        &["serve", "-c", "config.json", "--no-capture"],
        &["serve", "-c", "config.json", "--capture"],
        &["test", "ech"],
    ];
    for args in cases {
        let output = cage().args(*args).output().unwrap();
        assert_eq!(
            output.status.code(),
            Some(2),
            "expected exit 2 for {args:?}, got {:?}, stderr={}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[cfg(any(feature = "serve", feature = "daemon", feature = "tun"))]
#[test]
fn log_level_off_still_prints_error_to_stderr() {
    let missing = "/nonexistent/cage-cli-contract-missing.json";
    for (env_val, args) in [
        (
            None,
            vec!["--log-level", "off", "config", "validate", "-c", missing],
        ),
        (Some("off"), vec!["config", "validate", "-c", missing]),
    ] {
        let mut cmd = cage();
        if let Some(level) = env_val {
            cmd.env("RUST_LOG", level);
        }
        let output = cmd.args(&args).output().unwrap();
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("failed to read configuration"),
            "expected error on stderr even with log off, got: {stderr:?}"
        );
    }
}

#[cfg(any(feature = "serve", feature = "daemon", feature = "tun"))]
#[test]
fn config_validate_offline_supports_text_and_json() {
    let dir = TempDir::new("cage-validate");
    let valid_path = dir.0.join("valid.json");
    std::fs::write(
        &valid_path,
        serde_json::to_vec(&serde_json::json!({
            "inbounds": [{"name": "local", "type": "mixed", "listen": "127.0.0.1:17890"}],
            "rules": ["DOMAIN,example.com,REJECT", "MATCH,DIRECT"]
        }))
        .unwrap(),
    )
    .unwrap();

    let ok_json = cage()
        .args(["config", "validate", "--json", "-c"])
        .arg(&valid_path)
        .output()
        .unwrap();
    assert_eq!(
        ok_json.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&ok_json.stderr)
    );
    let body: serde_json::Value = serde_json::from_slice(&ok_json.stdout).unwrap();
    assert_eq!(body["valid"], true);
    assert_eq!(body["backend"], "listeners");
    assert_eq!(body["platform"], std::env::consts::OS);
    assert_eq!(body["inbounds"], 1);
    assert_eq!(body["rules"], 2);

    let ok_text = cage()
        .args(["config", "validate", "-c"])
        .arg(&valid_path)
        .output()
        .unwrap();
    assert_eq!(ok_text.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&ok_text.stdout).contains("Configuration valid"));

    let bad_path = dir.0.join("bad.json");
    std::fs::write(
        &bad_path,
        serde_json::to_vec(&serde_json::json!({
            "rules": ["BOGUS,example.com,DIRECT"]
        }))
        .unwrap(),
    )
    .unwrap();
    let bad_json = cage()
        .args(["--log-level", "off", "config", "validate", "--json", "-c"])
        .arg(&bad_path)
        .output()
        .unwrap();
    assert_eq!(bad_json.status.code(), Some(1));
    let body: serde_json::Value = serde_json::from_slice(&bad_json.stdout).unwrap();
    assert_eq!(body["valid"], false);
    assert!(body["error"].as_str().is_some_and(|s| !s.is_empty()));
    assert!(!bad_json.stderr.is_empty());
}

#[cfg(feature = "daemon")]
#[test]
fn ctl_explicit_endpoint_errors_cite_endpoint_and_offline_rule_test_ignores_env() {
    let dir = TempDir::new("cage-ctl-err");
    let missing_ep = dir.0.join("missing.sock").to_string_lossy().into_owned();

    let by_flag = cage()
        .args(["ctl", "--endpoint", &missing_ep, "status"])
        .output()
        .unwrap();
    assert_eq!(by_flag.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&by_flag.stderr).contains(&missing_ep),
        "{}",
        String::from_utf8_lossy(&by_flag.stderr)
    );

    let by_env = cage()
        .env("CAGE_CONTROL_ENDPOINT", &missing_ep)
        .args(["ctl", "status"])
        .output()
        .unwrap();
    assert_eq!(by_env.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&by_env.stderr).contains(&missing_ep),
        "{}",
        String::from_utf8_lossy(&by_env.stderr)
    );

    let removed_conn = cage().args(["ctl", "connections", "list"]).output().unwrap();
    assert_eq!(removed_conn.status.code(), Some(2));
    let removed_tls = cage().args(["ctl", "tls-capture"]).output().unwrap();
    assert_eq!(removed_tls.status.code(), Some(2));

    let valid_path = dir.0.join("rule.json");
    std::fs::write(
        &valid_path,
        serde_json::to_vec(&serde_json::json!({
            "rules": ["DOMAIN,example.com,REJECT"]
        }))
        .unwrap(),
    )
    .unwrap();
    let offline = cage()
        .env("CAGE_CONTROL_ENDPOINT", &missing_ep)
        .args(["test", "rule", "example.com", "--json", "-c"])
        .arg(&valid_path)
        .output()
        .unwrap();
    assert_eq!(
        offline.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&offline.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&offline.stdout).unwrap();
    assert_eq!(report["source"], "file");
}

#[cfg(all(unix, feature = "serve"))]
#[test]
fn connections_command_enforces_instance_scoping_and_prefix_ids() {
    use std::sync::Arc;

    let runtime_dir = TempDir::new("cage-conn-fg");
    let first = Arc::new(session::SessionManager::default());
    let second = Arc::new(session::SessionManager::default());
    let conn_a = first.create_active(
        flow::Transport::Tcp,
        session::ConnectionMeta::default(),
        "DIRECT",
        false,
    );
    let conn_b = second.create_active(
        flow::Transport::Tcp,
        session::ConnectionMeta::default(),
        "DIRECT",
        false,
    );
    let _server_a =
        session::management::RuntimeServer::start_in(first.clone(), "fg-a", &runtime_dir.0)
            .unwrap();
    let _server_b =
        session::management::RuntimeServer::start_in(second.clone(), "fg-b", &runtime_dir.0)
            .unwrap();
    let id_a = first.snapshot().instance_id;
    let id_b = second.snapshot().instance_id;

    let listed = cage()
        .env("CAGE_RUNTIME_DIR", &runtime_dir.0)
        .env_remove("CAGE_CONTROL_ENDPOINT")
        .args(["connections", "list"])
        .output()
        .unwrap();
    assert_eq!(
        listed.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&listed.stderr)
    );
    let snapshot: serde_json::Value = serde_json::from_slice(&listed.stdout).unwrap();
    assert!(snapshot.get("requestId").is_none());
    let active_ids: Vec<&str> = snapshot["active"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["id"].as_str())
        .collect();
    let full_a = format!("{id_a}/{}", conn_a.id);
    let full_b = format!("{id_b}/{}", conn_b.id);
    assert!(active_ids.contains(&full_a.as_str()), "{active_ids:?}");
    assert!(active_ids.contains(&full_b.as_str()), "{active_ids:?}");

    // Reject bulk close when multiple instances exist and no target is specified.
    let ambiguous = cage()
        .env("CAGE_RUNTIME_DIR", &runtime_dir.0)
        .env_remove("CAGE_CONTROL_ENDPOINT")
        .args(["connections", "close", "--all"])
        .output()
        .unwrap();
    assert_eq!(ambiguous.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&ambiguous.stderr).contains("--instance"),
        "{}",
        String::from_utf8_lossy(&ambiguous.stderr)
    );

    // Explicit --instance closes only that instance's connections and rejects a connection ID from another instance (ignoring CAGE_CONTROL_ENDPOINT).
    let mismatch = cage()
        .env("CAGE_RUNTIME_DIR", &runtime_dir.0)
        .env("CAGE_CONTROL_ENDPOINT", "/nonexistent/ignored.sock")
        .args(["connections", "--instance", &id_a, "close", &full_b])
        .output()
        .unwrap();
    assert_eq!(mismatch.status.code(), Some(1));

    let close_a = cage()
        .env("CAGE_RUNTIME_DIR", &runtime_dir.0)
        .env("CAGE_CONTROL_ENDPOINT", "/nonexistent/ignored.sock")
        .args(["connections", "--instance", &id_a, "close", "--all"])
        .output()
        .unwrap();
    assert_eq!(
        close_a.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&close_a.stderr)
    );
    assert!(conn_a.is_cancelled());
    assert!(!conn_b.is_cancelled());

    // Single-connection close with an instance prefix routes accurately to instance b.
    let close_b = cage()
        .env("CAGE_RUNTIME_DIR", &runtime_dir.0)
        .env_remove("CAGE_CONTROL_ENDPOINT")
        .args(["connections", "close", &full_b])
        .output()
        .unwrap();
    assert_eq!(
        close_b.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&close_b.stderr)
    );
    assert!(conn_b.is_cancelled());
}

#[cfg(all(unix, feature = "daemon"))]
#[test]
fn connections_command_targets_daemon_via_endpoint_and_rejects_wrong_prefix() {
    use std::time::{Duration, Instant};

    let dir = TempDir::new("cage-conn-dm");
    let config = dir.0.join("config.json");
    let state = dir.0.join("state.json");
    let endpoint = dir.0.join("control.sock").to_string_lossy().into_owned();
    std::fs::write(&config, b"{\"rules\":[\"MATCH,DIRECT\"]}").unwrap();

    let mut child = cage()
        .args(["daemon", "--endpoint", &endpoint, "--config"])
        .arg(&config)
        .arg("--state")
        .arg(&state)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();

    let client = runtime::RuntimeClient::new(endpoint.clone());
    let deadline = Instant::now() + Duration::from_secs(10);
    while client.status().is_err() {
        assert!(Instant::now() < deadline, "daemon did not start");
        std::thread::sleep(Duration::from_millis(25));
    }
    let status = client.status().unwrap();

    let listed = cage()
        .args(["connections", "--endpoint", &endpoint, "list"])
        .output()
        .unwrap();
    assert_eq!(
        listed.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&listed.stderr)
    );
    let snapshot: serde_json::Value = serde_json::from_slice(&listed.stdout).unwrap();
    assert!(snapshot.get("requestId").is_none());
    assert_eq!(snapshot["instanceId"], status.instance_id);

    let wrong = cage()
        .args(["connections", "--endpoint", &endpoint, "close", "wrong-inst/1"])
        .output()
        .unwrap();
    assert_eq!(wrong.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&wrong.stderr).contains("does not belong to target instance"),
        "{}",
        String::from_utf8_lossy(&wrong.stderr)
    );

    let close_all = cage()
        .args(["connections", "--endpoint", &endpoint, "close", "--all"])
        .output()
        .unwrap();
    assert_eq!(close_all.status.code(), Some(0));

    let shutdown = cage()
        .args(["ctl", "--endpoint", &endpoint, "shutdown"])
        .output()
        .unwrap();
    assert_eq!(shutdown.status.code(), Some(0));
    assert!(child.wait().unwrap().success());
}

#[cfg(all(unix, feature = "serve"))]
#[test]
fn user_usage_reads_cage_data_dir_and_serve_defaults_to_config_sibling_data() {
    use std::{
        net::TcpListener,
        time::{Duration, Instant},
    };

    let dir = TempDir::new("cage-datadir");
    let reserve = TcpListener::bind("127.0.0.1:0").unwrap();
    let listen = reserve.local_addr().unwrap();
    drop(reserve);
    let config = dir.0.join("config.json");
    std::fs::write(
        &config,
        serde_json::to_vec(&serde_json::json!({
            "inbounds": [{"name": "local", "type": "mixed", "listen": listen}],
            "rules": ["MATCH,DIRECT"]
        }))
        .unwrap(),
    )
    .unwrap();

    let mut child = cage()
        .env_remove("CAGE_DATA_DIR")
        .args(["serve", "-c"])
        .arg(&config)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    while std::net::TcpStream::connect(listen).is_err() {
        assert!(Instant::now() < deadline, "serve did not start");
        assert!(child.try_wait().unwrap().is_none(), "serve exited early");
        std::thread::sleep(Duration::from_millis(15));
    }
    unsafe {
        assert_eq!(libc::kill(child.id() as i32, libc::SIGTERM), 0);
    }
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let default_data = dir.0.join("data");
    let usage = cage()
        .env("CAGE_DATA_DIR", &default_data)
        .args(["user-usage"])
        .output()
        .unwrap();
    assert_eq!(
        usage.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&usage.stderr)
    );
    let _: serde_json::Value = serde_json::from_slice(&usage.stdout).unwrap();
}
